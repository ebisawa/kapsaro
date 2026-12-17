#!/usr/bin/env bash
# Copyright 2026 Satoshi Ebisawa
# SPDX-License-Identifier: Apache-2.0
#
# Reproduces a fixed set of workspace states in throwaway directories and
# records what `kapsaro doctor` reports for each, so a change to doctor can be
# checked state by state against the output of an earlier binary.
#
# Usage:
#   doctor-scenarios.sh <kapsaro-binary> <output-dir>
#
# For each state it writes <state>.txt (plain run), <state>.verbose.txt (-v),
# <state>.json (--json, stdout only) and <state>.exit (exit code of the plain
# run). Text runs include stderr. The temporary root is shown as <tmp>.
#
# Everything is created under one mktemp directory that is removed on exit.
# The real HOME, ~/.ssh, ssh-agent and keystore are never used: each member
# gets a throwaway HOME and ed25519 key, and signing goes through ssh-keygen.
# Confirmation prompts are answered through a pseudo-terminal with the BSD
# script(1) syntax, so the script runs on macOS.

set -euo pipefail

EXPORT_PASSWORD="doctor-scenarios-export-password"
PROMPT_PAUSE=3
# Where each HOME keeps its local state: kapsaro's default place, apart from
# the global workspace HOME/.kapsaro, which must not share a tree with it.
LOCAL_STATE=".config/kapsaro"

log() {
  printf '==> %s\n' "$*" >&2
}

die() {
  printf 'doctor-scenarios: %s\n' "$*" >&2
  exit 1
}

# Starts the state's world: an empty git repository plus room for homes and
# SSH keys. W names the current world for every helper below.
new_world() {
  log "$1"
  W="$TMP/$1"
  mkdir -p "$W/repo" "$W/home" "$W/ssh"
  git -C "$W/repo" init -q
}

# Creates a member's empty HOME and local state root and a throwaway SSH
# key, outside that HOME so the key file does not show up in doctor's local
# state checks.
add_member() {
  mkdir -p "$W/home/$1/$LOCAL_STATE"
  ssh-keygen -q -t ed25519 -N '' -C "$1" -f "$W/ssh/$1"
}

# Runs a signing kapsaro command as a member from the repository. Mode "tty"
# runs it under a pseudo-terminal whose input comes from stdin.
run_as() {
  local mode=$1 handle=$2
  shift 2
  local home="$W/home/$handle"
  local cmd=("$KAPSARO" "$@" --home "$home/$LOCAL_STATE" -m "$handle")
  cmd+=(--ssh-keygen -i "$W/ssh/$handle")
  if [[ $mode == tty ]]; then
    cmd=(script -q /dev/null "${cmd[@]}")
  fi
  (cd "$W/repo" && HOME="$home" "${cmd[@]}")
}

kap() {
  run_as plain "$@" </dev/null
}

kap_tty() {
  run_as tty "$@"
}

# Types each argument into the pseudo-terminal after a pause, then waits so
# the command can finish before its input closes. A missed prompt reads EOF
# and the command fails, which stops the script.
feed() {
  local chunk
  for chunk in "$@"; do
    sleep "$PROMPT_PAUSE"
    printf '%s' "$chunk"
  done
  sleep "$PROMPT_PAUSE"
}

# alice initializes the workspace and stores one secret in the default store.
base_workspace() {
  add_member alice
  kap alice init
  kap alice set DB_PASS hunter2
}

join() {
  add_member "$1"
  kap "$1" join
}

# Moves a member from incoming to active without re-encrypting anything.
promote_by_hand() {
  mv "$W/repo/.kapsaro/members/incoming/$1.json" "$W/repo/.kapsaro/members/active/"
}

b64url_decode() {
  local s=$1
  while ((${#s} % 4)); do
    s="$s="
  done
  printf '%s' "$s" | tr '_-' '/+' | base64 -d
}

b64url_encode() {
  base64 | tr '/+' '_-' | tr -d '=\n'
}

# Changes one character inside the ciphertext of an entry in the default
# store. The token is decoded first so the entry stays well-formed and the
# damage is the same on every run. Writes in place to keep the file mode.
corrupt_entry() {
  local file="$W/repo/.kapsaro/secrets/default.kvenc" line json c token
  line=$(grep "^$1 " "$file") || die "entry $1 not found in $file"
  json=$(b64url_decode "${line#"$1 "}")
  [[ $json == '{"ct":"'* ]] || die "unexpected entry token layout for $1"
  c=A
  if [[ ${json:11:1} == A ]]; then
    c=B
  fi
  token=$(printf '%s' "${json:0:11}$c${json:12}" | b64url_encode)
  awk -v key="$1" -v token="$token" '
    index($0, key " ") == 1 { $0 = key " " token }
    { print }' "$file" >"$file.tmp"
  cat "$file.tmp" >"$file"
  rm "$file.tmp"
}

# Exports a member's password-protected private key and prints the encoded
# key, which is the one long line in the command's output.
export_private_key() {
  local key
  key=$(feed "$EXPORT_PASSWORD"$'\n' "$EXPORT_PASSWORD"$'\n' |
    kap_tty "$1" key export --private --stdout | awk 'length > 1000' | tr -d '\r')
  [[ -n $key ]] || die "private key export for $1 produced no key"
  printf '%s' "$key"
}

redact() {
  sed "s|$TMP|<tmp>|g"
}

# Runs doctor three ways from a directory with the given local state and
# saves the outputs under the state's name. Extra arguments go to doctor.
capture() {
  local state=$1 dir=$2 home=$3
  shift 3
  local rc=0
  doctor_in "$dir" "$home" "$@" 2>&1 | redact >"$OUT/$state.txt" || rc=$?
  doctor_in "$dir" "$home" -v "$@" 2>&1 | redact >"$OUT/$state.verbose.txt" || true
  doctor_in "$dir" "$home" --json "$@" 2>/dev/null | redact >"$OUT/$state.json" || true
  printf '%s\n' "$rc" >"$OUT/$state.exit"
}

doctor_in() {
  local dir=$1 home=$2
  shift 2
  (cd "$dir" && HOME="$home" NO_COLOR=1 "$KAPSARO" doctor --home "$home/$LOCAL_STATE" "$@")
}

capture_member() {
  capture "$1" "$W/repo" "$W/home/$2" -m "$2"
}

state_fresh() {
  new_world fresh
  base_workspace
  capture_member fresh alice
}

state_incoming() {
  new_world incoming
  base_workspace
  join bob
  capture_member incoming-alice alice
  capture_member incoming-bob bob
}

state_partial() {
  new_world partial
  base_workspace
  join bob
  promote_by_hand bob
  capture_member partial-alice alice
  capture_member partial-bob bob
}

# carol is accepted and becomes a recipient, then her member file is deleted.
state_stale() {
  new_world stale
  base_workspace
  join carol
  feed y y | kap_tty alice rewrap
  rm "$W/repo/.kapsaro/members/active/carol.json"
  capture_member stale alice
}

state_damaged() {
  new_world damaged
  base_workspace
  corrupt_entry DB_PASS
  chmod 0755 "$W/home/alice/$LOCAL_STATE/keys"
  capture_member damaged alice
}

state_no_key() {
  new_world no-key
  base_workspace
  mkdir -p "$W/home/newcomer/$LOCAL_STATE"
  capture no-key "$W/repo" "$W/home/newcomer"
}

state_no_workspace() {
  new_world no-workspace
  base_workspace
  mkdir -p "$W/elsewhere"
  capture no-workspace "$W/elsewhere" "$W/home/alice" -m alice
}

state_global_both() {
  new_world global-both
  base_workspace
  kap alice init --global
  capture_member global-both alice
}

# bob is promoted by hand, so the default store stays readable only by alice.
# After both approve each other, alice and bob each create a store that bob
# can read. bob's exported key then runs doctor on a runner with no keystore.
state_ci() {
  new_world ci
  base_workspace
  join bob
  promote_by_hand bob
  feed y | kap_tty alice member verify --approve
  feed y | kap_tty bob member verify --approve
  feed y | kap_tty alice set -n shared API_KEY from-alice
  feed y | kap_tty bob set -n deploy DEPLOY_TOKEN from-bob
  local key
  key=$(export_private_key bob)
  mkdir -p "$W/home/runner/$LOCAL_STATE"
  KAPSARO_PRIVATE_KEY=$key KAPSARO_KEY_PASSWORD=$EXPORT_PASSWORD \
    capture ci "$W/repo" "$W/home/runner"
}

# Clears everything that could point a command at the caller's own state.
isolate_environment() {
  local name
  for name in $(compgen -e); do
    case $name in
      KAPSARO_*) unset "$name" ;;
    esac
  done
  unset SSH_AUTH_SOCK
  export HOME="$TMP"
}

main() {
  [[ $# -eq 2 ]] || die "usage: $0 <kapsaro-binary> <output-dir>"
  [[ -x $1 && -f $1 ]] || die "not an executable file: $1"
  KAPSARO="$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")"
  mkdir -p "$2"
  OUT="$(cd "$2" && pwd -P)"

  umask 077
  TMP="$(mktemp -d "${TMPDIR:-/tmp}/doctor-scenarios.XXXXXX")"
  trap 'rm -rf "$TMP"' EXIT
  TMP="$(cd "$TMP" && pwd -P)"
  isolate_environment

  state_fresh
  state_incoming
  state_partial
  state_stale
  state_damaged
  state_no_key
  state_no_workspace
  state_global_both
  state_ci
  log "wrote doctor output to $OUT"
}

main "$@"
