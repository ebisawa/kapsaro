// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! E2E proof that the commands `kapsaro doctor --json` offers resolve the issue they are attached to.
//! Each test builds a state, runs the offered argv as given, diagnoses again and expects the issue gone.

use crate::cli::common::{
    assert_member_set_review_success, generate_temp_ssh_keypair, kapsaro_std_cmd,
    run_command_with_pty_script, setup_secret_home, PtyScript,
};
use kapsaro_core::test_support::storage::keystore::active::load_active_kid;
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use tempfile::TempDir;

const ALICE: &str = "alice";
const BOB: &str = "bob";
const CAROL: &str = "carol";
const ENV_KEY_PASSWORD: &str = "doctor-actions-env-key-password-42";

/// Every confirmation the commands below ask is a single-key yes, so no
/// answer carries a newline into the prompt that follows it.
const YES: &[u8] = b"y";
const ACCEPT_INCOMING: (&str, &[u8]) = ("Accept?", YES);
const APPROVE_KEY: (&str, &[u8]) = ("Approve this key?", YES);
const TRUST_MEMBER_SET: (&str, &[u8]) = ("member set for this secret?", YES);
const ACCEPT_NON_MEMBER_SIGNER: (&str, &[u8]) = ("Accept this signed artifact once?", YES);

/// Variables that would point a command at the caller's own local state.
const CALLER_SELECTORS: &[&str] = &[
    "KAPSARO_HOME",
    "KAPSARO_MEMBER_HANDLE",
    "KAPSARO_WORKSPACE",
    "KAPSARO_SSH_IDENTITY",
    "KAPSARO_PRIVATE_KEY",
    "KAPSARO_KEY_PASSWORD",
    "KAPSARO_STRICT_KEY_CHECKING",
    "SSH_AUTH_SOCK",
];

type Env = Vec<(&'static str, OsString)>;

/// A command line run from `cwd` with `env` on top of an isolated environment.
/// `kapsaro` is the binary under test; any other program runs as named.
fn build_command(argv: &[String], cwd: &Path, env: &Env) -> StdCommand {
    let mut command = match argv[0].as_str() {
        "kapsaro" => kapsaro_std_cmd(),
        program => StdCommand::new(program),
    };
    for name in CALLER_SELECTORS {
        command.env_remove(name);
    }
    command.args(&argv[1..]).current_dir(cwd);
    command.envs(env.iter().map(|(name, value)| (name, value)));
    command
}

fn words(argv: &[&str]) -> Vec<String> {
    argv.iter().map(ToString::to_string).collect()
}

/// Runs a command on a terminal that answers `answers`, or with no terminal
/// when there is nothing to answer, so optional prompts stay out of the way.
fn run_answering(command: &mut StdCommand, answers: PtyScript) {
    if answers.is_empty() {
        let output = command.stdin(Stdio::null()).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{command:?}\n{stderr}");
        return;
    }
    let result = run_command_with_pty_script(command, answers);
    assert!(result.status.success(), "{command:?}\n{}", result.output);
}

/// One member: their own local state home and SSH key.
struct Member {
    handle: &'static str,
    home: TempDir,
    _ssh: TempDir,
    ssh_priv: PathBuf,
}

/// A checkout whose workspace lives in `.kapsaro`, and the members working on it.
struct World {
    root: TempDir,
    members: Vec<Member>,
}

impl World {
    fn new() -> Self {
        Self {
            root: TempDir::new().unwrap(),
            members: Vec::new(),
        }
    }

    /// alice creates the workspace and stores one secret in the default store.
    fn with_secret() -> Self {
        let mut world = Self::new();
        world.add_member(ALICE);
        world.run_as(ALICE, &["init", "-w", ".kapsaro"], &[]);
        let mut set = world
            .member(ALICE)
            .command(world.root(), &words(&["kapsaro", "set"]));
        assert_member_set_review_success(set.args(["DB_PASS", "hunter2"]));
        world
    }

    /// `with_secret` plus a member who joined and waits in members/incoming.
    fn with_incoming(handle: &'static str) -> Self {
        let mut world = Self::with_secret();
        world.add_member(handle);
        world.run_as(handle, &["join"], &[]);
        world
    }

    /// bob moved to members/active by hand, so no store was re-encrypted for him.
    fn with_member_left_out() -> Self {
        let world = Self::with_incoming(BOB);
        world.promote_by_hand(BOB);
        world
    }

    /// carol was accepted and became a recipient, then her member file was deleted.
    fn with_removed_recipient() -> Self {
        let world = Self::with_incoming(CAROL);
        world.run_as(ALICE, &["rewrap"], &[ACCEPT_INCOMING, TRUST_MEMBER_SET]);
        fs::remove_file(world.members_dir("active").join("carol.json")).unwrap();
        world
    }

    fn root(&self) -> &Path {
        self.root.path()
    }

    fn members_dir(&self, state: &str) -> PathBuf {
        self.root().join(".kapsaro").join("members").join(state)
    }

    fn add_member(&mut self, handle: &'static str) {
        let (ssh, ssh_priv, _, _) = generate_temp_ssh_keypair();
        self.members.push(Member {
            handle,
            home: setup_secret_home(),
            _ssh: ssh,
            ssh_priv,
        });
    }

    fn member(&self, handle: &str) -> &Member {
        self.members
            .iter()
            .find(|member| member.handle == handle)
            .unwrap_or_else(|| panic!("no member {handle}"))
    }

    /// Runs `kapsaro <args>` as a member from the checkout, answering `answers`.
    fn run_as(&self, handle: &str, args: &[&str], answers: PtyScript) {
        let argv = [vec!["kapsaro".to_string()], words(args)].concat();
        run_answering(
            &mut self.member(handle).command(self.root(), &argv),
            answers,
        );
    }

    fn promote_by_hand(&self, handle: &str) {
        let file = format!("{handle}.json");
        fs::rename(
            self.members_dir("incoming").join(&file),
            self.members_dir("active").join(&file),
        )
        .unwrap();
    }

    /// The member reading doctor with --home, -m and -w, which the commands
    /// it offers repeat; only the SSH key comes from the environment.
    fn reader(&self, handle: &str) -> Reader {
        let mut reader = self.reader_without_workspace(handle);
        reader.options.push("-w".into());
        reader.options.push(self.root().join(".kapsaro").into());
        reader
    }

    /// Like `reader`, leaving the workspace to be found from the checkout.
    fn reader_without_workspace(&self, handle: &str) -> Reader {
        let member = self.member(handle);
        Reader {
            cwd: self.root().to_path_buf(),
            env: vec![("KAPSARO_SSH_IDENTITY", member.ssh_priv.clone().into())],
            options: vec![
                "--home".into(),
                member.home.path().into(),
                "-m".into(),
                handle.into(),
            ],
        }
    }
}

impl Member {
    /// A command this member runs from their own checkout, where their home,
    /// handle and SSH key come from their environment rather than the argv.
    fn command(&self, checkout: &Path, argv: &[String]) -> StdCommand {
        let env = vec![
            ("KAPSARO_HOME", self.home.path().into()),
            ("KAPSARO_MEMBER_HANDLE", self.handle.into()),
            ("KAPSARO_SSH_IDENTITY", self.ssh_priv.clone().into()),
        ];
        build_command(argv, checkout, &env)
    }

    fn keys_dir(&self) -> PathBuf {
        self.home.path().join("keys")
    }

    fn private_key_path(&self) -> PathBuf {
        let kid = load_active_kid(self.handle, &self.keys_dir())
            .unwrap()
            .unwrap();
        self.keys_dir()
            .join(self.handle)
            .join(kid)
            .join("private.json")
    }
}

/// Whoever runs doctor: where from, with which options, and the environment
/// every command they run afterwards shares.
struct Reader {
    cwd: PathBuf,
    env: Env,
    options: Vec<OsString>,
}

impl Reader {
    fn doctor(&self) -> Value {
        let mut command = build_command(
            &words(&["kapsaro", "doctor", "--json"]),
            &self.cwd,
            &self.env,
        );
        let output = command.args(&self.options).output().unwrap();
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)))
    }

    fn command(&self, argv: &[String]) -> StdCommand {
        build_command(argv, &self.cwd, &self.env)
    }
}

fn issues(report: &Value) -> &Vec<Value> {
    report["issues"].as_array().unwrap()
}

/// Runs the one command the `code` issue offers, as given: a run by the
/// reader in the reader's environment, an ask by the member it names in that
/// member's own. Then diagnoses again and expects no `code` issue.
fn assert_action_resolves(world: &World, reader: &Reader, code: &str, answers: PtyScript) {
    let report = reader.doctor();
    let issue = issues(&report)
        .iter()
        .find(|issue| issue["code"] == code)
        .unwrap_or_else(|| panic!("no {code} issue: {report:#}"));
    let commands: Vec<&Value> = issue["actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|action| action["kind"] == "run" || action["kind"] == "ask")
        .collect();
    assert_eq!(commands.len(), 1, "{issue:#}");
    let argv: Vec<String> = serde_json::from_value(commands[0]["argv"].clone()).unwrap();
    let mut command = match commands[0]["by"].as_str().unwrap() {
        "self" => reader.command(&argv),
        member => world.member(member).command(world.root(), &argv),
    };
    run_answering(&mut command, answers);

    let after = reader.doctor();
    assert!(
        issues(&after).iter().all(|issue| issue["code"] != code),
        "{argv:?} left the {code} issue: {after:#}"
    );
}

#[test]
fn test_doctor_action_accepts_pending_incoming_members() {
    let world = World::with_incoming(BOB);
    let answers = [ACCEPT_INCOMING, TRUST_MEMBER_SET];
    assert_action_resolves(
        &world,
        &world.reader(ALICE),
        "incoming_members_pending",
        &answers,
    );
}

#[test]
fn test_doctor_action_asks_an_active_member_to_accept_the_reader() {
    let world = World::with_incoming(BOB);
    let answers = [ACCEPT_INCOMING, TRUST_MEMBER_SET];
    assert_action_resolves(&world, &world.reader(BOB), "awaiting_approval", &answers);
}

#[test]
fn test_doctor_action_rewraps_a_store_for_a_member_left_out() {
    let world = World::with_member_left_out();
    let answers = [APPROVE_KEY, TRUST_MEMBER_SET];
    assert_action_resolves(
        &world,
        &world.reader(ALICE),
        "store_missing_recipients",
        &answers,
    );
}

#[test]
fn test_doctor_action_asks_the_signer_to_rewrap_a_store_the_reader_cannot_read() {
    let world = World::with_member_left_out();
    let answers = [APPROVE_KEY, TRUST_MEMBER_SET];
    assert_action_resolves(&world, &world.reader(BOB), "reader_not_recipient", &answers);
}

#[test]
fn test_doctor_action_approves_active_members() {
    let world = World::with_member_left_out();
    let answers = [APPROVE_KEY];
    assert_action_resolves(&world, &world.reader(BOB), "members_not_approved", &answers);
}

/// A reader who has a key but has not joined can approve the members already.
#[test]
fn test_doctor_action_approves_active_members_before_joining() {
    let mut world = World::with_secret();
    world.add_member(CAROL);
    world.run_as(CAROL, &["key", "new"], &[]);
    let answers = [APPROVE_KEY];
    assert_action_resolves(
        &world,
        &world.reader(CAROL),
        "members_not_approved",
        &answers,
    );
}

#[test]
fn test_doctor_action_rewraps_a_store_a_removed_member_can_read() {
    let world = World::with_removed_recipient();
    assert_action_resolves(&world, &world.reader(ALICE), "store_stale_recipients", &[]);
}

/// Replacing the values a removed member saw is up to the team; the issue
/// clears once the history is cleared.
#[test]
fn test_doctor_action_clears_disclosure_history() {
    let world = World::with_removed_recipient();
    world.run_as(ALICE, &["rewrap"], &[]);
    let reader = world.reader(ALICE);
    assert_action_resolves(&world, &reader, "store_disclosure_history", &[]);
}

/// bob writes the only store, then his member file is deleted, so the store
/// is signed by someone who is no longer a member.
#[test]
fn test_doctor_action_rewraps_a_store_signed_by_a_non_member() {
    let mut world = World::new();
    world.add_member(ALICE);
    world.run_as(ALICE, &["init", "-w", ".kapsaro"], &[]);
    world.add_member(BOB);
    world.run_as(BOB, &["join"], &[]);
    world.promote_by_hand(BOB);
    for handle in [ALICE, BOB] {
        world.run_as(handle, &["member", "verify", "--approve"], &[APPROVE_KEY]);
    }
    world.run_as(
        BOB,
        &["set", "-n", "shared", "API_KEY", "from-bob"],
        &[TRUST_MEMBER_SET],
    );
    fs::remove_file(world.members_dir("active").join("bob.json")).unwrap();

    let answers = [ACCEPT_NON_MEMBER_SIGNER];
    assert_action_resolves(
        &world,
        &world.reader(ALICE),
        "store_signer_not_active",
        &answers,
    );
}

#[test]
fn test_doctor_action_restricts_an_exposed_keystore() {
    let world = World::with_secret();
    let keys = world.member(ALICE).keys_dir();
    fs::set_permissions(keys, fs::Permissions::from_mode(0o755)).unwrap();
    assert_action_resolves(&world, &world.reader(ALICE), "local_state_exposed", &[]);
}

#[test]
fn test_doctor_action_restricts_an_exposed_private_key() {
    let world = World::with_secret();
    let private_key = world.member(ALICE).private_key_path();
    fs::set_permissions(private_key, fs::Permissions::from_mode(0o644)).unwrap();
    assert_action_resolves(
        &world,
        &world.reader(ALICE),
        "local_state_private_key_exposed",
        &[],
    );
}

/// A file an interrupted atomic write staged beside config.toml.
#[test]
fn test_doctor_action_removes_write_residue() {
    let world = World::with_secret();
    let staged = ".config.toml.tmp.6f1b5b8e-2b7c-4c39-9a52-3f0f2c6d7e10";
    let path = world.member(ALICE).home.path().join(staged);
    fs::write(&path, "partial").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_action_resolves(
        &world,
        &world.reader(ALICE),
        "local_state_write_residue",
        &[],
    );
}

#[test]
fn test_doctor_action_activates_a_key() {
    let world = World::with_secret();
    let member = world.member(ALICE);
    fs::remove_file(member.keys_dir().join(ALICE).join("active")).unwrap();
    assert_action_resolves(&world, &world.reader(ALICE), "no_active_key", &[]);
}

#[test]
fn test_doctor_action_joins_a_workspace_without_a_keystore() {
    let mut world = World::with_secret();
    world.add_member(BOB);
    assert_action_resolves(&world, &world.reader(BOB), "no_keystore", &[]);
}

#[test]
fn test_doctor_action_joins_a_workspace_with_an_existing_key() {
    let mut world = World::with_secret();
    world.add_member(CAROL);
    world.run_as(CAROL, &["key", "new"], &[]);
    assert_action_resolves(&world, &world.reader(CAROL), "not_a_member", &[]);
}

/// With no workspace to join, the command creates one in the repository the
/// reader stands in.
#[test]
fn test_doctor_action_creates_a_workspace_without_a_keystore() {
    let mut world = World::new();
    fs::create_dir(world.root().join(".git")).unwrap();
    world.add_member(ALICE);
    let reader = world.reader_without_workspace(ALICE);
    assert_action_resolves(&world, &reader, "no_keystore", &[]);
}

/// Outside a Git repository `kapsaro init` finds nowhere to create the
/// workspace, so it is not offered.
#[test]
fn test_doctor_offers_no_init_outside_a_git_repository() {
    let mut world = World::new();
    world.add_member(ALICE);
    let report = world.reader_without_workspace(ALICE).doctor();
    let issue = issues(&report)
        .iter()
        .find(|issue| issue["code"] == "no_keystore")
        .unwrap_or_else(|| panic!("no no_keystore issue: {report:#}"));
    assert_eq!(issue["actions"], serde_json::json!([]), "{issue:#}");
}

/// A runner reading with bob's exported key, while the store was never
/// re-encrypted for him, asks the member who signed it.
#[test]
fn test_doctor_action_asks_for_a_store_an_environment_key_cannot_read() {
    let world = World::with_member_left_out();
    let runner_home = setup_secret_home();
    let reader = Reader {
        cwd: world.root().to_path_buf(),
        env: vec![
            (
                "KAPSARO_PRIVATE_KEY",
                export_private_key(world.member(BOB)).into(),
            ),
            ("KAPSARO_KEY_PASSWORD", ENV_KEY_PASSWORD.into()),
        ],
        options: vec![
            "--home".into(),
            runner_home.path().into(),
            "-w".into(),
            world.root().join(".kapsaro").into(),
        ],
    };
    let answers = [APPROVE_KEY, TRUST_MEMBER_SET];
    assert_action_resolves(&world, &reader, "env_key_not_recipient", &answers);
}

fn export_private_key(member: &Member) -> String {
    let argv = words(&["kapsaro", "key", "export", "--private", "--stdout"]);
    let mut child = member
        .command(Path::new("/"), &argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let passwords = format!("{ENV_KEY_PASSWORD}\n{ENV_KEY_PASSWORD}\n");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(passwords.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}
