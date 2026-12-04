// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::setup_init_env;
use crate::cli::common::{cmd, TEST_MEMBER_HANDLE};
use crate::test_utils::EnvGuard;
use predicates::prelude::*;
use serde_json::Value;
use std::fs;
use std::path::Path;

#[test]
fn test_init_invalid_github_user_before_ssh_resolution_fails() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_init_env();
    let missing_identity = home_dir.path().join("missing-identity");
    let member_dir = home_dir.path().join("keys").join(TEST_MEMBER_HANDLE);
    let workspace_member = workspace_dir
        .path()
        .join("members")
        .join("active")
        .join(format!("{TEST_MEMBER_HANDLE}.json"));

    cmd()
        .arg("init")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--github-user")
        .arg("alice/keys")
        .arg("--ssh-identity")
        .arg(&missing_identity)
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("GitHub login")
                .and(predicate::str::contains("SSH identity").not()),
        );

    assert!(
        !member_dir.exists(),
        "invalid login must not generate a key"
    );
    assert!(
        !member_dir.join("active").exists(),
        "invalid login must not activate a key"
    );
    assert!(
        !workspace_member.exists(),
        "invalid login must not register a workspace member"
    );
}

#[test]
fn test_init_with_debug_option_logs_crypto_trace() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_init_env();

    cmd()
        .arg("init")
        .arg("--debug")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg("debug@example.com")
        .env("KAPSARO_HOME", home_dir.path())
        .env("RUST_LOG", "warn")
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains("[CRYPTO] SSH: sign_sshsig"));
}

#[test]
fn test_init_with_rust_log_debug_logs_crypto_trace() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_init_env();

    cmd()
        .arg("init")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg("rust-log-debug@example.com")
        .env("KAPSARO_HOME", home_dir.path())
        .env("RUST_LOG", "debug")
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains("[CRYPTO] SSH: sign_sshsig"));
}

#[test]
fn test_init_with_verbose_option_does_not_log_crypto_trace() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_init_env();

    cmd()
        .arg("init")
        .arg("--verbose")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg("verbose@example.com")
        .env("KAPSARO_HOME", home_dir.path())
        .env("RUST_LOG", "warn")
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains("[CRYPTO] SSH: sign_sshsig").not());
}

#[test]
fn test_init_uses_existing_key() {
    // The guard is held for the lock, not the saved value: this test writes no
    // environment variable itself, but it spawns children that assert success
    // and then counts what they wrote, so a variable another test sets while
    // this one runs would reach those children through the inherited
    // environment and change what they do.
    let _guard = EnvGuard::new(&["KAPSARO_HOME"]);
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_init_env();

    cmd()
        .arg("key")
        .arg("new")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("-i")
        .arg(ssh_priv.to_str().unwrap())
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .success();

    let member_dir =
        kapsaro_core::test_support::storage::keystore::paths::get_keystore_root_from_base(
            home_dir.path(),
        )
        .join(TEST_MEMBER_HANDLE);
    let kids_before: Vec<_> = fs::read_dir(&member_dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_str().unwrap().to_string())
        .collect();

    assert_eq!(kids_before.len(), 1);

    cmd()
        .arg("init")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();

    let kids_after: Vec<_> = fs::read_dir(&member_dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_str().unwrap().to_string())
        .collect();

    assert_eq!(kids_after.len(), 1);
    assert_eq!(kids_before, kids_after);
}

fn registered_kem_key(workspace_dir: &Path) -> Value {
    let member_file = workspace_dir
        .join("members")
        .join("active")
        .join(format!("{TEST_MEMBER_HANDLE}.json"));
    let document: Value = serde_json::from_str(&fs::read_to_string(member_file).unwrap()).unwrap();
    document["protected"]["keys"]["kem"].clone()
}

#[test]
fn test_init_generates_hybrid_keys_by_default() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_init_env();

    cmd()
        .arg("init")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "  KEM: MLKEM768-X25519\n  Signature: MLDSA65-Ed25519-SHA512",
        ));

    let kem = registered_kem_key(workspace_dir.path());
    assert_eq!(kem["kty"], "AKP");
    assert_eq!(kem["alg"], "MLKEM768-X25519");
}

#[test]
fn test_init_no_pqc_generates_classical_keys() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_init_env();

    cmd()
        .arg("init")
        .arg("--no-pqc")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "  KEM: X25519\n  Signature: Ed25519",
        ));

    let kem = registered_kem_key(workspace_dir.path());
    assert_eq!(kem["kty"], "OKP");
    assert_eq!(kem["crv"], "X25519");
}

#[test]
fn test_init_no_pqc_keeps_an_existing_key_and_warns() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_init_env();
    cmd()
        .arg("key")
        .arg("new")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("-i")
        .arg(ssh_priv.to_str().unwrap())
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .success();

    cmd()
        .arg("init")
        .arg("--no-pqc")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "--no-pqc was not applied because an existing key is used",
        ));

    let kem = registered_kem_key(workspace_dir.path());
    assert_eq!(kem["kty"], "AKP");
}
