// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! E2E coverage for the mixed HPKE suite warnings and the master key rotation note.
//! Walks a workspace from X-Wing only, through an X25519 member, to a full migration.

use crate::cli::common::{
    assert_member_set_review_success, cmd, kapsaro_std_cmd, set_value_with_member_set_review,
    setup_workspace, BOB_MEMBER_HANDLE, TEST_MEMBER_HANDLE,
};
use crate::cli::user_safe_operations::{
    add_bob_to_incoming, approve_member_key, approve_rewrap_with_new_member, rewrap_std_command,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

const MIXED_WARNING_TAIL: &str = "is not protected against future quantum attacks because these recipients still use X25519 keys: bob@example.com";
const HISTORY_EXPOSURE_SENTENCE: &str =
    "Adding X25519 recipients keeps the current content key, so earlier versions of";
const ROTATION_NOTE_HEAD: &str = "Note: All recipients of";
const ROTATION_NOTE_TAIL: &str = "now use hybrid post-quantum keys. Earlier versions in Git history still hold this content key under X25519 wraps; run 'kapsaro rewrap --rotate-key' to replace it.";

struct Fixture {
    workspace: TempDir,
    home: TempDir,
    _ssh: TempDir,
    ssh_priv: PathBuf,
}

impl Fixture {
    fn secrets_file(&self) -> PathBuf {
        self.workspace.path().join("secrets").join("default.kvenc")
    }
}

fn set_alice_value(fixture: &Fixture, key: &str, value: &str) -> String {
    let mut command = kapsaro_std_cmd();
    command
        .args(["set", key, value, "--workspace"])
        .arg(fixture.workspace.path())
        .args(["--member-handle", TEST_MEMBER_HANDLE])
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv);
    assert_member_set_review_success(&mut command)
}

/// A workspace whose kv file was written by an X-Wing member, then joined by an
/// X25519 member. Returns the output of the rewrap that added the new member.
fn setup_workspace_with_x25519_member() -> (Fixture, String) {
    let (workspace, home, ssh, ssh_priv) = setup_workspace();
    set_value_with_member_set_review(
        workspace.path(),
        home.path(),
        &ssh_priv,
        "SERVICE_TOKEN",
        "token",
        Some(TEST_MEMBER_HANDLE),
        None,
    );
    let bob_public_key = home.path().join("bob-public.json");
    add_bob_to_incoming(&workspace, &home, &ssh_priv, &bob_public_key, &["--no-pqc"]);
    let rewrap_output = approve_rewrap_with_new_member(&workspace, &home, &ssh_priv);
    approve_member_key(
        &workspace,
        &home,
        &ssh_priv,
        BOB_MEMBER_HANDLE,
        TEST_MEMBER_HANDLE,
    );
    let fixture = Fixture {
        workspace,
        home,
        _ssh: ssh,
        ssh_priv,
    };
    (fixture, rewrap_output)
}

fn rotate_bob_to_xwing(fixture: &Fixture) {
    cmd()
        .args(["key", "new", "--member-handle", BOB_MEMBER_HANDLE, "-i"])
        .arg(&fixture.ssh_priv)
        .env("KAPSARO_HOME", fixture.home.path())
        .assert()
        .success();
    cmd()
        .args(["join", "--member-handle", BOB_MEMBER_HANDLE, "--workspace"])
        .arg(fixture.workspace.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv)
        .assert()
        .success();
}

fn rewrap_with_promotion(fixture: &Fixture, extra_args: &[&str]) -> String {
    let mut command = rewrap_std_command(
        fixture.workspace.path(),
        fixture.home.path(),
        &fixture.ssh_priv,
    );
    command.args(extra_args);
    let result = crate::cli::common::run_command_with_pty_script(
        &mut command,
        &[
            ("Accept?", b"y"),
            (
                "Update the trusted member set for this secret? [y/N]",
                b"y\r",
            ),
        ],
    );
    assert!(result.status.success(), "rewrap failed:\n{}", result.output);
    result.output
}

fn rewrap_reviewed(fixture: &Fixture, extra_args: &[&str]) -> String {
    let mut command = rewrap_std_command(
        fixture.workspace.path(),
        fixture.home.path(),
        &fixture.ssh_priv,
    );
    command.args(extra_args);
    assert_member_set_review_success(&mut command)
}

#[test]
fn test_adding_an_x25519_member_to_a_hybrid_kv_file_warns_about_history_e2e() {
    let (fixture, rewrap_output) = setup_workspace_with_x25519_member();

    assert!(
        rewrap_output.contains(MIXED_WARNING_TAIL),
        "{rewrap_output}"
    );
    assert!(
        rewrap_output.contains(HISTORY_EXPOSURE_SENTENCE),
        "{rewrap_output}"
    );
    assert!(
        !rewrap_output.contains(ROTATION_NOTE_HEAD),
        "{rewrap_output}"
    );
    let warning_at = rewrap_output.find(MIXED_WARNING_TAIL).unwrap();
    let prompt_at = rewrap_output
        .find("Trust this member set for this secret?")
        .expect("the rewrap asks for the member set review");
    assert!(
        warning_at < prompt_at,
        "the warnings come before the review prompt:\n{rewrap_output}"
    );
    drop(fixture);
}

#[test]
fn test_set_and_encrypt_warn_about_the_x25519_member_in_a_mixed_workspace_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();

    let set_output = set_alice_value(&fixture, "OTHER_TOKEN", "other");
    assert!(set_output.contains(MIXED_WARNING_TAIL), "{set_output}");
    assert!(
        !set_output.contains(HISTORY_EXPOSURE_SENTENCE),
        "{set_output}"
    );

    let plain = fixture.home.path().join("mixed.env");
    let encrypted = fixture.home.path().join("mixed.env.encrypted");
    fs::write(&plain, b"A=1\n").unwrap();
    let encrypt_output = crate::cli::common::encrypt_file_with_member_set_review(
        fixture.workspace.path(),
        fixture.home.path(),
        &fixture.ssh_priv,
        &plain,
        &encrypted,
        TEST_MEMBER_HANDLE,
    );
    assert!(
        encrypt_output.contains(MIXED_WARNING_TAIL),
        "{encrypt_output}"
    );
    assert!(
        encrypt_output.contains("mixed.env.encrypted is not protected"),
        "{encrypt_output}"
    );
    assert!(
        !encrypt_output.contains(ROTATION_NOTE_HEAD),
        "{encrypt_output}"
    );
}

#[test]
fn test_rewrap_after_the_last_x25519_key_is_replaced_prints_the_rotation_note_once_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    rotate_bob_to_xwing(&fixture);

    let migration_output = rewrap_with_promotion(&fixture, &[]);
    assert!(
        migration_output.contains(ROTATION_NOTE_HEAD)
            && migration_output.contains("default.kvenc now use hybrid"),
        "{migration_output}"
    );
    assert!(
        migration_output.contains(ROTATION_NOTE_TAIL),
        "{migration_output}"
    );
    assert!(
        !migration_output.contains(MIXED_WARNING_TAIL),
        "{migration_output}"
    );

    let rotate_output = rewrap_reviewed(&fixture, &["--rotate-key"]);
    assert!(
        !rotate_output.contains(ROTATION_NOTE_HEAD),
        "{rotate_output}"
    );
}

#[test]
fn test_quiet_rewrap_keeps_warnings_and_json_rewrap_keeps_stdout_clean_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();

    let quiet = rewrap_command(&fixture, &["--quiet"]).output().unwrap();
    let quiet_stderr = String::from_utf8_lossy(&quiet.stderr);
    assert!(quiet.status.success(), "{quiet_stderr}");
    assert!(quiet_stderr.contains(MIXED_WARNING_TAIL), "{quiet_stderr}");

    let json = rewrap_command(&fixture, &["--json"]).output().unwrap();
    let json_stderr = String::from_utf8_lossy(&json.stderr);
    let parsed: Value = serde_json::from_slice(&json.stdout).expect("stdout is one JSON document");
    assert_eq!(parsed["success"], true);
    assert!(json_stderr.contains(MIXED_WARNING_TAIL), "{json_stderr}");
    assert!(!String::from_utf8_lossy(&json.stdout).contains("quantum"));
}

fn rewrap_command(fixture: &Fixture, extra_args: &[&str]) -> assert_cmd::Command {
    let mut command = cmd();
    command
        .arg("rewrap")
        .args(extra_args)
        .args(["--workspace"])
        .arg(fixture.workspace.path())
        .args(["--member-handle", TEST_MEMBER_HANDLE])
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv);
    command
}

#[test]
fn test_quiet_rewrap_still_prints_the_rotation_note_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    rotate_bob_to_xwing(&fixture);

    let output = rewrap_with_promotion(&fixture, &["--quiet"]);

    assert!(output.contains(ROTATION_NOTE_TAIL), "{output}");
    assert!(!output.contains("Rewrapped:"), "{output}");
}

#[test]
fn test_inspect_and_doctor_report_the_suite_state_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    let kv_file = fixture.secrets_file();

    let inspect_json = cmd()
        .args(["inspect", "--json"])
        .arg(&kv_file)
        .output()
        .unwrap();
    let parsed: Value = serde_json::from_slice(&inspect_json.stdout).unwrap();
    assert_eq!(parsed["wrap_data"]["hybrid_protected"], false);
    assert_eq!(
        parsed["wrap_data"]["x25519_recipients"],
        serde_json::json!([BOB_MEMBER_HANDLE])
    );
    let inspect_text = cmd().arg("inspect").arg(&kv_file).output().unwrap();
    assert!(String::from_utf8_lossy(&inspect_text.stdout)
        .contains("Post-quantum: no (X25519 recipients: bob@example.com)"));

    let checks = doctor_checks(&fixture);
    let kem = find_check(&checks, "members.active.kem");
    assert_eq!(kem["status"], "ok");
    assert!(kem["message"].as_str().unwrap().contains(BOB_MEMBER_HANDLE));
    let suite = find_check(&checks, "artifact.hpke_suite");
    assert_eq!(suite["status"], "ok");
    assert!(suite["message"]
        .as_str()
        .unwrap()
        .contains(BOB_MEMBER_HANDLE));
}

#[test]
fn test_inspect_and_doctor_report_a_fully_hybrid_workspace_e2e() {
    let (workspace, home, ssh, ssh_priv) = setup_workspace();
    set_value_with_member_set_review(
        workspace.path(),
        home.path(),
        &ssh_priv,
        "SERVICE_TOKEN",
        "token",
        Some(TEST_MEMBER_HANDLE),
        None,
    );
    let kv_file = workspace.path().join("secrets").join("default.kvenc");

    let inspect_json = cmd()
        .args(["inspect", "--json"])
        .arg(&kv_file)
        .output()
        .unwrap();
    let parsed: Value = serde_json::from_slice(&inspect_json.stdout).unwrap();
    assert_eq!(parsed["wrap_data"]["hybrid_protected"], true);
    assert_eq!(
        parsed["wrap_data"]["x25519_recipients"],
        serde_json::json!([])
    );
    let inspect_text = cmd().arg("inspect").arg(&kv_file).output().unwrap();
    assert!(String::from_utf8_lossy(&inspect_text.stdout).contains("Post-quantum: yes"));

    let fixture = Fixture {
        workspace,
        home,
        _ssh: ssh,
        ssh_priv,
    };
    let checks = doctor_checks(&fixture);
    for id in ["members.active.kem", "artifact.hpke_suite"] {
        let check = find_check(&checks, id);
        assert_eq!(check["status"], "ok");
        assert!(check["message"].as_str().unwrap().contains("hybrid"));
    }
}

fn doctor_checks(fixture: &Fixture) -> Vec<Value> {
    let output = cmd()
        .args(["doctor", "--json", "--workspace"])
        .arg(fixture.workspace.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv)
        .output()
        .unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    value["checks"].as_array().unwrap().clone()
}

fn find_check<'a>(checks: &'a [Value], id: &str) -> &'a Value {
    checks
        .iter()
        .find(|check| check["id"] == id)
        .unwrap_or_else(|| panic!("doctor reported no {id} check"))
}

/// A fully hybrid kv file next to a second encrypted file. An X25519 member joins
/// and is promoted by a rewrap of the second file only, so the kv file still
/// holds wraps for the hybrid members alone.
fn setup_hybrid_kv_file_with_unprocessed_x25519_member() -> Fixture {
    let (workspace, home, ssh, ssh_priv) = setup_workspace();
    set_value_with_member_set_review(
        workspace.path(),
        home.path(),
        &ssh_priv,
        "SERVICE_TOKEN",
        "token",
        Some(TEST_MEMBER_HANDLE),
        None,
    );
    let plain = home.path().join("other.env");
    let other = home.path().join("other.env.encrypted");
    fs::write(&plain, b"A=1\n").unwrap();
    crate::cli::common::encrypt_file_with_member_set_review(
        workspace.path(),
        home.path(),
        &ssh_priv,
        &plain,
        &other,
        TEST_MEMBER_HANDLE,
    );
    let bob_public_key = home.path().join("bob-public.json");
    add_bob_to_incoming(&workspace, &home, &ssh_priv, &bob_public_key, &["--no-pqc"]);
    let fixture = Fixture {
        workspace,
        home,
        _ssh: ssh,
        ssh_priv,
    };
    let mut command = rewrap_std_command(
        fixture.workspace.path(),
        fixture.home.path(),
        &fixture.ssh_priv,
    );
    command.arg("--target").arg(&other);
    let result = crate::cli::common::run_command_with_pty_script(
        &mut command,
        &[
            ("Accept?", b"y"),
            ("Trust this member set for this secret? [y/N]", b"y\r"),
        ],
    );
    assert!(result.status.success(), "rewrap failed:\n{}", result.output);
    fixture
}

#[test]
fn test_set_adding_an_x25519_member_to_a_hybrid_kv_file_warns_about_history_e2e() {
    let fixture = setup_hybrid_kv_file_with_unprocessed_x25519_member();

    let output = set_alice_value(&fixture, "OTHER_TOKEN", "other");

    assert!(output.contains(MIXED_WARNING_TAIL), "{output}");
    assert!(output.contains(HISTORY_EXPOSURE_SENTENCE), "{output}");
    assert!(output.contains("become decryptable"), "{output}");
    assert!(!output.contains(ROTATION_NOTE_HEAD), "{output}");
    let inspected = cmd()
        .args(["inspect", "--json"])
        .arg(fixture.secrets_file())
        .output()
        .unwrap();
    let parsed: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(
        parsed["wrap_data"]["x25519_recipients"],
        serde_json::json!([BOB_MEMBER_HANDLE])
    );
}

fn set_command(fixture: &Fixture, extra_args: &[&str]) -> assert_cmd::Command {
    let mut command = cmd();
    command
        .args(["set", "QUIET_TOKEN", "quiet", "--workspace"])
        .arg(fixture.workspace.path())
        .args(["--member-handle", TEST_MEMBER_HANDLE])
        .args(extra_args)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv);
    command
}

fn import_command(fixture: &Fixture, extra_args: &[&str]) -> assert_cmd::Command {
    let dotenv = fixture.home.path().join("import.env");
    fs::write(&dotenv, b"IMPORTED=1\n").unwrap();
    let mut command = cmd();
    command
        .args(["import"])
        .arg(&dotenv)
        .args(["--workspace"])
        .arg(fixture.workspace.path())
        .args(["--member-handle", TEST_MEMBER_HANDLE])
        .args(extra_args)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv);
    command
}

fn encrypt_command(fixture: &Fixture, extra_args: &[&str]) -> std::process::Command {
    let plain = fixture.home.path().join("quiet.env");
    fs::write(&plain, b"A=1\n").unwrap();
    let mut command = kapsaro_std_cmd();
    command
        .arg("encrypt")
        .arg(&plain)
        .arg("--out")
        .arg(fixture.home.path().join("quiet.env.encrypted"))
        .args(["--workspace"])
        .arg(fixture.workspace.path())
        .args(["--member-handle", TEST_MEMBER_HANDLE])
        .args(extra_args)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv);
    command
}

#[test]
fn test_quiet_set_and_import_keep_the_mixed_warning_on_stderr_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    set_alice_value(&fixture, "SETTLE_TOKEN", "settle");

    for command in [
        set_command(&fixture, &["--quiet"]),
        import_command(&fixture, &["--quiet"]),
    ] {
        let mut command = command;
        let output = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains(MIXED_WARNING_TAIL), "{stderr}");
    }
}

#[test]
fn test_quiet_encrypt_keeps_the_mixed_warning_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    let mut command = encrypt_command(&fixture, &["--quiet"]);

    let output = assert_member_set_review_success(&mut command);

    assert!(output.contains(MIXED_WARNING_TAIL), "{output}");
}

#[test]
fn test_json_import_keeps_stdout_a_single_json_document_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    set_alice_value(&fixture, "SETTLE_TOKEN", "settle");

    let output = import_command(&fixture, &["--json"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "{stderr}");
    serde_json::from_slice::<Value>(&output.stdout).expect("stdout is one JSON document");
    assert!(stderr.contains(MIXED_WARNING_TAIL), "{stderr}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("quantum"));
}
