// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! E2E coverage for the mixed HPKE suite warnings and the master key rotation note.
//! Walks a workspace from X-Wing only, through an X25519 member, to a full migration.

use crate::cli::common::{
    add_bob_to_incoming, approve_rewrap_with_new_member, assert_member_set_review_success, cmd,
    encrypt_file_with_member_set_review, kapsaro_std_cmd, run_command_with_pty_script,
    setup_workspace_with_x25519_member, Fixture, BOB_MEMBER_HANDLE, TEST_MEMBER_HANDLE,
};
use serde_json::Value;
use std::fs;
use std::process::{Command as StdCommand, Output};

const MIXED_WARNING_TAIL: &str = "is not protected against future quantum attacks because these recipients still use X25519 keys: bob@example.com";
const HISTORY_EXPOSURE_SENTENCE: &str =
    "Adding X25519 recipients keeps the current content key, so earlier versions of";
const ROTATION_NOTE_HEAD: &str = "Note: All recipients of";
const ROTATION_NOTE_TAIL: &str = "now use hybrid post-quantum keys. Earlier versions in Git history still hold this content key under X25519 wraps; to replace it, run: kapsaro rewrap --rotate-key --target='";
const ROTATION_NOTE_END: &str = "default.kvenc'";

fn replace_bob_key(fixture: &Fixture, key_new_args: &[&str]) {
    cmd()
        .args(["key", "new"])
        .args(key_new_args)
        .args(["--member-handle", BOB_MEMBER_HANDLE, "-i"])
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
    let mut command = fixture.rewrap_command(extra_args);
    let result = run_command_with_pty_script(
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
    assert_member_set_review_success(&mut fixture.rewrap_command(extra_args))
}

fn rewrap_output(fixture: &Fixture, extra_args: &[&str]) -> Output {
    fixture.rewrap_command(extra_args).output().unwrap()
}

#[test]
fn test_adding_an_x25519_member_to_a_hybrid_kv_file_warns_about_the_mixed_suites_e2e() {
    let (fixture, rewrap_output) = setup_workspace_with_x25519_member();

    assert!(
        rewrap_output.contains(MIXED_WARNING_TAIL),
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

    let set_output = fixture.set_value("OTHER_TOKEN", "other");
    assert!(set_output.contains(MIXED_WARNING_TAIL), "{set_output}");

    let plain = fixture.home.path().join("mixed.env");
    let encrypted = fixture.home.path().join("mixed.env.encrypted");
    fs::write(&plain, b"A=1\n").unwrap();
    let encrypt_output = encrypt_file_with_member_set_review(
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
    replace_bob_key(&fixture, &[]);

    let migration_output = rewrap_with_promotion(&fixture, &[]);
    assert!(
        migration_output.contains(ROTATION_NOTE_HEAD)
            && migration_output.contains("default.kvenc now use hybrid"),
        "{migration_output}"
    );
    assert!(
        migration_output.contains(ROTATION_NOTE_TAIL)
            && migration_output.contains(ROTATION_NOTE_END),
        "{migration_output}"
    );
    assert_eq!(
        migration_output.matches(ROTATION_NOTE_HEAD).count(),
        1,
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

    let quiet = rewrap_output(&fixture, &["--quiet"]);
    let quiet_stderr = String::from_utf8_lossy(&quiet.stderr);
    assert!(quiet.status.success(), "{quiet_stderr}");
    assert!(quiet_stderr.contains(MIXED_WARNING_TAIL), "{quiet_stderr}");

    let json = rewrap_output(&fixture, &["--json"]);
    let json_stderr = String::from_utf8_lossy(&json.stderr);
    let parsed: Value = serde_json::from_slice(&json.stdout).expect("stdout is one JSON document");
    assert_eq!(parsed["success"], true);
    assert!(json_stderr.contains(MIXED_WARNING_TAIL), "{json_stderr}");
    assert!(!String::from_utf8_lossy(&json.stdout).contains("quantum"));
}

#[test]
fn test_quiet_rewrap_still_prints_the_rotation_note_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    replace_bob_key(&fixture, &[]);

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
    let fixture = Fixture::with_hybrid_kv_file();
    let kv_file = fixture.secrets_file();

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

    let checks = doctor_checks(&fixture);
    for id in ["members.active.kem", "artifact.hpke_suite"] {
        let check = find_check(&checks, id);
        assert_eq!(check["status"], "ok");
        assert!(check["message"].as_str().unwrap().contains("hybrid"));
    }
}

fn doctor_checks(fixture: &Fixture) -> Vec<Value> {
    let mut command = kapsaro_std_cmd();
    command.args(["doctor", "--json"]);
    let output = fixture.with_context(&mut command).output().unwrap();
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
    let fixture = Fixture::with_hybrid_kv_file();
    let plain = fixture.home.path().join("other.env");
    let other = fixture.home.path().join("other.env.encrypted");
    fs::write(&plain, b"A=1\n").unwrap();
    encrypt_file_with_member_set_review(
        fixture.workspace.path(),
        fixture.home.path(),
        &fixture.ssh_priv,
        &plain,
        &other,
        TEST_MEMBER_HANDLE,
    );
    let bob_public_key = fixture.home.path().join("bob-public.json");
    add_bob_to_incoming(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        &bob_public_key,
        &["--no-pqc"],
    );
    approve_rewrap_with_new_member(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        &["--target", other.to_str().unwrap()],
    );
    fixture
}

#[test]
fn test_writes_to_a_kv_file_wait_for_the_rewrap_that_adds_a_new_member_e2e() {
    let fixture = setup_hybrid_kv_file_with_unprocessed_x25519_member();
    let before = fs::read(fixture.secrets_file()).unwrap();

    let mut unset = kapsaro_std_cmd();
    unset.args(["unset", "SERVICE_TOKEN", "--force"]);
    fixture.with_context(&mut unset);
    for mut command in [
        set_command(&fixture, &[]),
        import_command(&fixture, &[]),
        unset,
    ] {
        let output = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(BOB_MEMBER_HANDLE), "{stderr}");
        assert!(
            stderr.contains("The artifact must be rewrapped before writing."),
            "{stderr}"
        );
        assert_eq!(fs::read(fixture.secrets_file()).unwrap(), before);
    }

    rewrap_reviewed(
        &fixture,
        &["--target", fixture.secrets_file().to_str().unwrap()],
    );
    let output = fixture.set_value("OTHER_TOKEN", "other");

    assert!(output.contains(MIXED_WARNING_TAIL), "{output}");
    assert!(!output.contains(HISTORY_EXPOSURE_SENTENCE), "{output}");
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

fn set_command(fixture: &Fixture, extra_args: &[&str]) -> StdCommand {
    let mut command = kapsaro_std_cmd();
    command
        .args(["set", "QUIET_TOKEN", "quiet"])
        .args(extra_args);
    fixture.with_context(&mut command);
    command
}

fn import_command(fixture: &Fixture, extra_args: &[&str]) -> StdCommand {
    let dotenv = fixture.home.path().join("import.env");
    fs::write(&dotenv, b"IMPORTED=1\n").unwrap();
    let mut command = kapsaro_std_cmd();
    command.arg("import").arg(&dotenv).args(extra_args);
    fixture.with_context(&mut command);
    command
}

fn encrypt_command(fixture: &Fixture, extra_args: &[&str]) -> StdCommand {
    let plain = fixture.home.path().join("quiet.env");
    fs::write(&plain, b"A=1\n").unwrap();
    let mut command = kapsaro_std_cmd();
    command
        .arg("encrypt")
        .arg(&plain)
        .arg("--out")
        .arg(fixture.home.path().join("quiet.env.encrypted"))
        .args(extra_args);
    fixture.with_context(&mut command);
    command
}

#[test]
fn test_quiet_set_and_import_keep_the_mixed_warning_on_stderr_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    fixture.set_value("SETTLE_TOKEN", "settle");

    for mut command in [
        set_command(&fixture, &["--quiet"]),
        import_command(&fixture, &["--quiet"]),
    ] {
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
    fixture.set_value("SETTLE_TOKEN", "settle");

    let output = import_command(&fixture, &["--json"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "{stderr}");
    serde_json::from_slice::<Value>(&output.stdout).expect("stdout is one JSON document");
    assert!(stderr.contains(MIXED_WARNING_TAIL), "{stderr}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("quantum"));
}

const KEY_REPLACEMENT_NOTE_HEAD: &str =
    "keeps its content key (MK) although the keys of these recipients were replaced";
const KEY_REPLACEMENT_NOTE_TAIL: &str = "replaced: bob@example.com.";

#[test]
fn test_rewrap_after_an_x25519_key_is_replaced_by_x25519_prints_the_key_replacement_note_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    replace_bob_key(&fixture, &["--no-pqc"]);

    let output = rewrap_with_promotion(&fixture, &[]);

    assert_eq!(
        output.matches(KEY_REPLACEMENT_NOTE_HEAD).count(),
        1,
        "{output}"
    );
    assert!(output.contains(KEY_REPLACEMENT_NOTE_TAIL), "{output}");
    assert!(!output.contains(ROTATION_NOTE_HEAD), "{output}");
}

#[test]
fn test_rewrap_after_the_migration_to_x_wing_prints_only_the_rotation_note_e2e() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    replace_bob_key(&fixture, &[]);

    let output = rewrap_with_promotion(&fixture, &[]);

    assert!(output.contains(ROTATION_NOTE_HEAD), "{output}");
    assert!(!output.contains(KEY_REPLACEMENT_NOTE_HEAD), "{output}");
}

fn entry_tokens(path: &std::path::Path) -> Vec<(String, String)> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with(':'))
        .filter_map(|line| line.split_once(' '))
        .map(|(key, token)| (key.to_string(), token.to_string()))
        .collect()
}

#[test]
fn test_rewrap_adding_a_member_encrypts_every_kv_entry_again_e2e() {
    let fixture = Fixture::with_hybrid_kv_file();
    let before = entry_tokens(&fixture.secrets_file());
    assert!(!before.is_empty());
    let bob_public_key = fixture.home.path().join("bob-public.json");
    add_bob_to_incoming(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        &bob_public_key,
        &["--no-pqc"],
    );
    approve_rewrap_with_new_member(&fixture.workspace, &fixture.home, &fixture.ssh_priv, &[]);

    let after = entry_tokens(&fixture.secrets_file());

    assert_eq!(
        before.iter().map(|(key, _)| key).collect::<Vec<_>>(),
        after.iter().map(|(key, _)| key).collect::<Vec<_>>()
    );
    for ((key, old), (_, new)) in before.iter().zip(&after) {
        assert_ne!(old, new, "entry {key} must be encrypted under a new key");
    }
}
