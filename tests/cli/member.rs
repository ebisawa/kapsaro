// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for member list/show/remove/add commands

use crate::cli::common::{
    cmd, encrypt_file_with_member_set_review, setup_workspace, ALICE_MEMBER_HANDLE,
    BOB_MEMBER_HANDLE, TEST_MEMBER_HANDLE,
};
use crate::test_utils::{
    save_active_public_key_to_workspace, setup_trust_store_for_workspace,
    update_active_private_key_expires_at,
};
use kapsaro_core::test_support::helpers::kid::format_kid_display;
use kapsaro_test_support::crypto_context::setup_member_key_context;
use kapsaro_test_support::fixture::setup_test_workspace;
use kapsaro_test_support::trust_store_state::{
    build_known_key, save_trust_store_signed_by_key_context,
};
use predicates::prelude::*;
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

fn save_tampered_member_file(member_file: &std::path::Path, tamper: impl FnOnce(&mut Value)) {
    let mut value: Value = serde_json::from_str(&fs::read_to_string(member_file).unwrap()).unwrap();
    tamper(&mut value);
    fs::write(member_file, serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

fn copy_fresh_public_key(temp_key_file: &std::path::Path) {
    let (other_workspace_dir, _other_home_dir, _other_ssh_temp, _other_ssh_priv) =
        setup_workspace();
    let other_active_key_path = other_workspace_dir
        .path()
        .join("members")
        .join("active")
        .join(format!("{}.json", TEST_MEMBER_HANDLE));
    fs::copy(other_active_key_path, temp_key_file).unwrap();
}

fn fixture_ssh_key_path(temp_dir: &TempDir) -> std::path::PathBuf {
    temp_dir.path().join(".ssh").join("test_ed25519")
}

fn active_member_kid(workspace_dir: &std::path::Path, member_handle: &str) -> String {
    let member_file = workspace_dir
        .join("members")
        .join("active")
        .join(format!("{}.json", member_handle));
    let value: Value = serde_json::from_str(&fs::read_to_string(member_file).unwrap()).unwrap();
    value["protected"]["kid"].as_str().unwrap().to_string()
}

// ============================================================================
// member list
// ============================================================================

#[test]
fn test_member_list_shows_initialized_member() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let kid = active_member_kid(workspace_dir.path(), TEST_MEMBER_HANDLE);
    let kid_display = format_kid_display(&kid).unwrap();

    cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains(TEST_MEMBER_HANDLE))
        .stdout(predicate::str::contains(kid_display));
}

#[test]
fn test_member_list_with_explicit_workspace_does_not_require_home() {
    let (workspace_dir, _home_dir, _ssh_temp, _ssh_priv) = setup_workspace();

    cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env_remove("HOME")
        .env_remove("KAPSARO_HOME")
        .env_remove("KAPSARO_WORKSPACE")
        .assert()
        .success()
        .stdout(predicate::str::contains(TEST_MEMBER_HANDLE));
}

#[test]
fn test_member_list_json_output() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let assert = cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--json")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("member list --json should output valid JSON");

    let active = parsed["members"]["active"]
        .as_array()
        .expect("members.active should be an array");
    assert!(
        !active.is_empty(),
        "active array should contain the initialized member"
    );
    assert!(
        active[0]["protected"]["kid"].as_str().is_some(),
        "active member document should include protected.kid"
    );
}

#[test]
fn test_member_list_empty_workspace() {
    let workspace_dir = TempDir::new().unwrap();
    let home_dir = TempDir::new().unwrap();

    // Create workspace directory structure without running init
    // Workspace validation requires members/active/ subdirectory
    fs::create_dir_all(workspace_dir.path().join("members").join("active")).unwrap();
    fs::create_dir_all(workspace_dir.path().join("secrets")).unwrap();

    cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("No members found"));
}

#[test]
fn test_member_list_json_empty_workspace_outputs_empty_arrays() {
    let workspace_dir = TempDir::new().unwrap();
    let home_dir = TempDir::new().unwrap();
    fs::create_dir_all(workspace_dir.path().join("members").join("active")).unwrap();
    fs::create_dir_all(workspace_dir.path().join("secrets")).unwrap();

    let assert = cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--json")
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("member list JSON should parse");

    assert_eq!(parsed["members"]["active"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["members"]["incoming"].as_array().unwrap().len(), 0);
}

#[test]
fn test_member_list_json_skips_invalid_member_file() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let incoming_dir = workspace_dir.path().join("members").join("incoming");
    fs::create_dir_all(&incoming_dir).unwrap();
    let incoming_file = incoming_dir.join("broken@example.com.json");
    let active_key_path = workspace_dir
        .path()
        .join("members")
        .join("active")
        .join(format!("{}.json", TEST_MEMBER_HANDLE));
    fs::copy(&active_key_path, &incoming_file).unwrap();
    save_tampered_member_file(&incoming_file, |value| {
        value["protected"]["expires_at"] = Value::String("2030-01-01T00:00:00Z".to_string());
    });

    let assert = cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--json")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(parsed["members"]["active"].as_array().is_some());
    assert!(parsed["members"]["incoming"].as_array().is_some());

    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(stderr.contains("Skipping invalid member file"));
}

// ============================================================================
// member show
// ============================================================================

#[test]
fn test_member_show_displays_public_key() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    cmd()
        .arg("member")
        .arg("show")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "\u{25CF} {}",
            TEST_MEMBER_HANDLE
        )))
        .stdout(predicate::str::contains("\nStatus\n"))
        .stdout(predicate::str::contains("  Membership  :"))
        .stdout(predicate::str::contains("  Verification:"))
        .stdout(predicate::str::contains("\nKey  "))
        .stdout(predicate::str::contains("  Algorithm   :"))
        .stdout(predicate::str::contains("\nSSH Attestation\n"))
        .stdout(predicate::str::contains("  Fingerprint : SHA256:"))
        .stdout(predicate::str::contains("\nIdentity\n").not())
        .stdout(predicate::str::contains("Public Key").not());
}

#[test]
fn test_member_show_with_explicit_workspace_ignores_broken_global_config() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    fs::write(home_dir.path().join("config.toml"), "workspace = [").unwrap();

    cmd()
        .arg("member")
        .arg("show")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env_remove("KAPSARO_WORKSPACE")
        .assert()
        .success()
        .stdout(predicate::str::contains(TEST_MEMBER_HANDLE));
}

#[test]
fn test_member_list_reports_broken_config_when_workspace_falls_back_to_config() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    fs::write(home_dir.path().join("config.toml"), "workspace = [").unwrap();

    cmd()
        .arg("member")
        .arg("list")
        .current_dir(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env_remove("KAPSARO_WORKSPACE")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Invalid TOML in config file"));
}

#[test]
fn test_member_show_reports_verification_warning() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[TEST_MEMBER_HANDLE]);
    update_active_private_key_expires_at(
        temp_dir.path(),
        TEST_MEMBER_HANDLE,
        "2020-01-01T00:00:00Z",
    );
    save_active_public_key_to_workspace(temp_dir.path(), &workspace_dir, TEST_MEMBER_HANDLE)
        .unwrap();

    cmd()
        .arg("member")
        .arg("show")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&workspace_dir)
        .env("KAPSARO_HOME", temp_dir.path())
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&temp_dir))
        .assert()
        .success()
        .stdout(predicate::str::contains("Verification: expired"))
        .stderr(predicate::str::contains("has expired"));
}

#[test]
fn test_member_show_json_wraps_public_key_document() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let assert = cmd()
        .arg("member")
        .arg("show")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--json")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let parsed: Value = serde_json::from_str(&stdout).expect("member show JSON should parse");

    assert_eq!(
        parsed["member"]["protected"]["subject_handle"],
        TEST_MEMBER_HANDLE
    );
    assert!(parsed["member"]["protected"]["kid"].as_str().is_some());
}

#[test]
fn test_member_show_unknown_member_fails() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    cmd()
        .arg("member")
        .arg("show")
        .arg("nonexistent@example.com")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure();
}

#[test]
fn test_member_verify_approve_requires_manual_confirmation_non_interactive() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);

    cmd()
        .arg("member")
        .arg("verify")
        .arg("--approve")
        .arg(BOB_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&workspace_dir)
        .env("KAPSARO_HOME", temp_dir.path())
        .env("KAPSARO_MEMBER_HANDLE", ALICE_MEMBER_HANDLE)
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&temp_dir))
        .assert()
        .failure()
        .stderr(predicate::str::contains("interactive confirmation"));
}

#[test]
fn test_member_verify_approve_debug_logs_candidate_verification() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);

    cmd()
        .arg("member")
        .arg("verify")
        .arg("--approve")
        .arg("--debug")
        .arg(BOB_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&workspace_dir)
        .env("RUST_LOG", "warn")
        .env("KAPSARO_HOME", temp_dir.path())
        .env("KAPSARO_MEMBER_HANDLE", ALICE_MEMBER_HANDLE)
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&temp_dir))
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "[MEMBER] approve: verify candidate public keys",
        ))
        .stderr(predicate::str::contains(
            "[VERIFY] PublicKey: verify self-signature",
        ))
        .stderr(predicate::str::contains("interactive confirmation"));
}

#[test]
fn test_member_verify_approve_accepts_member_handle_option_for_trust_store_owner() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    fs::remove_file(temp_dir.path().join("config.toml")).unwrap();

    cmd()
        .arg("member")
        .arg("verify")
        .arg("--approve")
        .arg(BOB_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&workspace_dir)
        .env("KAPSARO_HOME", temp_dir.path().to_str().unwrap())
        .env_remove("KAPSARO_MEMBER_HANDLE")
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&temp_dir))
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Specify a member handle with --member-handle",
        ));

    cmd()
        .arg("member")
        .arg("verify")
        .arg("--approve")
        .arg("--member-handle")
        .arg(ALICE_MEMBER_HANDLE)
        .arg(BOB_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&workspace_dir)
        .env("KAPSARO_HOME", temp_dir.path().to_str().unwrap())
        .env_remove("KAPSARO_MEMBER_HANDLE")
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&temp_dir))
        .assert()
        .failure()
        .stderr(predicate::str::contains("interactive confirmation"))
        .stderr(predicate::str::contains("Specify a member handle with --member-handle").not());
}

#[test]
fn test_member_verify_approve_hides_already_known_results() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );

    cmd()
        .arg("member")
        .arg("verify")
        .arg("--approve")
        .arg(BOB_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&workspace_dir)
        .env("KAPSARO_HOME", temp_dir.path())
        .env("KAPSARO_MEMBER_HANDLE", ALICE_MEMBER_HANDLE)
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&temp_dir))
        .assert()
        .success()
        .stderr(predicate::str::contains("No members require approval"))
        .stderr(predicate::str::contains(BOB_MEMBER_HANDLE).not())
        .stderr(predicate::str::contains("already known").not())
        .stderr(predicate::str::contains("Approved ").not());
}

#[test]
fn test_member_verify_approve_json_skips_already_known_results() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );

    let assert = cmd()
        .arg("member")
        .arg("verify")
        .arg("--approve")
        .arg(BOB_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&workspace_dir)
        .arg("--json")
        .env("KAPSARO_HOME", temp_dir.path())
        .env("KAPSARO_MEMBER_HANDLE", ALICE_MEMBER_HANDLE)
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&temp_dir))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let json_start = stdout
        .find('{')
        .expect("member verify --approve --json should include JSON object");
    let parsed: serde_json::Value = serde_json::from_str(&stdout[json_start..])
        .expect("member verify --approve --json should output JSON");

    assert_eq!(parsed["results"], serde_json::json!([]));

    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        !stderr.contains(BOB_MEMBER_HANDLE),
        "unexpected stderr: {}",
        stderr
    );
}

// ============================================================================
// member remove
// ============================================================================

#[test]
fn test_member_remove_removes_from_workspace() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    // Confirm the member exists before removal
    cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains(TEST_MEMBER_HANDLE));

    // Remove the member with --force
    cmd()
        .arg("member")
        .arg("remove")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--force")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();

    cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::is_empty().not());
}

#[test]
fn test_member_remove_without_force_in_non_interactive_mode_fails() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    cmd()
        .arg("member")
        .arg("remove")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("Member removal requires --force."))
        .stderr(predicate::str::contains("Reason: non-interactive mode."));

    cmd()
        .arg("member")
        .arg("list")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stdout(predicate::str::contains(TEST_MEMBER_HANDLE));
}

#[test]
fn test_member_remove_nonexistent_fails() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    cmd()
        .arg("member")
        .arg("remove")
        .arg("nonexistent@example.com")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--force")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure();
}

#[test]
fn test_member_remove_warns_on_tampered_artifact_but_continues() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let input_file = home_dir.path().join("member-remove.txt");
    let encrypted_file = workspace_dir
        .path()
        .join("secrets")
        .join("member-remove.json");
    fs::write(&input_file, b"member remove preview").unwrap();

    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    let mut value: Value =
        serde_json::from_str(&fs::read_to_string(&encrypted_file).unwrap()).unwrap();
    value["protected"]["updated_at"] = Value::String("2026-01-01T00:00:01Z".to_string());
    fs::write(
        &encrypted_file,
        serde_json::to_string_pretty(&value).unwrap(),
    )
    .unwrap();

    cmd()
        .arg("member")
        .arg("remove")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--force")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains("member-remove.json"))
        .stderr(predicate::str::contains("Signature verification failed"));
}

#[test]
fn test_member_remove_debug_logs_artifact_scan() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let input_file = home_dir.path().join("member-remove-debug.txt");
    let encrypted_file = workspace_dir
        .path()
        .join("secrets")
        .join("member-remove-debug.json");
    fs::write(&input_file, b"member remove debug preview").unwrap();

    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    cmd()
        .arg("member")
        .arg("remove")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--debug")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--force")
        .env("RUST_LOG", "warn")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "[MEMBER] remove scan: verify artifact",
        ))
        .stderr(predicate::str::contains(
            "[VERIFY] MLDSA65-Ed25519-SHA512: verify_artifact_bytes",
        ))
        .stderr(predicate::str::contains("member remove debug preview").not());
}

// ============================================================================
// member add
// ============================================================================

#[test]
fn test_member_add_places_in_incoming() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let temp_dir = TempDir::new().unwrap();
    let temp_key_file = temp_dir.path().join("pubkey.json");
    copy_fresh_public_key(&temp_key_file);

    cmd()
        .arg("member")
        .arg("add")
        .arg(&temp_key_file)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains("Added member"));
}

#[test]
fn test_member_add_invalid_file_fails() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let temp_dir = TempDir::new().unwrap();
    let temp_key_file = temp_dir.path().join("invalid.json");
    fs::write(&temp_key_file, "not json").unwrap();

    cmd()
        .arg("member")
        .arg("add")
        .arg(&temp_key_file)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure();
}

#[test]
fn test_member_add_duplicate_without_force_fails() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let temp_dir = TempDir::new().unwrap();
    let temp_key_file = temp_dir.path().join("pubkey.json");
    copy_fresh_public_key(&temp_key_file);

    // First add succeeds
    cmd()
        .arg("member")
        .arg("add")
        .arg(&temp_key_file)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();

    // Second add without --force fails
    cmd()
        .arg("member")
        .arg("add")
        .arg(&temp_key_file)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure();
}

#[test]
fn test_member_verify_reports_offline_invalid_member() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let incoming_dir = workspace_dir.path().join("members").join("incoming");
    fs::create_dir_all(&incoming_dir).unwrap();
    let incoming_file = incoming_dir.join("broken@example.com.json");
    let active_key_path = workspace_dir
        .path()
        .join("members")
        .join("active")
        .join(format!("{}.json", TEST_MEMBER_HANDLE));
    fs::copy(&active_key_path, &incoming_file).unwrap();
    save_tampered_member_file(&incoming_file, |value| {
        value["protected"]["identity"]["attestation"]["sig"] = Value::String("broken".to_string());
    });

    cmd()
        .arg("member")
        .arg("verify")
        .arg("broken@example.com")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("not found in active/"));
}

#[test]
fn test_member_verify_ignores_invalid_incoming_member_when_verifying_all() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let incoming_dir = workspace_dir.path().join("members").join("incoming");
    fs::create_dir_all(&incoming_dir).unwrap();
    let incoming_file = incoming_dir.join("broken@example.com.json");
    let active_key_path = workspace_dir
        .path()
        .join("members")
        .join("active")
        .join(format!("{}.json", TEST_MEMBER_HANDLE));
    fs::copy(&active_key_path, &incoming_file).unwrap();
    save_tampered_member_file(&incoming_file, |value| {
        value["protected"]["identity"]["attestation"]["sig"] = Value::String("broken".to_string());
    });

    let assert = cmd()
        .arg("member")
        .arg("verify")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--json")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(parsed["results"].as_array().is_some());
}

/// Build a `member verify` command that reads Alice's side of a fixture workspace.
fn member_verify_cmd(home: &TempDir, workspace_dir: &std::path::Path) -> assert_cmd::Command {
    let mut command = cmd();
    command
        .args(["member", "verify", "--workspace"])
        .arg(workspace_dir)
        .env("KAPSARO_HOME", home.path())
        .env("KAPSARO_MEMBER_HANDLE", ALICE_MEMBER_HANDLE)
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(home));
    command
}

fn setup_workspace_with_tampered_bob() -> (TempDir, std::path::PathBuf) {
    let (home, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let bob_file = workspace_dir.join(format!("members/active/{BOB_MEMBER_HANDLE}.json"));
    save_tampered_member_file(&bob_file, |value| {
        value["protected"]["expires_at"] = Value::String("2099-01-01T00:00:00Z".to_string());
    });
    (home, workspace_dir)
}

#[test]
fn test_member_verify_fails_when_one_of_the_members_fails_verification() {
    let (home, workspace_dir) = setup_workspace_with_tampered_bob();

    member_verify_cmd(&home, &workspace_dir)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(ALICE_MEMBER_HANDLE))
        .stderr(predicate::str::contains("Offline verification failed"))
        .stderr(predicate::str::contains(
            "Verified 0/2 members, 1 skipped, 1 failed",
        ));
}

#[test]
fn test_member_verify_json_reports_every_member_when_one_fails() {
    let (home, workspace_dir) = setup_workspace_with_tampered_bob();

    let assert = member_verify_cmd(&home, &workspace_dir)
        .arg("--json")
        .assert()
        .code(1);

    let parsed: Value = serde_json::from_slice(&assert.get_output().stdout).unwrap();
    let statuses = parsed["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| {
            (
                result["member_handle"].as_str().unwrap(),
                result["status"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        statuses,
        [
            (ALICE_MEMBER_HANDLE, "skipped"),
            (BOB_MEMBER_HANDLE, "failed")
        ]
    );
}

#[test]
fn test_member_verify_succeeds_when_members_have_no_github_account() {
    let (home, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);

    member_verify_cmd(&home, &workspace_dir)
        .assert()
        .success()
        .stderr(predicate::str::contains("Verified 0/2 members, 2 skipped"));
}

#[test]
fn test_member_verify_approve_fails_when_a_key_contradicts_the_trust_store() {
    let (home, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&home, ALICE_MEMBER_HANDLE, None);
    let recorded_at = "2026-01-01T00:00:00Z";
    let bob_kid = active_member_kid(&workspace_dir, BOB_MEMBER_HANDLE);
    save_trust_store_signed_by_key_context(
        home.path(),
        ALICE_MEMBER_HANDLE,
        recorded_at,
        vec![build_known_key(
            &bob_kid,
            "carol@example.com",
            Some(recorded_at),
        )],
        Vec::new(),
        &key_ctx,
    );

    member_verify_cmd(&home, &workspace_dir)
        .args(["--approve", BOB_MEMBER_HANDLE])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("Integrity anomaly"))
        .stderr(predicate::str::contains("Approved 0/1 members"));
}

#[cfg(unix)]
#[test]
fn test_member_verify_approve_reviews_a_repeated_handle_once() {
    use crate::cli::common::{kapsaro_std_cmd, run_command_with_pty};

    let (home, workspace) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let mut command = kapsaro_std_cmd();
    command
        .args(["member", "verify", "--approve", "--member-handle"])
        .arg(ALICE_MEMBER_HANDLE)
        .args([BOB_MEMBER_HANDLE, BOB_MEMBER_HANDLE])
        .arg("--workspace")
        .arg(&workspace)
        .env("KAPSARO_HOME", home.path())
        .env("KAPSARO_SSH_IDENTITY", fixture_ssh_key_path(&home));

    let result = run_command_with_pty(&mut command, "Approve this key?", b"y\r");

    assert!(result.status.success(), "{}", result.output);
    assert!(
        result.output.contains("Approved 1/1 members"),
        "{}",
        result.output
    );
}
