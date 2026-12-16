// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::cli::common::{cmd, setup_secret_home, setup_workspace, TEST_MEMBER_HANDLE};
use predicates::prelude::*;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_doctor_unused_workspaces_are_not_applicable_in_json_and_text() {
    let user_home = TempDir::new().unwrap();
    let cwd = TempDir::new().unwrap();
    let local = TempDir::new().unwrap();
    for json in [false, true] {
        let mut command = cmd();
        command
            .arg("doctor")
            .arg("--home")
            .arg(local.path())
            .env("HOME", user_home.path())
            .env_remove("KAPSARO_WORKSPACE")
            .current_dir(cwd.path());
        if json {
            command.arg("--json");
        }
        // The local state home holds no keystore, which must be fixed.
        let output = command.assert().code(1).get_output().stdout.clone();
        if json {
            let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(
                value["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|check| check["id"] == "workspace.resolve"
                        && check["result"] == "not_applicable")
                    .count(),
                2
            );
        } else {
            let output = String::from_utf8(output).unwrap();
            assert!(output.contains("global_workspace:"));
            assert!(!output.contains("Workspace is not in use"), "{output}");
        }
    }
}

fn assert_doctor_workspace_source(mut command: assert_cmd::Command, source: &str, exit_code: i32) {
    let output = command.assert().code(exit_code).get_output().stdout.clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(value["checks"].as_array().unwrap().iter().any(|check| {
        check["id"] == "workspace.resolve"
            && check["message"] == format!("Workspace resolved from {source}")
    }));
}

#[test]
fn test_doctor_missing_trust_store_does_not_fail() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();

    cmd()
        .arg("doctor")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        .success()
        .stdout(predicate::str::contains("Status: Ready"));
}

#[test]
fn test_doctor_debug_logs_local_state_without_password_env_name() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();

    let result = cmd()
        .arg("doctor")
        .arg("--debug")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("RUST_LOG", "warn")
        .assert()
        .success()
        .stderr(predicate::str::contains("[DOCTOR] local state: start"))
        .stderr(predicate::str::contains(
            "[DOCTOR] local state: inspect active key",
        ))
        .stderr(predicate::str::contains("KAPSARO_KEY_PASSWORD").not());
    let report: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(report["exit_code"], 0);
}

#[test]
fn test_doctor_json_missing_trust_store_is_not_applicable() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["exit_code"], 0);
    assert!(value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["id"] == "trust_store.present" && check["result"] == "not_applicable"));
}

#[test]
fn test_doctor_resolves_workspace_in_cli_environment_config_auto_order() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let invalid_workspace = home_dir.path().join("lower-priority-workspace");
    fs::write(home_dir.path().join("config.toml"), "workspace = [\n").unwrap();

    let mut cli = cmd();
    cli.arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_WORKSPACE", &invalid_workspace);
    assert_doctor_workspace_source(cli, "CLI option", 1);

    let mut environment = cmd();
    environment
        .arg("doctor")
        .arg("--json")
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_WORKSPACE", workspace_dir.path());
    assert_doctor_workspace_source(environment, "environment variable", 1);

    fs::write(
        home_dir.path().join("config.toml"),
        format!(
            "member_handle = \"{TEST_MEMBER_HANDLE}\"\nworkspace = \"{}\"\n",
            workspace_dir.path().display()
        ),
    )
    .unwrap();
    let mut config = cmd();
    config
        .arg("doctor")
        .arg("--json")
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env_remove("KAPSARO_WORKSPACE");
    assert_doctor_workspace_source(config, "global configuration", 0);

    fs::write(
        home_dir.path().join("config.toml"),
        format!("member_handle = \"{TEST_MEMBER_HANDLE}\"\n"),
    )
    .unwrap();
    let auto_root = TempDir::new().unwrap();
    let auto_workspace = auto_root.path().join(".kapsaro");
    fs::rename(workspace_dir.path(), &auto_workspace).unwrap();
    let mut automatic = cmd();
    automatic
        .current_dir(auto_root.path())
        .arg("doctor")
        .arg("--json")
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env_remove("KAPSARO_WORKSPACE");
    assert_doctor_workspace_source(automatic, "auto-detection", 0);
}

#[test]
fn test_doctor_incomplete_workspace_fails() {
    let workspace = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    fs::create_dir_all(workspace.path().join("members/active")).unwrap();

    cmd()
        .arg("doctor")
        .arg("--workspace")
        .arg(workspace.path())
        .arg("--home")
        .arg(home.path())
        .arg("--member-handle")
        .arg("alice@example.com")
        .arg("--verbose")
        .assert()
        .failure()
        .stdout(predicate::str::contains("Status: Not ready"))
        .stdout(predicate::str::contains("workspace.structure"));
}

/// A suggested command repeats the home, member and workspace named on the
/// command line, so that copying it acts on what was diagnosed.
#[test]
fn test_doctor_suggests_commands_for_the_selected_home_member_and_workspace() {
    let (workspace_dir, _home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let empty_home = setup_secret_home();

    let output = cmd()
        .arg("doctor")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(empty_home.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let text = String::from_utf8(output).unwrap();
    let join = format!(
        "Run: kapsaro join --home {} -m {TEST_MEMBER_HANDLE} -w {}",
        empty_home.path().display(),
        workspace_dir.path().display()
    );
    assert!(text.contains(&join), "{text}");
}

/// The permissions the command names as findings stay out of the warning
/// stream, so each one is reported exactly once.
#[cfg(unix)]
#[test]
fn test_doctor_keeps_the_permission_findings_out_of_stderr() {
    use std::os::unix::fs::PermissionsExt;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    fs::set_permissions(
        home_dir.path().join("keys"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    cmd()
        .arg("doctor")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--verbose")
        .assert()
        .code(0)
        .stdout(predicate::str::contains("local_state.permissions"))
        .stderr(predicate::str::is_empty());
}

/// A local state root selected through a symlink is a supported setup, so the
/// report is clean and names the path the operator gave.
#[cfg(unix)]
#[test]
fn test_doctor_diagnoses_a_symlinked_home() {
    use std::os::unix::fs::symlink;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let links = TempDir::new().unwrap();
    let selected_home = links.path().join("selected-home");
    symlink(home_dir.path(), &selected_home).unwrap();

    cmd()
        .arg("doctor")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(&selected_home)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--verbose")
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            selected_home.display().to_string(),
        ))
        .stderr(predicate::str::is_empty());
}

/// A root that never opened leaves the tree uninspected, so the check reports
/// that it did not run instead of passing an unscanned tree as owner-only.
#[cfg(unix)]
#[test]
fn test_doctor_skips_the_permission_check_when_the_home_is_absent() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let absent_home = home_dir.path().join("absent-home");

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(&absent_home)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(
        value["checks"].as_array().unwrap().iter().any(|check| {
            check["id"] == "local_state.permissions"
                && check["result"] == "not_checked"
                && check["message"] == "Local state permissions were not checked"
        }),
        "{value:#}"
    );
}

/// Entry names come from the filesystem, so one of them can hold the separator
/// the reported line is read with. The machine-readable output keeps each name
/// on its own, and nothing there invites splitting a line back apart.
#[test]
fn test_doctor_json_lists_ignored_keystore_entries_as_separate_names() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let keystore_root = home_dir.path().join("keys");
    fs::write(keystore_root.join("first, second"), b"").unwrap();
    fs::write(keystore_root.join("third"), b"").unwrap();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let check = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["message"] == "Unexpected entries in the keystore directory")
        .unwrap_or_else(|| panic!("{value:#}"));
    let mut names = check["reason_entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        vec!["first, second".to_string(), "third".to_string()]
    );
    assert!(check["reason"].is_null(), "{check:#}");
}
