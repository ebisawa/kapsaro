// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use crate::cli::common::{add_bob_to_incoming, setup_workspace_with_kv_entries};
use crate::cli::common::{
    cmd, setup_secret_home, setup_workspace, tamper_kv_signature, BOB_MEMBER_HANDLE,
    TEST_MEMBER_HANDLE,
};
use kapsaro_core::test_support::storage::keystore::active::load_active_kid;
use predicates::prelude::*;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_doctor_json_groups_regular_global_and_local_targets() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    let user_home = TempDir::new().unwrap();
    let global = user_home.path().join(".kapsaro");
    for name in ["members/active", "members/incoming", "secrets"] {
        fs::create_dir_all(global.join(name)).unwrap();
    }
    let output = cmd()
        .args(["doctor", "--json"])
        .env("HOME", user_home.path())
        .env("KAPSARO_HOME", local.path())
        .env("KAPSARO_WORKSPACE", workspace.path())
        .output()
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let targets = value["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 3);
    for kind in ["workspace", "global_workspace", "local_state"] {
        let target = targets
            .iter()
            .find(|target| target["kind"] == kind)
            .unwrap();
        assert!(target["path"].is_string());
        assert!(value["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["target"] == target["id"]));
    }
    let target = targets
        .iter()
        .find(|target| target["kind"] == "global_workspace")
        .unwrap();
    assert!(value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["target"] == target["id"]
            && check["id"] == "workspace.gitless"
            && check["result"] == "ok"));
}

#[test]
fn test_doctor_invalid_home_preserves_regular_and_local_results() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    for home in [None, Some(""), Some("relative-home")] {
        let mut command = cmd();
        command
            .args(["doctor", "--json", "--workspace"])
            .arg(workspace.path())
            .arg("--home")
            .arg(local.path());
        match home {
            Some(home) => {
                command.env("HOME", home);
            }
            None => {
                command.env_remove("HOME");
            }
        }
        let output = command.assert().code(1).get_output().stdout.clone();
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["targets"].as_array().unwrap().len(), 3);
        let checks = value["checks"].as_array().unwrap();
        assert!(checks
            .iter()
            .any(|check| check["id"] == "workspace.resolve" && check["severity"] == "must_fix"));
        assert!(checks
            .iter()
            .any(|check| check["id"] == "members.incoming.empty"));
        assert!(checks.iter().any(|check| check["id"] == "keystore.root"));
    }
}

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
            // Neither workspace is named: the answer covers the device alone.
            let output = String::from_utf8(output).unwrap();
            assert!(
                output.starts_with("\u{2717} Not ready   1 problem must be fixed\n"),
                "{output}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn test_doctor_alias_of_global_has_one_target_with_both_sources() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    let user_home = TempDir::new().unwrap();
    std::os::unix::fs::symlink(workspace.path(), user_home.path().join(".kapsaro")).unwrap();
    let output = cmd()
        .args(["doctor", "--json", "--workspace"])
        .arg(workspace.path())
        .arg("--home")
        .arg(local.path())
        .env("HOME", user_home.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let targets = value["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    let target = targets
        .iter()
        .find(|target| target["kind"] == "global_workspace")
        .unwrap();
    assert_eq!(target["sources"].as_array().unwrap().len(), 2);
    assert_eq!(
        value["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|check| check["id"] == "workspace.structure")
            .count(),
        1
    );
}

#[test]
fn test_doctor_global_path_failure_preserves_explicit_regular_diagnostics() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    let user_home = TempDir::new().unwrap();
    fs::write(user_home.path().join(".kapsaro"), "unexpected file").unwrap();
    let output = cmd()
        .args(["doctor", "--json", "--workspace"])
        .arg(workspace.path())
        .arg("--home")
        .arg(local.path())
        .env("HOME", user_home.path())
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let checks = value["checks"].as_array().unwrap();
    assert!(checks.iter().any(|check| check["target"] == 0
        && check["id"] == "workspace.structure"
        && check["result"] == "ok"));
    assert!(checks.iter().any(|check| check["target"] == 1
        && check["id"] == "workspace.resolve"
        && check["severity"] == "must_fix"));
}

#[test]
fn test_doctor_missing_explicit_workspace_fails_and_keeps_global_skip() {
    let local = TempDir::new().unwrap();
    let user_home = TempDir::new().unwrap();
    let output = cmd()
        .args(["doctor", "--json", "--workspace"])
        .arg(local.path().join("missing"))
        .arg("--home")
        .arg(local.path())
        .env("HOME", user_home.path())
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let checks = value["checks"].as_array().unwrap();
    assert!(checks.iter().any(|check| check["target"] == 0
        && check["id"] == "workspace.resolve"
        && check["severity"] == "must_fix"));
    assert!(checks.iter().any(|check| check["target"] == 1
        && check["id"] == "workspace.resolve"
        && check["result"] == "not_applicable"));
}

#[test]
fn test_doctor_auto_detected_incomplete_workspace_is_a_failure() {
    let local = TempDir::new().unwrap();
    let user_home = TempDir::new().unwrap();
    let cwd = TempDir::new().unwrap();
    fs::create_dir_all(cwd.path().join(".kapsaro/members/active")).unwrap();
    let output = cmd()
        .args(["doctor", "--json", "--home"])
        .arg(local.path())
        .current_dir(cwd.path())
        .env("HOME", user_home.path())
        .env_remove("KAPSARO_WORKSPACE")
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["id"] == "workspace.structure" && check["severity"] == "must_fix"));
}

#[test]
fn test_doctor_explicit_inputs_report_invalid_common_configuration() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    fs::write(local.path().join("config.toml"), "workspace = [\n").unwrap();
    let output = cmd()
        .args(["doctor", "--json", "--workspace"])
        .arg(workspace.path())
        .arg("--home")
        .arg(local.path())
        .args(["--member-handle", TEST_MEMBER_HANDLE])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let checks = value["checks"].as_array().unwrap();
    assert_eq!(
        checks
            .iter()
            .filter(|check| check["id"] == "config.validation")
            .count(),
        1
    );
    assert!(checks
        .iter()
        .any(|check| check["id"] == "config.validation" && check["severity"] == "must_fix"));
    assert!(checks
        .iter()
        .any(|check| check["id"] == "members.incoming.empty"));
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
        .stdout(predicate::str::starts_with(
            "\u{2713} Ready   You can read and write secrets in ",
        ));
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
fn test_doctor_reports_workspace_resolution_failure_and_continues() {
    let (_workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    fs::write(home_dir.path().join("config.toml"), "workspace = [\n").unwrap();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env_remove("KAPSARO_WORKSPACE")
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["targets"][0]["sources"][0], "global configuration");
    assert!(value["checks"].as_array().unwrap().iter().any(|check| {
        check["id"] == "workspace.resolve"
            && check["severity"] == "must_fix"
            && check["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("Invalid TOML"))
    }));
    assert!(value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["id"] == "keystore.root"));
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
        .stdout(predicate::str::starts_with("\u{2717} Not ready"))
        .stdout(predicate::str::contains("workspace.structure"));
}

#[test]
fn test_doctor_json_incomplete_workspace_fails_with_json() {
    let workspace = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    fs::create_dir_all(workspace.path().join("members/active")).unwrap();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace.path())
        .arg("--home")
        .arg(home.path())
        .arg("--member-handle")
        .arg("alice@example.com")
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["status"], "not_ready");
    assert_eq!(value["exit_code"], 1);
    assert!(value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| { check["id"] == "workspace.structure" && check["severity"] == "must_fix" }));
}

/// Configuration and owner failures remain local diagnostics while the selected
/// workspace's independent member inspection completes.
#[test]
fn test_doctor_reports_an_unreadable_owner_configuration() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    fs::write(home_dir.path().join("config.toml"), "member_handle = [\n").unwrap();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .env_remove("KAPSARO_MEMBER_HANDLE")
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["status"], "not_ready");
    assert_eq!(report["exit_code"], 1);
    let targets = report["targets"].as_array().unwrap();
    let local = targets
        .iter()
        .find(|target| target["kind"] == "local_state")
        .unwrap();
    let workspace = targets
        .iter()
        .find(|target| target["kind"] == "workspace")
        .unwrap();
    let checks = report["checks"].as_array().unwrap();
    for id in ["config.validation", "local_state.owner.resolve"] {
        let check = checks.iter().find(|check| check["id"] == id).unwrap();
        assert_eq!(check["target"], local["id"]);
        assert_eq!(check["severity"], "must_fix");
        assert!(check["reason"]
            .as_str()
            .unwrap()
            .contains("Invalid TOML in config file"));
    }
    assert!(checks.iter().any(|check| check["target"] == workspace["id"]
        && check["id"] == "members.incoming.empty"
        && check["result"] == "ok"));
}

/// The trust store an environment key is judged with belongs to the key's own
/// member, as on the read path, whatever member handle the environment names.
#[test]
fn test_doctor_env_key_looks_up_the_trust_store_of_the_keys_member() {
    const PASSWORD: &str = "doctor-env-key-password-42";

    let (workspace_dir, key_home, _ssh_temp, ssh_priv) = setup_workspace();
    let exported_key = cmd()
        .arg("key")
        .arg("export")
        .arg("--private")
        .arg("--stdout")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--home")
        .arg(key_home.path())
        .env("KAPSARO_SSH_IDENTITY", &ssh_priv)
        .write_stdin(format!("{PASSWORD}\n{PASSWORD}\n"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let exported_key = String::from_utf8(exported_key).unwrap();
    let diagnostic_home = setup_secret_home();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(diagnostic_home.path())
        .env("KAPSARO_PRIVATE_KEY", exported_key.trim())
        .env("KAPSARO_KEY_PASSWORD", PASSWORD)
        .env("KAPSARO_MEMBER_HANDLE", BOB_MEMBER_HANDLE)
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("KAPSARO_SSH_IDENTITY")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(report["checks"].as_array().unwrap().iter().any(|check| {
        check["id"] == "keystore.member"
            && check["result"] == "not_applicable"
            && check["message"]
                == "The key comes from KAPSARO_PRIVATE_KEY, so the keystore is not used"
    }));
    let trust_store_file = format!("{TEST_MEMBER_HANDLE}.json");
    assert!(report["checks"].as_array().unwrap().iter().any(|check| {
        check["id"] == "trust_store.present"
            && check["result"] == "not_applicable"
            && check["message"] == "Local trust store does not exist yet"
            && check["subject"]
                .as_str()
                .is_some_and(|subject| subject.ends_with(&trust_store_file))
    }));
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
        "     Run     kapsaro join --home {} -m {TEST_MEMBER_HANDLE} -w {}\n",
        empty_home.path().display(),
        workspace_dir.path().display()
    );
    assert!(text.contains(&join), "{text}");
}

/// Local state entries other users can reach are reported one finding per path,
/// so the operator sees every entry to repair and the diagnosis still finishes.
///
/// The exposed entry here is the public half. The private half is the one entry
/// a read refuses outright, which the key command tests pin, and a diagnosis run
/// against it reports a key that cannot be loaded rather than the warnings this
/// test is about.
#[cfg(unix)]
#[test]
fn test_doctor_reports_each_insecure_local_state_entry_as_a_warning() {
    use std::os::unix::fs::PermissionsExt;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let keystore_root = home_dir.path().join("keys");
    let active_kid = load_active_kid(TEST_MEMBER_HANDLE, &keystore_root)
        .unwrap()
        .unwrap();
    let public_path = keystore_root
        .join(TEST_MEMBER_HANDLE)
        .join(active_kid)
        .join("public.json");
    fs::set_permissions(&public_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(home_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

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
    let findings: Vec<_> = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|check| check["id"] == "local_state.permissions")
        .collect();

    assert_eq!(value["status"], "ready_with_actions");
    assert_eq!(value["exit_code"], 0);
    assert_eq!(findings.len(), 2, "{findings:#?}");
    assert!(findings.iter().all(|check| {
        check["severity"] == "to_do"
            && check["area"] == "device"
            && check["rule"] == "W_LOCAL_STATE_PERMISSIONS"
            && check["message"] == "Local state entry is reachable by other users"
    }));
    assert!(findings
        .iter()
        .any(|check| { check["subject"] == home_dir.path().display().to_string() }));
    assert!(findings
        .iter()
        .any(|check| { check["subject"] == public_path.display().to_string() }));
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

/// A private key others can reach is refused rather than handed out, so every
/// command stops until it is repaired and the diagnosis says so in its exit
/// code. The key is present and intact, so the repair named is the one `chmod`
/// that fixes it rather than a restore from backup.
///
/// The exposure carries a rule of its own. A link standing where the key
/// document belongs fails under the unsafe-path rule and keeps the restore
/// route, which the test below pins.
#[cfg(unix)]
#[test]
fn test_doctor_fails_on_an_exposed_private_key_and_names_the_chmod() {
    use std::os::unix::fs::PermissionsExt;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let keystore_root = home_dir.path().join("keys");
    let active_kid = load_active_kid(TEST_MEMBER_HANDLE, &keystore_root)
        .unwrap()
        .unwrap();
    let private_path = keystore_root
        .join(TEST_MEMBER_HANDLE)
        .join(active_kid)
        .join("private.json");
    fs::set_permissions(&private_path, fs::Permissions::from_mode(0o644)).unwrap();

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
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["status"], "not_ready");
    assert_eq!(value["exit_code"], 1);
    let check = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "keystore.private_key")
        .unwrap_or_else(|| panic!("{value:#}"));

    assert_eq!(check["severity"], "must_fix");
    assert_eq!(check["rule"], "E_LOCAL_STATE_PRIVATE_KEY_EXPOSED");
    assert_eq!(
        check["message"],
        "Active private key is reachable by other users and was not read"
    );
    assert!(
        check["subject"]
            .as_str()
            .is_some_and(|subject| subject.ends_with("private.json")),
        "{check:#}"
    );
}

#[cfg(unix)]
#[test]
fn test_doctor_json_preserves_unsafe_rule_for_active_private_key() {
    use std::os::unix::fs::symlink;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let keystore_root = home_dir.path().join("keys");
    let active_kid = load_active_kid(TEST_MEMBER_HANDLE, &keystore_root)
        .unwrap()
        .unwrap();
    let private_path = keystore_root
        .join(TEST_MEMBER_HANDLE)
        .join(active_kid)
        .join("private.json");
    let outside = home_dir.path().join("outside-private.json");
    fs::copy(&private_path, &outside).unwrap();
    fs::remove_file(&private_path).unwrap();
    symlink(&outside, &private_path).unwrap();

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
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(value["checks"].as_array().unwrap().iter().any(|check| {
        check["id"] == "keystore.private_key"
            && check["severity"] == "must_fix"
            && check["rule"] == "E_LOCAL_STATE_PATH_UNSAFE"
    }));
}

/// A local state root under a directory another user can write is named as a
/// finding of its own, and the diagnosis says which directory to repair.
#[cfg(unix)]
#[test]
fn test_doctor_reports_a_group_writable_home_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let shared = home_dir.path().join("shared");
    fs::create_dir(&shared).unwrap();
    let nested_home = shared.join("home");
    fs::create_dir(&nested_home).unwrap();
    fs::set_permissions(&nested_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(&nested_home)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        // The nested home holds no keystore, which must be fixed.
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value["status"], "not_ready");
    assert!(value["checks"].as_array().unwrap().iter().any(|check| {
        check["id"] == "local_state.permissions"
            && check["severity"] == "to_do"
            && check["rule"] == "W_LOCAL_STATE_PERMISSIONS"
            && check["message"] == "Local state ancestor directory is writable by other users"
            && check["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("chmod go-w"))
    }));
}

/// Selecting the local state root through a symlink is a supported layout, so
/// the chain that has to be safe is the one leading to the directory the link
/// resolves to. A writable directory there lets another user swap the tree the
/// next run opens, whatever the link is named.
#[cfg(unix)]
#[test]
fn test_doctor_reports_a_group_writable_ancestor_behind_a_symlinked_home() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let shared = home_dir.path().join("shared");
    fs::create_dir(&shared).unwrap();
    let real_home = shared.join("real-home");
    fs::create_dir(&real_home).unwrap();
    fs::set_permissions(&real_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let links = TempDir::new().unwrap();
    let selected_home = links.path().join("selected-home");
    symlink(&real_home, &selected_home).unwrap();

    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(&selected_home)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        // The nested home holds no keystore, which must be fixed.
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let resolved_shared = fs::canonicalize(&shared).unwrap().display().to_string();
    assert!(
        value["checks"].as_array().unwrap().iter().any(|check| {
            check["id"] == "local_state.permissions"
                && check["severity"] == "to_do"
                && check["message"] == "Local state ancestor directory is writable by other users"
                && check["subject"] == resolved_shared
        }),
        "{value:#}"
    );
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

/// A finding has to name a path the operator can act on. An ancestor that
/// happens to be the working directory would otherwise render as nothing.
#[cfg(unix)]
#[test]
fn test_doctor_names_an_ancestor_that_equals_the_working_directory() {
    use std::os::unix::fs::PermissionsExt;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let shared = home_dir.path().join("shared");
    fs::create_dir(&shared).unwrap();
    let nested_home = shared.join("home");
    fs::create_dir(&nested_home).unwrap();
    fs::set_permissions(&nested_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();

    let output = cmd()
        .current_dir(&shared)
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg("home")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .assert()
        // The nested home holds no keystore, which must be fixed.
        .code(1)
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let ancestor = value["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| {
            check["id"] == "local_state.permissions"
                && check["message"] == "Local state ancestor directory is writable by other users"
        })
        .unwrap_or_else(|| panic!("{value:#}"));
    assert_eq!(
        ancestor["subject"],
        fs::canonicalize(&shared).unwrap().display().to_string()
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

/// Runs `doctor` for one member of the workspace with a HOME of its own, and
/// returns the exit code and the text output with the key's expiry, which
/// moves with the clock, and SSH fingerprints, which differ per run, masked.
#[cfg(unix)]
fn run_doctor_text(
    workspace: &std::path::Path,
    home: &std::path::Path,
    member: &str,
) -> (i32, String) {
    let user_home = TempDir::new().unwrap();
    let output = cmd()
        .arg("doctor")
        .arg("--workspace")
        .arg(workspace)
        .arg("--home")
        .arg(home)
        .arg("--member-handle")
        .arg(member)
        .env("HOME", user_home.path())
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let masked: Vec<String> = text
        .lines()
        .map(|line| match line.find(" \u{b7} expires ") {
            Some(at) => format!("{} \u{b7} expires <date>", &line[..at]),
            None if line.trim_start().starts_with("SHA256:") => {
                format!(
                    "{}SHA256:<fingerprint>",
                    &line[..line.len() - line.trim_start().len()]
                )
            }
            None => line.to_string(),
        })
        .collect();
    (output.status.code().unwrap(), masked.join("\n") + "\n")
}

#[cfg(unix)]
fn text_lines(lines: &[&str]) -> String {
    lines.join("\n") + "\n"
}

/// The notes a workspace set up outside Git, with no GitHub bindings, carries.
#[cfg(unix)]
fn format_workspace_notes(workspace: &std::path::Path) -> [String; 3] {
    [
        format!(
            "  \u{b7} Git     {} is not in a Git repository.",
            workspace.display()
        ),
        "  \u{b7} GitHub  Keys are not bound to GitHub accounts. Compare SSH".to_string(),
        "            fingerprints in person before you approve a new member.".to_string(),
    ]
}

/// A workspace just set up with one store answers Ready in its first line.
#[cfg(unix)]
#[test]
fn test_doctor_text_reports_a_fresh_workspace_as_ready() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) =
        setup_workspace_with_kv_entries(&[("DB_PASS", "hunter2")]);
    let (workspace, home) = (workspace_dir.path().display(), home_dir.path().display());

    let (code, text) = run_doctor_text(workspace_dir.path(), home_dir.path(), TEST_MEMBER_HANDLE);

    assert_eq!(code, 0);
    let status = format!("\u{2713} Ready   You can read and write secrets in {workspace}");
    let device = format!("  \u{2713} This device   {home} \u{b7} owner-only access");
    let notes = format_workspace_notes(workspace_dir.path());
    assert_eq!(
        text,
        text_lines(&[
            &status,
            "",
            "  \u{2713} Your key      test@example.com \u{b7} expires <date>",
            "  \u{2713} Members       1 active",
            "  \u{2713} Secrets       1 store \u{b7} every member can read it",
            &device,
            "",
            &notes[0],
            &notes[1],
            &notes[2],
            "",
            "  kapsaro doctor -v lists every check",
        ])
    );
}

/// The member who asked to join waits on an active member and is told what to
/// hand over; the wait alone does not fail the run. Approving the existing
/// member on this device is theirs to do meanwhile.
#[cfg(unix)]
#[test]
fn test_doctor_text_tells_an_incoming_member_whom_to_ask() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) =
        setup_workspace_with_kv_entries(&[("DB_PASS", "hunter2")]);
    let export = TempDir::new().unwrap();
    let bob_public_key = export.path().join("bob.json");
    add_bob_to_incoming(&workspace_dir, &home_dir, &ssh_priv, &bob_public_key, &[]);
    let (workspace, home) = (workspace_dir.path().display(), home_dir.path().display());

    let (code, text) = run_doctor_text(workspace_dir.path(), home_dir.path(), BOB_MEMBER_HANDLE);

    assert_eq!(code, 0);
    let status =
        format!("\u{25cb} Waiting for approval   You can't read secrets in {workspace} yet");
    let device = format!("  \u{2713} This device   {home} \u{b7} owner-only access");
    let approve = format!(
        "     Run     kapsaro member verify --approve --home {home} -m {BOB_MEMBER_HANDLE} -w {workspace}"
    );
    let notes = format_workspace_notes(workspace_dir.path());
    assert_eq!(
        text,
        text_lines(&[
            &status,
            "",
            "  \u{2713} Your key      bob@example.com \u{b7} expires <date>",
            "  ! Members       waiting to join \u{b7} 1 active (test@example.com) \u{b7} 1 key to approve   \u{2192} 1",
            "  \u{25cb} Secrets       1 store \u{b7} not shared with you yet",
            &device,
            "",
            "  To do",
            "  1  test@example.com's key is not approved on this device",
            "     Approving records that you checked their keys on this device.",
            &approve,
            "",
            "  Next",
            "  2  Ask an active member to approve you",
            "     Push members/incoming/bob@example.com.json and open a pull request.",
            "     Ask     test@example.com to run kapsaro rewrap",
            "     Share   your SSH fingerprint so test@example.com can verify it:",
            "             SHA256:<fingerprint>",
            "",
            &notes[0],
            &notes[1],
            &notes[2],
        ])
    );
}

/// A store changed outside kapsaro must be fixed and fails the run; a key
/// directory others can read is to be done, with the chmod that repairs it.
#[cfg(unix)]
#[test]
fn test_doctor_text_reports_a_damaged_store_and_exposed_keys() {
    use std::os::unix::fs::PermissionsExt;

    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) =
        setup_workspace_with_kv_entries(&[("DB_PASS", "hunter2")]);
    let store = workspace_dir.path().join("secrets/default.kvenc");
    tamper_kv_signature(&store);
    let keys = home_dir.path().join("keys");
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
    let workspace = workspace_dir.path().display();

    let (code, text) = run_doctor_text(workspace_dir.path(), home_dir.path(), TEST_MEMBER_HANDLE);

    assert_eq!(code, 1);
    let status = format!("\u{2717} Not ready   1 problem must be fixed in {workspace}");
    let find = format!("     Find    git log --oneline -- {}", store.display());
    let run = format!("     Run     chmod go-rwx -- {}", keys.display());
    let notes = format_workspace_notes(workspace_dir.path());
    assert_eq!(
        text,
        text_lines(&[
            &status,
            "",
            "  \u{2713} Your key      test@example.com \u{b7} expires <date>",
            "  \u{2713} Members       1 active",
            "  \u{2717} Secrets       1 store \u{b7} default is damaged            \u{2192} 1",
            "  ! This device   keys/ can be read by other users        \u{2192} 2",
            "",
            "  Must fix",
            "  1  secrets/default.kvenc is damaged or was changed outside kapsaro",
            "     kapsaro refuses to read it until it is restored.",
            "     Detail  Signature verification failed",
            &find,
            "             then restore the last version you trust",
            "",
            "  To do",
            "  2  Your key directory can be read by other users",
            &run,
            "",
            &notes[0],
            &notes[1],
            &notes[2],
        ])
    );
}
