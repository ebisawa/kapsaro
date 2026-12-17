// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use crate::cli::common::{
    add_bob_to_incoming, approve_member_key, approve_rewrap_with_new_member,
    set_value_with_member_set_review, setup_workspace_with_kv_entries, tamper_kv_signature,
    BOB_MEMBER_HANDLE,
};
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
                    .filter(|check| check["id"] == "workspace.target"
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

fn assert_doctor_workspace_source(mut command: assert_cmd::Command, source: &str, exit_code: i32) {
    let output = command.assert().code(exit_code).get_output().stdout.clone();
    let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(value["checks"].as_array().unwrap().iter().any(|check| {
        check["id"] == "workspace.target"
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
        .stderr(predicate::str::contains(format!(
            "[DOCTOR] key: owner={TEST_MEMBER_HANDLE} has an active key"
        )))
        .stderr(predicate::str::contains("KAPSARO_KEY_PASSWORD").not());
    let report: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(report["exit_code"], 0);
}

#[test]
fn test_doctor_json_missing_trust_store_approves_nobody() {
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
        .any(|check| check["id"] == "device.trust_store"
            && check["result"] == "ok"
            && check["message"] == "No local trust store yet, so no member is approved"));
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
        .stdout(predicate::str::starts_with("\u{2717} Not ready"))
        .stdout(predicate::str::contains(
            "Workspace directories are missing or could not be inspected",
        ));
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
        .stdout(predicate::str::contains(
            "Entry is reachable by other users",
        ))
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

/// A root that does not exist holds no entry to judge, so the check says so
/// instead of passing an unscanned tree as owner-only.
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
            check["id"] == "device.files"
                && check["result"] == "not_applicable"
                && check["message"]
                    == "Local state permissions skipped because the local state root does not exist yet"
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
        .find(|check| check["message"] == "Keystore holds entries no member is read from")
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
/// hand over; the wait alone does not fail the run, and is the one issue they
/// are shown until they have joined.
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
    let notes = format_workspace_notes(workspace_dir.path());
    assert_eq!(
        text,
        text_lines(&[
            &status,
            "",
            "  \u{2713} Your key      bob@example.com \u{b7} expires <date>",
            "  \u{25cb} Members       waiting to join \u{b7} 1 active (test@example.com)",
            "  \u{25cb} Secrets       1 store \u{b7} not shared with you yet",
            &device,
            "",
            "  Next",
            "  1  Ask an active member to approve you",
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

/// Runs `doctor --json` for one member of the workspace with a HOME of its
/// own, and returns the report.
#[cfg(unix)]
fn run_doctor_json(
    workspace: &std::path::Path,
    home: &std::path::Path,
    member: &str,
) -> serde_json::Value {
    let user_home = TempDir::new().unwrap();
    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace)
        .arg("--home")
        .arg(home)
        .arg("--member-handle")
        .arg(member)
        .env("HOME", user_home.path())
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

/// The status and issue numbers of the report's first secrets area.
#[cfg(unix)]
fn find_secrets_area(report: &serde_json::Value) -> (serde_json::Value, serde_json::Value) {
    let secrets = (report["areas"].as_array().unwrap().iter())
        .find(|area| area["area"] == "secrets")
        .unwrap_or_else(|| panic!("no secrets area: {report:#}"));
    (secrets["status"].clone(), secrets["issues"].clone())
}

/// The number of the report's issue with `code`.
#[cfg(unix)]
fn find_issue_number(report: &serde_json::Value, code: &str) -> serde_json::Value {
    let issue = (report["issues"].as_array().unwrap().iter())
        .find(|issue| issue["code"] == code)
        .unwrap_or_else(|| panic!("no {code} issue: {report:#}"));
    issue["number"].clone()
}

/// The JSON secrets area of the member waiting to join waits, as the text
/// row does, and points at their wait for approval.
#[cfg(unix)]
#[test]
fn test_doctor_json_secrets_of_an_incoming_member_wait_on_their_approval() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) =
        setup_workspace_with_kv_entries(&[("DB_PASS", "hunter2")]);
    let export = TempDir::new().unwrap();
    let bob_public_key = export.path().join("bob.json");
    add_bob_to_incoming(&workspace_dir, &home_dir, &ssh_priv, &bob_public_key, &[]);

    let report = run_doctor_json(workspace_dir.path(), home_dir.path(), BOB_MEMBER_HANDLE);

    let awaiting = find_issue_number(&report, "awaiting_approval");
    assert_eq!(
        find_secrets_area(&report),
        ("waiting".into(), serde_json::json!([awaiting]))
    );
}

/// A removed member whom every store still lists reads them all, so the JSON
/// secrets area is ok; once a store leaves them out, it waits on their
/// standing and points at their not being a member.
#[cfg(unix)]
#[test]
fn test_doctor_json_secrets_of_a_removed_member_wait_once_a_store_leaves_them_out() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) =
        setup_workspace_with_kv_entries(&[("DB_PASS", "hunter2")]);
    let export = TempDir::new().unwrap();
    let bob_public_key = export.path().join("bob.json");
    add_bob_to_incoming(&workspace_dir, &home_dir, &ssh_priv, &bob_public_key, &[]);
    approve_rewrap_with_new_member(&workspace_dir, &home_dir, &ssh_priv, &[]);
    approve_member_key(
        &workspace_dir,
        &home_dir,
        &ssh_priv,
        BOB_MEMBER_HANDLE,
        TEST_MEMBER_HANDLE,
    );
    let bob_file = format!("members/active/{BOB_MEMBER_HANDLE}.json");
    fs::remove_file(workspace_dir.path().join(bob_file)).unwrap();

    let reads_all = run_doctor_json(workspace_dir.path(), home_dir.path(), BOB_MEMBER_HANDLE);
    set_value_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        "API_KEY",
        "s3cret",
        Some(TEST_MEMBER_HANDLE),
        Some("later"),
    );
    let reads_one = run_doctor_json(workspace_dir.path(), home_dir.path(), BOB_MEMBER_HANDLE);

    assert_eq!(
        find_secrets_area(&reads_all),
        ("ok".into(), serde_json::json!([]))
    );
    let standing = find_issue_number(&reads_one, "not_a_member");
    assert_eq!(
        find_secrets_area(&reads_one),
        ("waiting".into(), serde_json::json!([standing]))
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
    let run = format!("     Run     chmod -- go-rwx {}", keys.display());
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

/// Removing staged write residue is safe only while no other kapsaro command
/// runs, since a running write stages under the same kind of name; the text
/// and the JSON both say so beside the removal.
#[cfg(unix)]
#[test]
fn test_doctor_states_when_write_residue_is_safe_to_remove() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();
    let staged = home_dir
        .path()
        .join(".config.toml.tmp.6f1b5b8e-2b7c-4c39-9a52-3f0f2c6d7e10");
    fs::write(&staged, "partial").unwrap();
    let precondition = "no other kapsaro command is running";

    let (_, text) = run_doctor_text(workspace_dir.path(), home_dir.path(), TEST_MEMBER_HANDLE);
    let output = cmd()
        .arg("doctor")
        .arg("--json")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .output()
        .unwrap();

    assert!(text.contains(precondition), "{text}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let residue = (report["issues"].as_array().unwrap().iter())
        .find(|issue| issue["code"] == "local_state_write_residue")
        .unwrap_or_else(|| panic!("no residue issue: {report:#}"));
    let explanation = residue["explanation"].as_str().unwrap();
    assert!(explanation.contains(precondition), "{explanation}");
}

/// The local state line of the -v paths that a doctor run printed.
#[cfg(unix)]
fn find_local_state_path_line(output: &[u8]) -> String {
    let text = String::from_utf8(output.to_vec()).unwrap();
    let line = text.lines().find(|line| line.starts_with("  local state "));
    line.unwrap_or_else(|| panic!("no local state path:\n{text}"))
        .to_string()
}

/// -v names where the local state root was chosen from: the --home option
/// when one was given.
#[cfg(unix)]
#[test]
fn test_doctor_verbose_names_home_option_as_the_local_state_source() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();

    let output = cmd()
        .arg("doctor")
        .arg("-v")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--home")
        .arg(home_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env_remove("KAPSARO_HOME")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();

    let line = find_local_state_path_line(&output.stdout);
    assert!(
        line.contains(&home_dir.path().display().to_string()),
        "{line}"
    );
    assert!(line.ends_with("   --home"), "{line}");
}

/// -v names KAPSARO_HOME as the source when the root came from it.
#[cfg(unix)]
#[test]
fn test_doctor_verbose_names_kapsaro_home_as_the_local_state_source() {
    let (workspace_dir, home_dir, _ssh_temp, _ssh_priv) = setup_workspace();

    let output = cmd()
        .arg("doctor")
        .arg("-v")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_HOME", home_dir.path())
        .env("NO_COLOR", "1")
        .output()
        .unwrap();

    let line = find_local_state_path_line(&output.stdout);
    assert!(
        line.contains(&home_dir.path().display().to_string()),
        "{line}"
    );
    assert!(line.ends_with("   KAPSARO_HOME"), "{line}");
}
