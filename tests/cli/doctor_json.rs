// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! E2E coverage for `kapsaro doctor --json`, the kapsaro-doctor/2 report.
//! Every report is parsed and checked for the numbering that ties checks, areas and issues together.

use crate::cli::common::{
    add_bob_to_incoming, cmd, setup_secret_home, setup_workspace,
    setup_workspace_with_x25519_member, tamper_kv_signature, Fixture, BOB_MEMBER_HANDLE,
    TEST_MEMBER_HANDLE,
};
use kapsaro_core::test_support::storage::keystore::active::load_active_kid;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::TempDir;

const ENV_KEY_PASSWORD: &str = "doctor-json-env-key-password-42";

/// Runs the command, parses its report and checks what holds for every report:
/// the format, the exit code the process returned, and that every number a
/// check or an area names is an issue, which its own area points at.
fn run_doctor_json(command: &mut assert_cmd::Command) -> Value {
    let output = command.output().unwrap();
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)));
    assert_eq!(report["format"], "kapsaro-doctor/2", "{report:#}");
    assert_eq!(report["exit_code"], json!(output.status.code().unwrap()));
    assert_report_links(&report);
    report
}

fn assert_report_links(report: &Value) {
    let numbers: Vec<&Value> = array(&report["issues"])
        .iter()
        .map(|issue| &issue["number"])
        .collect();
    for check in array(&report["checks"]) {
        let issue = &check["issue"];
        assert!(issue.is_null() || numbers.contains(&issue), "{check:#}");
        assert_eq!(check["result"] == "issue", !issue.is_null(), "{check:#}");
    }
    for area in array(&report["areas"]) {
        for number in array(&area["issues"]) {
            assert!(numbers.contains(&number), "{area:#}");
        }
    }
    for issue in array(&report["issues"]) {
        let own = array(&report["areas"]).iter().any(|area| {
            area["area"] == issue["area"]
                && area["workspace"] == issue["workspace"]
                && array(&area["issues"]).contains(&issue["number"])
        });
        assert!(own, "issue {} in {report:#}", issue["number"]);
    }
    let ids: Vec<&Value> = array(&report["workspaces"])
        .iter()
        .map(|workspace| &workspace["id"])
        .collect();
    for item in ["checks", "issues", "notes", "areas"]
        .iter()
        .flat_map(|field| array(&report[*field]))
    {
        let workspace = &item["workspace"];
        assert!(workspace.is_null() || ids.contains(&workspace), "{item:#}");
    }
}

fn array(value: &Value) -> &Vec<Value> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("not an array: {value}"))
}

fn find_issue<'a>(report: &'a Value, code: &str) -> &'a Value {
    array(&report["issues"])
        .iter()
        .find(|issue| issue["code"] == code)
        .unwrap_or_else(|| panic!("no {code} issue: {report:#}"))
}

fn find_note<'a>(report: &'a Value, code: &str) -> &'a Value {
    array(&report["notes"])
        .iter()
        .find(|note| note["code"] == code)
        .unwrap_or_else(|| panic!("no {code} note: {report:#}"))
}

fn find_checks<'a>(report: &'a Value, id: &str) -> Vec<&'a Value> {
    array(&report["checks"])
        .iter()
        .filter(|check| check["id"] == id)
        .collect()
}

/// The issue a check produced.
fn issue_of<'a>(report: &'a Value, check: &Value) -> &'a Value {
    array(&report["issues"])
        .iter()
        .find(|issue| issue["number"] == check["issue"])
        .unwrap_or_else(|| panic!("check produced no issue: {check:#}"))
}

/// Whether some check with `id` produced an issue of `severity`.
fn has_issue_check(report: &Value, id: &str, severity: &str) -> bool {
    find_checks(report, id)
        .into_iter()
        .any(|check| check["result"] == "issue" && issue_of(report, check)["severity"] == severity)
}

fn find_workspace<'a>(report: &'a Value, kind: &str) -> &'a Value {
    array(&report["workspaces"])
        .iter()
        .find(|workspace| workspace["kind"] == kind)
        .unwrap_or_else(|| panic!("no {kind} workspace: {report:#}"))
}

fn find_area<'a>(report: &'a Value, area: &str, workspace: &Value) -> &'a Value {
    array(&report["areas"])
        .iter()
        .find(|entry| entry["area"] == area && entry["workspace"] == *workspace)
        .unwrap_or_else(|| panic!("no {area} area for {workspace}: {report:#}"))
}

fn find_action<'a>(issue: &'a Value, kind: &str) -> &'a Value {
    array(&issue["actions"])
        .iter()
        .find(|action| action["kind"] == kind)
        .unwrap_or_else(|| panic!("no {kind} action: {issue:#}"))
}

fn strings(value: &Value) -> Vec<String> {
    array(value)
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect()
}

fn path_word(path: &Path) -> String {
    path.to_str().unwrap().to_string()
}

/// `kapsaro doctor --json` against one workspace, home and member.
fn doctor_command(workspace: &Path, home: &Path, member_handle: &str) -> assert_cmd::Command {
    let mut command = cmd();
    command
        .args(["doctor", "--json", "--workspace"])
        .arg(workspace)
        .arg("--home")
        .arg(home)
        .args(["--member-handle", member_handle]);
    command
}

fn doctor_fixture(fixture: &Fixture, member_handle: &str) -> Value {
    run_doctor_json(&mut doctor_command(
        fixture.workspace.path(),
        fixture.home.path(),
        member_handle,
    ))
}

/// A workspace whose store alice wrote, with bob waiting in members/incoming.
/// bob's exported key is written outside the home, which then holds only what
/// kapsaro keeps there.
fn setup_incoming_fixture() -> Fixture {
    let fixture = Fixture::with_hybrid_kv_file();
    let export = TempDir::new().unwrap();
    let bob_public_key = export.path().join("bob-public.json");
    add_bob_to_incoming(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        &bob_public_key,
        &[],
    );
    fixture
}

fn export_private_key(home: &Path, ssh_priv: &Path) -> String {
    let output = cmd()
        .args(["key", "export", "--private", "--stdout", "--member-handle"])
        .arg(TEST_MEMBER_HANDLE)
        .arg("--home")
        .arg(home)
        .env("KAPSARO_SSH_IDENTITY", ssh_priv)
        .write_stdin(format!("{ENV_KEY_PASSWORD}\n{ENV_KEY_PASSWORD}\n"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(output).unwrap().trim().to_string()
}

/// `kapsaro doctor --json` on a runner that reads with an exported key.
fn env_key_command(workspace: &Path, runner_home: &Path, key: &str) -> assert_cmd::Command {
    let mut command = cmd();
    command
        .args(["doctor", "--json", "--workspace"])
        .arg(workspace)
        .arg("--home")
        .arg(runner_home)
        .env("KAPSARO_PRIVATE_KEY", key)
        .env("KAPSARO_KEY_PASSWORD", ENV_KEY_PASSWORD)
        .env_remove("KAPSARO_MEMBER_HANDLE")
        .env_remove("KAPSARO_STRICT_KEY_CHECKING")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("KAPSARO_SSH_IDENTITY");
    command
}

#[test]
fn test_doctor_json_reports_a_fresh_workspace_as_ready() {
    let fixture = Fixture::with_hybrid_kv_file();
    let report = doctor_fixture(&fixture, TEST_MEMBER_HANDLE);

    assert_eq!(report["status"], "ready", "{report:#}");
    assert_eq!(report["exit_code"], 0);
    assert_eq!(report["issues"], json!([]));
    let kid = load_active_kid(TEST_MEMBER_HANDLE, &fixture.home.path().join("keys"))
        .unwrap()
        .unwrap();
    assert_eq!(
        report["reader"],
        json!({ "member_handle": TEST_MEMBER_HANDLE, "kid": kid })
    );
    let workspace = find_workspace(&report, "project");
    assert_eq!(workspace["role"], "active");
    assert_eq!(workspace["source"], "cli");
    assert!(Path::new(workspace["path"].as_str().unwrap()).is_absolute());
    for area in ["members", "secrets"] {
        assert_eq!(find_area(&report, area, &workspace["id"])["status"], "ok");
    }
    let secrets = find_area(&report, "secrets", &workspace["id"]);
    assert_eq!(secrets["summary"]["stores"], 1);
    for area in ["key", "device"] {
        assert_eq!(find_area(&report, area, &Value::Null)["status"], "ok");
    }
    let key = find_area(&report, "key", &Value::Null);
    assert_eq!(key["summary"]["source"], "keystore");
    assert_eq!(key["summary"]["kid"], json!(kid));
    let note = find_note(&report, "github_unbound");
    assert_eq!(note["area"], "members");
    assert_eq!(
        note["subjects"],
        json!([{ "member_handle": TEST_MEMBER_HANDLE, "kid": kid }])
    );
}

/// Each check names what it looked at the way issues do, a member by handle
/// and kid and a store by its name under secrets/, and carries no code when
/// nothing was attached to it.
#[test]
fn test_doctor_json_checks_name_their_member_and_store_subjects() {
    let fixture = Fixture::with_hybrid_kv_file();
    let report = doctor_fixture(&fixture, TEST_MEMBER_HANDLE);

    let kid = load_active_kid(TEST_MEMBER_HANDLE, &fixture.home.path().join("keys"))
        .unwrap()
        .unwrap();
    let member_file = find_checks(&report, "members.files")[0];
    assert_eq!(
        member_file["subject"],
        json!({ "member_handle": TEST_MEMBER_HANDLE, "kid": kid })
    );
    let signature = find_checks(&report, "store.integrity")[0];
    assert_eq!(signature["subject"], json!({ "store": "default.kvenc" }));
    assert_eq!(signature["code"], Value::Null);
}

/// Two member files carrying one kid are named by their paths, which tell
/// them apart even when both are under one handle.
#[test]
fn test_doctor_json_names_the_two_files_sharing_a_kid_by_path() {
    let fixture = Fixture::with_hybrid_kv_file();
    let members = fixture.workspace.path().join("members");
    let file = format!("{TEST_MEMBER_HANDLE}.json");
    fs::copy(
        members.join("active").join(&file),
        members.join("incoming").join(&file),
    )
    .unwrap();

    let report = doctor_fixture(&fixture, TEST_MEMBER_HANDLE);

    let duplicate = find_issue(&report, "duplicate_kid");
    let paths: Vec<&str> = array(&duplicate["subjects"])
        .iter()
        .map(|subject| subject["path"].as_str().unwrap())
        .collect();
    let [first, second] = paths[..] else {
        panic!("{duplicate:#}");
    };
    assert!(
        first.ends_with(&format!("members/active/{file}")),
        "{first}"
    );
    assert!(
        second.ends_with(&format!("members/incoming/{file}")),
        "{second}"
    );
}

/// The active member who can re-encrypt every store compares the newcomer's
/// fingerprint and runs the rewrap that accepts them.
#[test]
fn test_doctor_json_shows_an_active_member_how_to_accept_an_incoming_one() {
    let fixture = setup_incoming_fixture();
    let report = doctor_fixture(&fixture, TEST_MEMBER_HANDLE);

    assert_eq!(report["status"], "ready_with_actions", "{report:#}");
    assert_eq!(report["exit_code"], 0);
    let issue = find_issue(&report, "incoming_members_pending");
    assert_eq!(issue["severity"], "to_do");
    assert_eq!(issue["area"], "members");
    assert_eq!(issue["subjects"][0]["member_handle"], BOB_MEMBER_HANDLE);
    let verify = find_action(issue, "verify");
    assert_eq!(verify["by"], "self");
    assert_eq!(verify["value"]["member_handle"], BOB_MEMBER_HANDLE);
    assert!(verify["value"]["fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));
    let run = find_action(issue, "run");
    assert_eq!(run["by"], "self");
    assert_eq!(
        strings(&run["argv"]),
        [
            "kapsaro",
            "rewrap",
            "--home",
            &path_word(fixture.home.path()),
            "-m",
            TEST_MEMBER_HANDLE,
            "-w",
            &path_word(fixture.workspace.path()),
        ]
    );
    let check = find_checks(&report, "members.incoming")[0];
    assert_eq!(check["result"], "issue");
    assert_eq!(check["issue"], issue["number"]);
}

/// The member waiting to join cannot accept themself, so they wait, asking an
/// active member and sharing the fingerprint that member compares. Their
/// approval of the active members is judged once they have joined.
#[test]
fn test_doctor_json_shows_an_incoming_member_whom_to_ask() {
    let fixture = setup_incoming_fixture();
    let report = doctor_fixture(&fixture, BOB_MEMBER_HANDLE);

    assert_eq!(report["status"], "waiting", "{report:#}");
    assert_eq!(report["exit_code"], 0);
    assert_eq!(find_workspace(&report, "project")["role"], "incoming");
    assert_eq!(report["reader"]["member_handle"], BOB_MEMBER_HANDLE);
    let codes: Vec<&Value> = array(&report["issues"])
        .iter()
        .map(|issue| &issue["code"])
        .collect();
    assert_eq!(codes, [&json!("awaiting_approval")]);
    let approvals: Vec<&Value> = find_checks(&report, "members.approval")
        .into_iter()
        .map(|check| &check["result"])
        .collect();
    assert_eq!(approvals, [&json!("not_applicable")]);
    let issue = find_issue(&report, "awaiting_approval");
    assert_eq!(issue["number"], 1);
    assert_eq!(issue["severity"], "waiting");
    let ask = find_action(issue, "ask");
    assert_eq!(ask["by"], TEST_MEMBER_HANDLE);
    assert_eq!(strings(&ask["argv"]), ["kapsaro", "rewrap"]);
    let share = find_action(issue, "share");
    assert_eq!(share["by"], "self");
    assert_eq!(share["value"]["member_handle"], BOB_MEMBER_HANDLE);
    let members = find_area(&report, "members", &issue["workspace"]);
    assert!(array(&members["issues"]).contains(&issue["number"]));
}

/// A member promoted without the rewrap cannot read the stores written before,
/// and asks whoever signed the store last to re-encrypt it. The reader's own
/// absence is the reader's issue, apart from members others leave out.
#[test]
fn test_doctor_json_shows_a_member_left_out_of_a_store_whom_to_ask() {
    let fixture = setup_incoming_fixture();
    let members = fixture.workspace.path().join("members");
    let file = format!("{BOB_MEMBER_HANDLE}.json");
    fs::rename(
        members.join("incoming").join(&file),
        members.join("active").join(&file),
    )
    .unwrap();
    let report = doctor_fixture(&fixture, BOB_MEMBER_HANDLE);

    assert_eq!(report["status"], "partly_ready", "{report:#}");
    assert_eq!(report["exit_code"], 0);
    assert_eq!(find_workspace(&report, "project")["role"], "active");
    let issue = find_issue(&report, "reader_not_recipient");
    assert_eq!(issue["severity"], "to_do");
    assert_eq!(issue["area"], "secrets");
    assert_eq!(issue["subjects"], json!([{ "store": "default.kvenc" }]));
    let ask = find_action(issue, "ask");
    assert_eq!(ask["by"], TEST_MEMBER_HANDLE);
    assert_eq!(strings(&ask["argv"]), ["kapsaro", "rewrap"]);
}

/// A store that fails verification and a keystore others can read are one
/// must-fix and one to-do, each with the command that finds or fixes it. The
/// detail of an issue is its cause: why the store failed, while the exposed
/// keystore's repair is the command it offers.
#[test]
fn test_doctor_json_reports_a_damaged_store_and_an_exposed_keystore() {
    let fixture = Fixture::with_hybrid_kv_file();
    tamper_kv_signature(&fixture.secrets_file());
    let keys = fixture.home.path().join("keys");
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
    let report = doctor_fixture(&fixture, TEST_MEMBER_HANDLE);

    assert_eq!(report["status"], "not_ready", "{report:#}");
    assert_eq!(report["exit_code"], 1);
    let damaged = find_issue(&report, "store_damaged");
    assert_eq!(damaged["severity"], "must_fix");
    assert_eq!(damaged["detail"], "Signature verification failed");
    assert_eq!(damaged["subjects"], json!([{ "store": "default.kvenc" }]));
    let find = find_action(damaged, "find");
    let argv = strings(&find["argv"]);
    assert_eq!(argv[..4], ["git", "log", "--oneline", "--"]);
    assert!(argv[4].ends_with("secrets/default.kvenc"), "{argv:?}");
    let check = find_checks(&report, "store.integrity")[0];
    assert_eq!(check["issue"], damaged["number"]);
    let exposed = find_issue(&report, "local_state_exposed");
    assert_eq!(exposed["severity"], "to_do");
    assert_eq!(exposed["detail"], Value::Null);
    assert_eq!(exposed["area"], "device");
    assert!(exposed["workspace"].is_null());
    let argv = strings(&find_action(exposed, "run")["argv"]);
    assert_eq!(argv[..3], ["chmod", "--", "go-rwx"]);
    assert!(argv[3].ends_with("/keys"), "{argv:?}");
    let device = find_area(&report, "device", &Value::Null);
    assert_eq!(device["status"], "to_do");
    assert_eq!(device["summary"]["owner_only"], false);
}

/// A runner reading with an exported key is in the ci role, and its report
/// names the key it reads with.
#[test]
fn test_doctor_json_reports_a_runner_with_an_environment_key() {
    let fixture = Fixture::with_hybrid_kv_file();
    let key = export_private_key(fixture.home.path(), &fixture.ssh_priv);
    let runner_home = setup_secret_home();
    let report = run_doctor_json(&mut env_key_command(
        fixture.workspace.path(),
        runner_home.path(),
        &key,
    ));

    assert_eq!(report["status"], "ready", "{report:#}");
    assert_eq!(report["exit_code"], 0);
    assert_eq!(find_workspace(&report, "project")["role"], "ci");
    assert_eq!(report["reader"]["member_handle"], TEST_MEMBER_HANDLE);
    let key_area = find_area(&report, "key", &Value::Null);
    assert_eq!(key_area["summary"]["source"], "environment");
    let workspace = &find_workspace(&report, "project")["id"];
    let secrets = find_area(&report, "secrets", workspace);
    assert_eq!(secrets["summary"]["env_key_readable"], 1);
    assert_eq!(find_note(&report, "ci_trust_unproven")["area"], "device");
}

/// A runner reading with strict key checking has no prompt to approve a key
/// at, so a member key it hasn't approved is a must-fix naming the store it
/// holds up, and the secrets area, whose read check it kept out, points at it.
#[test]
fn test_doctor_json_fails_a_runner_on_a_member_key_it_has_not_approved() {
    let (fixture, _) = setup_workspace_with_x25519_member();
    let key = export_private_key(fixture.home.path(), &fixture.ssh_priv);
    let runner_home = setup_secret_home();
    let mut command = env_key_command(fixture.workspace.path(), runner_home.path(), &key);
    let report = run_doctor_json(&mut command);

    assert_eq!(report["status"], "not_ready", "{report:#}");
    let issue = find_issue(&report, "approval_required");
    assert_eq!(issue["severity"], "must_fix");
    assert_eq!(issue["area"], "members");
    let subjects = array(&issue["subjects"]);
    assert_eq!(subjects[0]["member_handle"], BOB_MEMBER_HANDLE);
    assert_eq!(subjects[1], json!({ "store": "default.kvenc" }));
    let workspace = &find_workspace(&report, "project")["id"];
    let secrets = find_area(&report, "secrets", workspace);
    assert_eq!(secrets["issues"], json!([issue["number"]]), "{report:#}");
    let reads = find_checks(&report, "store.reader");
    assert!(!reads.is_empty() && reads.iter().all(|check| check["result"] == "not_checked"));
}

#[test]
fn test_doctor_json_fails_a_runner_on_an_unreadable_strict_key_checking_value() {
    let fixture = Fixture::with_hybrid_kv_file();
    let key = export_private_key(fixture.home.path(), &fixture.ssh_priv);
    let runner_home = setup_secret_home();
    let mut command = env_key_command(fixture.workspace.path(), runner_home.path(), &key);
    command.env("KAPSARO_STRICT_KEY_CHECKING", "maybe");
    let report = run_doctor_json(&mut command);

    assert_eq!(report["status"], "not_ready", "{report:#}");
    assert_eq!(report["exit_code"], 1);
    assert_eq!(
        find_issue(&report, "strict_key_checking_invalid")["severity"],
        "must_fix"
    );
    assert!(has_issue_check(&report, "device.strict", "must_fix"));
}

#[test]
fn test_doctor_json_lists_regular_global_and_local_checks() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    let user_home = TempDir::new().unwrap();
    let global = user_home.path().join(".kapsaro");
    for name in ["members/active", "members/incoming", "secrets"] {
        fs::create_dir_all(global.join(name)).unwrap();
    }
    let report = run_doctor_json(
        cmd()
            .args(["doctor", "--json"])
            .env("HOME", user_home.path())
            .env("KAPSARO_HOME", local.path())
            .env("KAPSARO_WORKSPACE", workspace.path()),
    );

    assert_eq!(array(&report["workspaces"]).len(), 2);
    let checks = array(&report["checks"]);
    for kind in ["project", "global"] {
        let target = find_workspace(&report, kind);
        assert!(target["path"].is_string());
        assert!(checks
            .iter()
            .any(|check| check["workspace"] == target["id"]));
    }
    assert_eq!(find_workspace(&report, "project")["source"], "environment");
    let global = find_workspace(&report, "global");
    assert_eq!(global["source"], "home");
    assert!(checks.iter().any(|check| check["workspace"] == global["id"]
        && check["id"] == "workspace.gitless"
        && check["result"] == "ok"));
    assert!(checks
        .iter()
        .any(|check| check["workspace"].is_null() && check["id"] == "key.keystore"));
}

#[test]
fn test_doctor_json_invalid_home_preserves_regular_and_local_results() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    for home in [None, Some(""), Some("relative-home")] {
        let mut command = cmd();
        command
            .args(["doctor", "--json", "--workspace"])
            .arg(workspace.path())
            .arg("--home")
            .arg(local.path());
        match home {
            Some(home) => command.env("HOME", home),
            None => command.env_remove("HOME"),
        };
        let report = run_doctor_json(&mut command);

        assert_eq!(report["exit_code"], 1);
        assert_eq!(array(&report["workspaces"]).len(), 2);
        assert!(has_issue_check(&report, "workspace.target", "must_fix"));
        assert!(!find_checks(&report, "members.incoming").is_empty());
        assert!(!find_checks(&report, "key.keystore").is_empty());
    }
}

#[test]
fn test_doctor_json_alias_of_global_is_one_global_workspace() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    let user_home = TempDir::new().unwrap();
    std::os::unix::fs::symlink(workspace.path(), user_home.path().join(".kapsaro")).unwrap();
    let report = run_doctor_json(
        cmd()
            .args(["doctor", "--json", "--workspace"])
            .arg(workspace.path())
            .arg("--home")
            .arg(local.path())
            .env("HOME", user_home.path()),
    );

    assert_eq!(report["exit_code"], 0);
    let workspaces = array(&report["workspaces"]);
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0]["kind"], "global");
    assert_eq!(workspaces[0]["source"], "cli");
    assert_eq!(find_checks(&report, "workspace.layout").len(), 1);
}

#[test]
fn test_doctor_json_global_path_failure_preserves_explicit_regular_diagnostics() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    let user_home = TempDir::new().unwrap();
    fs::write(user_home.path().join(".kapsaro"), "unexpected file").unwrap();
    let report = run_doctor_json(
        cmd()
            .args(["doctor", "--json", "--workspace"])
            .arg(workspace.path())
            .arg("--home")
            .arg(local.path())
            .env("HOME", user_home.path()),
    );

    assert_eq!(report["exit_code"], 1);
    let project = &find_workspace(&report, "project")["id"];
    let global = &find_workspace(&report, "global")["id"];
    assert!(find_checks(&report, "workspace.layout")
        .iter()
        .any(|check| check["workspace"] == *project && check["result"] == "ok"));
    let resolve = find_checks(&report, "workspace.target")
        .into_iter()
        .find(|check| check["workspace"] == *global)
        .unwrap();
    assert_eq!(issue_of(&report, resolve)["severity"], "must_fix");
}

#[test]
fn test_doctor_json_missing_explicit_workspace_fails_and_keeps_global_skip() {
    let local = TempDir::new().unwrap();
    let user_home = TempDir::new().unwrap();
    let report = run_doctor_json(
        cmd()
            .args(["doctor", "--json", "--workspace"])
            .arg(local.path().join("missing"))
            .arg("--home")
            .arg(local.path())
            .env("HOME", user_home.path()),
    );

    assert_eq!(report["exit_code"], 1);
    let project = &find_workspace(&report, "project")["id"];
    let global = &find_workspace(&report, "global")["id"];
    let resolve = find_checks(&report, "workspace.target");
    let missing = resolve
        .iter()
        .find(|check| check["workspace"] == *project)
        .unwrap();
    assert_eq!(issue_of(&report, missing)["code"], "workspace_missing");
    assert_eq!(issue_of(&report, missing)["severity"], "must_fix");
    assert!(resolve
        .iter()
        .any(|check| check["workspace"] == *global && check["result"] == "not_applicable"));
}

#[test]
fn test_doctor_json_auto_detected_incomplete_workspace_is_a_failure() {
    let local = TempDir::new().unwrap();
    let user_home = TempDir::new().unwrap();
    let cwd = TempDir::new().unwrap();
    fs::create_dir_all(cwd.path().join(".kapsaro/members/active")).unwrap();
    let report = run_doctor_json(
        cmd()
            .args(["doctor", "--json", "--home"])
            .arg(local.path())
            .current_dir(cwd.path())
            .env("HOME", user_home.path())
            .env_remove("KAPSARO_WORKSPACE"),
    );

    assert_eq!(report["exit_code"], 1);
    assert_eq!(
        find_workspace(&report, "project")["source"],
        "current_directory"
    );
    assert_eq!(
        find_issue(&report, "workspace_incomplete")["severity"],
        "must_fix"
    );
    assert!(has_issue_check(&report, "workspace.layout", "must_fix"));
}

#[test]
fn test_doctor_json_explicit_inputs_report_invalid_common_configuration() {
    let (workspace, local, _ssh, _key) = setup_workspace();
    fs::write(local.path().join("config.toml"), "workspace = [\n").unwrap();
    let report = run_doctor_json(&mut doctor_command(
        workspace.path(),
        local.path(),
        TEST_MEMBER_HANDLE,
    ));

    assert_eq!(report["exit_code"], 1);
    assert_eq!(find_checks(&report, "device.config").len(), 1);
    assert_eq!(
        find_issue(&report, "config_invalid")["severity"],
        "must_fix"
    );
    assert!(has_issue_check(&report, "device.config", "must_fix"));
    assert!(!find_checks(&report, "members.incoming").is_empty());
}

/// A workspace config.toml names cannot be resolved while the file can't be
/// read: that is the file's one issue, which the workspace points at, and the
/// diagnosis goes on.
#[test]
fn test_doctor_json_reports_a_workspace_config_cannot_name_and_continues() {
    let (_workspace, home, _ssh, _key) = setup_workspace();
    fs::write(home.path().join("config.toml"), "workspace = [\n").unwrap();
    let report = run_doctor_json(
        cmd()
            .args(["doctor", "--json", "--home"])
            .arg(home.path())
            .args(["--member-handle", TEST_MEMBER_HANDLE])
            .env_remove("KAPSARO_WORKSPACE"),
    );

    assert_eq!(report["exit_code"], 1);
    let project = &find_workspace(&report, "project");
    assert_eq!(project["source"], "config");
    let config = find_checks(&report, "device.config")[0];
    let issue = issue_of(&report, config);
    assert_eq!(issue["code"], "config_invalid");
    assert!(config["reason"]
        .as_str()
        .is_some_and(|reason| reason.contains("Invalid TOML")));
    let target = find_checks(&report, "workspace.target")
        .into_iter()
        .find(|check| check["workspace"] == project["id"])
        .unwrap();
    assert_eq!(target["result"], "not_checked", "{target:#}");
    let area = find_area(&report, "workspace", &project["id"]);
    assert_eq!(area["issues"], json!([issue["number"]]));
    assert!(!find_checks(&report, "key.keystore").is_empty());
}

#[test]
fn test_doctor_json_incomplete_workspace_fails() {
    let workspace = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    fs::create_dir_all(workspace.path().join("members/active")).unwrap();
    let report = run_doctor_json(&mut doctor_command(
        workspace.path(),
        home.path(),
        "alice@example.com",
    ));

    assert_eq!(report["status"], "not_ready");
    assert_eq!(report["exit_code"], 1);
    assert!(has_issue_check(&report, "workspace.layout", "must_fix"));
}

/// An owner config.toml can't name is the file's one issue: the keystore
/// checks that need the owner point at it, and the selected workspace's
/// member inspection still completes.
#[test]
fn test_doctor_json_reports_an_unreadable_owner_configuration() {
    let (workspace, home, _ssh, _key) = setup_workspace();
    fs::write(home.path().join("config.toml"), "member_handle = [\n").unwrap();
    let report = run_doctor_json(
        cmd()
            .args(["doctor", "--json", "--workspace"])
            .arg(workspace.path())
            .arg("--home")
            .arg(home.path())
            .env_remove("KAPSARO_MEMBER_HANDLE"),
    );

    assert_eq!(report["status"], "not_ready");
    assert_eq!(report["exit_code"], 1);
    let config = find_checks(&report, "device.config")[0];
    assert!(config["workspace"].is_null(), "{config:#}");
    let issue = issue_of(&report, config);
    assert_eq!(issue["severity"], "must_fix");
    assert!(config["reason"]
        .as_str()
        .unwrap()
        .contains("Invalid TOML in config file"));
    let keystore = find_checks(&report, "key.keystore")[0];
    assert_eq!(keystore["result"], "not_checked", "{keystore:#}");
    let key = find_area(&report, "key", &Value::Null);
    assert_eq!(key["issues"], json!([issue["number"]]));
    let project = &find_workspace(&report, "project")["id"];
    assert!(find_checks(&report, "members.incoming")
        .iter()
        .any(|check| check["workspace"] == *project && check["result"] == "ok"));
}

/// The trust store an environment key is judged with belongs to the key's own
/// member, as on the read path, whatever member handle the environment names.
#[test]
fn test_doctor_json_env_key_reads_as_the_keys_member() {
    let (workspace, key_home, _ssh, ssh_priv) = setup_workspace();
    let key = export_private_key(key_home.path(), &ssh_priv);
    let runner_home = setup_secret_home();
    let mut command = env_key_command(workspace.path(), runner_home.path(), &key);
    command.env("KAPSARO_MEMBER_HANDLE", BOB_MEMBER_HANDLE);
    let report = run_doctor_json(&mut command);

    assert_eq!(report["exit_code"], 0, "{report:#}");
    assert_eq!(report["reader"]["member_handle"], TEST_MEMBER_HANDLE);
    assert!(find_checks(&report, "key.member").iter().any(|check| {
        check["result"] == "not_applicable"
            && check["message"]
                == "The key comes from KAPSARO_PRIVATE_KEY, so the keystore is not used"
    }));
    let trust_store = find_checks(&report, "device.trust_store")[0];
    assert_eq!(trust_store["result"], "ok", "{trust_store:#}");
    let path = trust_store["subject"]["path"].as_str().unwrap();
    assert!(
        path.ends_with(&format!("{TEST_MEMBER_HANDLE}.json")),
        "{trust_store:#}"
    );
}

/// Local state entries other users can reach are reported one issue per path,
/// so the operator sees every entry to repair and the diagnosis still finishes.
#[test]
fn test_doctor_json_reports_each_exposed_local_state_entry() {
    let (workspace, home, _ssh, _key) = setup_workspace();
    let keystore_root = home.path().join("keys");
    let active_kid = load_active_kid(TEST_MEMBER_HANDLE, &keystore_root)
        .unwrap()
        .unwrap();
    let public_path = keystore_root
        .join(TEST_MEMBER_HANDLE)
        .join(active_kid)
        .join("public.json");
    fs::set_permissions(&public_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let report = run_doctor_json(&mut doctor_command(
        workspace.path(),
        home.path(),
        TEST_MEMBER_HANDLE,
    ));

    assert_eq!(report["status"], "ready_with_actions");
    assert_eq!(report["exit_code"], 0);
    let checks: Vec<&Value> = find_checks(&report, "device.files")
        .into_iter()
        .filter(|check| check["result"] == "issue")
        .collect();
    assert_eq!(checks.len(), 2, "{checks:#?}");
    let mut paths = Vec::new();
    for check in checks {
        assert_eq!(check["message"], "Entry is reachable by other users");
        assert_eq!(check["code"], "W_LOCAL_STATE_PERMISSIONS");
        let issue = issue_of(&report, check);
        assert_eq!(check["subject"], issue["subjects"][0]);
        assert_eq!(issue["code"], "local_state_exposed");
        assert_eq!(issue["severity"], "to_do");
        assert_eq!(issue["area"], "device");
        paths.push(issue["subjects"][0]["path"].as_str().unwrap().to_string());
    }
    paths.sort();
    let mut expected = vec![path_word(home.path()), path_word(&public_path)];
    expected.sort();
    assert_eq!(paths, expected);
}

/// A private key others can reach is refused rather than handed out, so the
/// diagnosis fails with one issue, which the key area points at since the key
/// was not loaded, and the repair named is the one `chmod` that fixes it.
#[test]
fn test_doctor_json_fails_on_an_exposed_private_key_and_names_the_chmod() {
    let (workspace, home, _ssh, _key) = setup_workspace();
    let keystore_root = home.path().join("keys");
    let active_kid = load_active_kid(TEST_MEMBER_HANDLE, &keystore_root)
        .unwrap()
        .unwrap();
    let private_path = keystore_root
        .join(TEST_MEMBER_HANDLE)
        .join(active_kid)
        .join("private.json");
    fs::set_permissions(&private_path, fs::Permissions::from_mode(0o644)).unwrap();
    let report = run_doctor_json(&mut doctor_command(
        workspace.path(),
        home.path(),
        TEST_MEMBER_HANDLE,
    ));

    assert_eq!(report["status"], "not_ready");
    assert_eq!(report["exit_code"], 1);
    let check = find_checks(&report, "device.files")
        .into_iter()
        .find(|check| check["result"] == "issue")
        .unwrap_or_else(|| panic!("{report:#}"));
    assert_eq!(check["message"], "Entry is reachable by other users");
    let issue = issue_of(&report, check);
    assert_eq!(issue["code"], "local_state_private_key_exposed");
    assert_eq!(issue["severity"], "must_fix");
    assert_eq!(
        strings(&find_action(issue, "run")["argv"]),
        ["chmod", "--", "go-rwx", &path_word(&private_path)]
    );
    assert_eq!(array(&report["issues"]).len(), 1, "{report:#}");
    assert_eq!(find_checks(&report, "key.pair")[0]["result"], "not_checked");
    let key = find_area(&report, "key", &Value::Null);
    assert_eq!(key["issues"], json!([issue["number"]]));
}

/// A link standing where the key document belongs is not a permission slip:
/// kapsaro refuses to follow it, so the key is not loaded, and no chmod is
/// offered for it.
#[test]
fn test_doctor_json_reports_a_linked_private_key_as_an_unsafe_entry() {
    let (workspace, home, _ssh, _key) = setup_workspace();
    let keystore_root = home.path().join("keys");
    let active_kid = load_active_kid(TEST_MEMBER_HANDLE, &keystore_root)
        .unwrap()
        .unwrap();
    let private_path = keystore_root
        .join(TEST_MEMBER_HANDLE)
        .join(active_kid)
        .join("private.json");
    let outside = home.path().join("outside-private.json");
    fs::copy(&private_path, &outside).unwrap();
    fs::remove_file(&private_path).unwrap();
    std::os::unix::fs::symlink(&outside, &private_path).unwrap();
    let report = run_doctor_json(&mut doctor_command(
        workspace.path(),
        home.path(),
        TEST_MEMBER_HANDLE,
    ));

    assert_eq!(report["exit_code"], 1);
    let check = find_checks(&report, "device.files")
        .into_iter()
        .find(|check| check["result"] == "issue")
        .unwrap_or_else(|| panic!("{report:#}"));
    let issue = issue_of(&report, check);
    assert_eq!(issue["code"], "local_state_unsafe_entry");
    assert_eq!(issue["severity"], "must_fix");
    assert_eq!(issue["actions"], json!([]));
    assert_eq!(find_checks(&report, "key.pair")[0]["result"], "not_checked");
}

/// A local state root under a directory another user can write is an issue of
/// its own, naming the directory to repair. The repair the check's reason
/// spells out stays with the check, and the issue's detail is left empty.
#[test]
fn test_doctor_json_reports_a_group_writable_home_ancestor() {
    let (workspace, home, _ssh, _key) = setup_workspace();
    let shared = home.path().join("shared");
    let nested_home = shared.join("home");
    fs::create_dir_all(&nested_home).unwrap();
    fs::set_permissions(&nested_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let report = run_doctor_json(&mut doctor_command(
        workspace.path(),
        &nested_home,
        TEST_MEMBER_HANDLE,
    ));

    // The nested home holds no keystore, which must be fixed.
    assert_eq!(report["status"], "not_ready");
    let check = find_checks(&report, "device.files")
        .into_iter()
        .find(|check| check["message"] == "Ancestor directory is writable by other users")
        .unwrap_or_else(|| panic!("{report:#}"));
    assert!(check["reason"]
        .as_str()
        .is_some_and(|reason| reason.contains("chmod go-w")));
    let issue = issue_of(&report, check);
    assert_eq!(issue["code"], "local_state_ancestor_writable");
    assert_eq!(issue["severity"], "to_do");
    assert_eq!(issue["detail"], Value::Null);
    assert_eq!(
        issue["subjects"],
        json!([{ "path": path_word(&fs::canonicalize(&shared).unwrap()) }])
    );
}

/// Selecting the local state root through a symlink is a supported layout, so
/// the chain that has to be safe is the one leading to the directory the link
/// resolves to.
#[test]
fn test_doctor_json_reports_a_group_writable_ancestor_behind_a_symlinked_home() {
    let (workspace, home, _ssh, _key) = setup_workspace();
    let shared = home.path().join("shared");
    let real_home = shared.join("real-home");
    fs::create_dir_all(&real_home).unwrap();
    fs::set_permissions(&real_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let links = TempDir::new().unwrap();
    let selected_home = links.path().join("selected-home");
    std::os::unix::fs::symlink(&real_home, &selected_home).unwrap();
    let report = run_doctor_json(&mut doctor_command(
        workspace.path(),
        &selected_home,
        TEST_MEMBER_HANDLE,
    ));

    let issue = find_issue(&report, "local_state_ancestor_writable");
    assert_eq!(issue["severity"], "to_do");
    assert_eq!(
        issue["subjects"],
        json!([{ "path": path_word(&fs::canonicalize(&shared).unwrap()) }])
    );
}

/// An ancestor that happens to be the working directory is still named by its
/// full path.
#[test]
fn test_doctor_json_names_an_ancestor_that_equals_the_working_directory() {
    let (workspace, home, _ssh, _key) = setup_workspace();
    let shared = home.path().join("shared");
    let nested_home = shared.join("home");
    fs::create_dir_all(&nested_home).unwrap();
    fs::set_permissions(&nested_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let mut command = doctor_command(workspace.path(), Path::new("home"), TEST_MEMBER_HANDLE);
    command.current_dir(&shared);
    let report = run_doctor_json(&mut command);

    let issue = find_issue(&report, "local_state_ancestor_writable");
    assert_eq!(
        issue["subjects"],
        json!([{ "path": path_word(&fs::canonicalize(&shared).unwrap()) }])
    );
}
