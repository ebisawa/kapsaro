// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `import` command

use crate::cli::common::{
    cmd, import_file_with_member_set_review, setup_secret_home, setup_unapproved_kv_read_fixture,
    setup_workspace, setup_workspace_with_kv_entries, ALICE_MEMBER_HANDLE,
};
use predicates::prelude::*;
use std::fs;

#[test]
fn test_import_dotenv_file() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    // Create .env file
    let env_file = workspace_dir.path().join("test.env");
    fs::write(
        &env_file,
        "DB_URL=postgres://localhost\nAPI_KEY=secret123\nPORT=8080\n",
    )
    .unwrap();

    // Import
    let output = import_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &env_file,
        false,
    );
    assert!(output.contains("Imported 3 entries"), "{output}");

    // Verify values can be retrieved
    for (key, expected_value) in &[
        ("DB_URL", "postgres://localhost"),
        ("API_KEY", "secret123"),
        ("PORT", "8080"),
    ] {
        cmd()
            .arg("get")
            .arg(key)
            .arg("--workspace")
            .arg(workspace_dir.path())
            .env("KAPSARO_HOME", home_dir.path())
            .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
            .assert()
            .success()
            .stdout(predicate::str::contains(*expected_value));
    }
}

#[test]
fn test_import_reports_invalid_line_before_opening_workspace_error() {
    let home_dir = setup_secret_home();
    let env_file = home_dir.path().join("bad.env");
    fs::write(&env_file, "VALID_KEY=value\nINVALID LINE WITHOUT EQUALS\n").unwrap();

    cmd()
        .arg("import")
        .arg(env_file.to_str().unwrap())
        .arg("--workspace")
        .arg(home_dir.path().join("missing"))
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("Line 2: missing '=' separator"));
}

#[test]
fn test_import_multiline_quoted_value_error_omits_value() {
    let home_dir = setup_secret_home();
    let env_file = home_dir.path().join("multiline.env");
    fs::write(
        &env_file,
        "DATABASE_URL=\"\npostgres://app:hunter2@db/prod?sslmode=require\"\n",
    )
    .unwrap();

    cmd()
        .arg("import")
        .arg(&env_file)
        .arg("--workspace")
        .arg(home_dir.path().join("missing"))
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("Line 1:"))
        .stderr(predicate::str::contains("hunter2").not());
}

#[test]
fn test_import_get_all_with_key_roundtrip() {
    let value = "first\nsecond\r\n\t\"quoted\"\\n";
    let (workspace, home, _ssh_temp, identity) =
        setup_workspace_with_kv_entries(&[("TOKEN", value)]);
    let run = |args: &[&str]| {
        let mut command = cmd();
        command
            .args(args)
            .arg("--workspace")
            .arg(workspace.path())
            .env("KAPSARO_HOME", home.path())
            .env("KAPSARO_SSH_IDENTITY", &identity);
        command
    };

    let export = run(&["get", "--all", "--with-key"]).assert().success();
    let output = &export.get_output().stdout;
    assert_eq!(
        output,
        b"TOKEN=\"first\\nsecond\\r\\n\\t\\\"quoted\\\"\\\\n\"\n"
    );
    let env_file = workspace.path().join("export.env");
    fs::write(&env_file, output).unwrap();
    run(&["import", "-n", "copy"])
        .arg(env_file)
        .assert()
        .success();
    run(&["get", "-n", "copy", "TOKEN"])
        .assert()
        .success()
        .stdout(format!("{value}\n"));
}

#[test]
fn test_import_nonexistent_file_fails() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    cmd()
        .arg("import")
        .arg("/nonexistent/path/test.env")
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure();
}

#[test]
fn test_import_empty_file_before_recipient_review_error() {
    let fixture = setup_unapproved_kv_read_fixture();
    let original = fs::read(&fixture.artifact_path).unwrap();
    let env_file = fixture.workspace.join("empty.env");
    fs::write(&env_file, "# only comments\n\n").unwrap();

    cmd()
        .arg("import")
        .arg(env_file)
        .args(["--member-handle", ALICE_MEMBER_HANDLE])
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity)
        .env("KAPSARO_STRICT_KEY_CHECKING", "yes")
        .assert()
        .failure()
        .stderr(predicate::str::contains("No valid entries found"));
    assert!(!fixture.trust_store_path.exists());
    assert_eq!(fs::read(&fixture.artifact_path).unwrap(), original);
}

#[test]
fn test_import_with_json_output() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let env_file = workspace_dir.path().join("test.env");
    fs::write(&env_file, "KEY1=value1\nKEY2=value2\n").unwrap();

    let output = import_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &env_file,
        true,
    );
    let json_start = output.find('{').expect("import output should include JSON");
    let parsed: serde_json::Value =
        serde_json::from_str(&output[json_start..]).expect("import JSON should parse");
    assert_eq!(parsed["success"], true);
    assert_eq!(parsed["summary"]["imported"], 2);
    assert_eq!(parsed["summary"]["file"], "default");
}

#[cfg(unix)]
#[test]
fn test_import_reads_symlinked_input_file() {
    use std::os::unix::fs::symlink;

    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let real_env = workspace_dir.path().join("real.env");
    let symlink_env = workspace_dir.path().join("symlink.env");
    fs::write(&real_env, "KEY1=value1\n").unwrap();
    symlink(&real_env, &symlink_env).unwrap();

    cmd()
        .arg("import")
        .arg(symlink_env.to_str().unwrap())
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains("Imported 1 entries"));
}
