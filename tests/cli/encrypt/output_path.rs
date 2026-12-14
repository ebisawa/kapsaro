// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Output path-related encryption tests

use crate::cli::common::{
    cmd, encrypt_file_with_member_set_review, encrypt_stdin_with_member_set_review,
    kapsaro_std_cmd, run_command_with_pty, setup_workspace, ALICE_MEMBER_HANDLE,
    TEST_MEMBER_HANDLE,
};
use kapsaro_core::test_support::domain::wire::format;
use kapsaro_test_support::fixture::setup_test_workspace;
use predicates::prelude::*;
use std::fs;

fn parse_json_from_transcript(transcript: &str) -> serde_json::Value {
    let start = transcript
        .find('{')
        .expect("transcript should contain JSON");
    serde_json::from_str(&transcript[start..]).expect("stdout JSON should parse")
}

#[test]
fn test_encrypt_default_output_is_encrypted_in_cwd() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE]);

    let input_path = workspace_dir.join("data.bin");
    fs::write(&input_path, b"some data").unwrap();

    let mut command = crate::cli::common::kapsaro_std_cmd();
    command
        .arg("encrypt")
        .arg(&input_path)
        .arg("--workspace")
        .arg(&workspace_dir)
        .arg("--member-handle")
        .arg(ALICE_MEMBER_HANDLE)
        .current_dir(temp_dir.path())
        .env("KAPSARO_HOME", temp_dir.path())
        .env(
            "KAPSARO_SSH_IDENTITY",
            temp_dir.path().join(".ssh/test_ed25519"),
        );
    crate::cli::common::assert_member_set_review_success(&mut command);

    let expected = temp_dir.path().join("data.bin.encrypted");
    assert!(
        expected.is_file(),
        "Should create data.bin.encrypted in cwd"
    );
    let content = fs::read_to_string(expected).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert_eq!(parsed["protected"]["format"], format::FILE_ENC_V1);
}

#[test]
fn test_encrypt_existing_output_without_terminal_error() {
    let (workspace, home, _ssh_temp, identity) = setup_workspace();
    let input = workspace.path().join("data.bin");
    fs::write(&input, b"data").unwrap();
    for explicit in [false, true] {
        let name = if explicit {
            "custom"
        } else {
            "data.bin.encrypted"
        };
        let output = home.path().join(name);
        fs::write(&output, b"original").unwrap();
        let mut command = cmd();
        command
            .arg("encrypt")
            .arg(&input)
            .arg("--workspace")
            .arg(workspace.path())
            .arg("--member-handle")
            .arg(TEST_MEMBER_HANDLE)
            .current_dir(home.path())
            .env("KAPSARO_HOME", home.path())
            .env("KAPSARO_SSH_IDENTITY", &identity);
        if explicit {
            command.arg("--out").arg(&output);
        }
        command
            .assert()
            .failure()
            .stderr(predicate::str::contains("already exists").and(predicate::str::contains(name)));
        assert_eq!(fs::read(&output).unwrap(), b"original");
    }
}

#[test]
fn test_encrypt_existing_output_requires_interactive_approval() {
    let (workspace, home, _ssh_temp, identity) = setup_workspace();
    let input = home.path().join("data.bin");
    let output = home.path().join("custom");
    fs::write(&input, b"data").unwrap();
    fs::write(&output, b"original").unwrap();
    let mut command = kapsaro_std_cmd();
    command
        .arg("encrypt")
        .arg(&input)
        .arg("--out")
        .arg(&output)
        .arg("--workspace")
        .arg(workspace.path())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .env("KAPSARO_HOME", home.path())
        .env("KAPSARO_SSH_IDENTITY", &identity);

    let declined = run_command_with_pty(&mut command, "Overwrite?", b"n\r");
    assert!(!declined.status.success(), "{}", declined.output);
    assert!(declined.output.contains("custom"), "{}", declined.output);
    assert_eq!(fs::read(&output).unwrap(), b"original");

    let accepted = run_command_with_pty(&mut command, "Overwrite?", b"y\r");
    assert!(accepted.status.success(), "{}", accepted.output);
    assert!(
        accepted.output.contains("Encrypted to:"),
        "{}",
        accepted.output
    );
    assert_ne!(fs::read(&output).unwrap(), b"original");
}

#[test]
fn test_encrypt_explicit_out_option_reports_output_path() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let input_file = home_dir.path().join("data.txt");
    let output_file = home_dir.path().join("custom_output.encrypted");
    fs::write(&input_file, b"secret").unwrap();

    let output = encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &output_file,
        TEST_MEMBER_HANDLE,
    );
    assert!(output.contains("Encrypted to:"), "{output}");
    assert!(output.contains("custom_output.encrypted"), "{output}");
}

#[test]
fn test_encrypt_stdin_with_out_option_writes_encrypted_file() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let output_file = home_dir.path().join("stdin_output.encrypted");

    let output = encrypt_stdin_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        b"secret from stdin",
        Some(&output_file),
        false,
        TEST_MEMBER_HANDLE,
    );
    assert!(output.contains("stdin_output.encrypted"), "{output}");

    let content = fs::read_to_string(&output_file).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert_eq!(parsed["protected"]["format"], format::FILE_ENC_V1);
}

#[test]
fn test_encrypt_stdin_with_stdout_writes_json_to_stdout() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    let output = encrypt_stdin_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        b"secret from stdin",
        None,
        true,
        TEST_MEMBER_HANDLE,
    );
    assert!(!output.contains("Encrypted to:"), "{output}");
    let parsed = parse_json_from_transcript(&output);
    assert_eq!(parsed["protected"]["format"], format::FILE_ENC_V1);
}

#[test]
fn test_encrypt_file_with_stdout_writes_json_to_stdout() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let input_file = home_dir.path().join("data.txt");
    fs::write(&input_file, b"secret").unwrap();

    let mut command = crate::cli::common::kapsaro_std_cmd();
    command
        .arg("encrypt")
        .arg(&input_file)
        .arg("--stdout")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", &ssh_priv);
    let output = crate::cli::common::assert_member_set_review_success(&mut command);
    assert!(!output.contains("Encrypted to:"), "{output}");
    let parsed = parse_json_from_transcript(&output);
    assert_eq!(parsed["protected"]["format"], format::FILE_ENC_V1);
}

#[test]
fn test_encrypt_stdin_requires_out_or_stdout() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    cmd()
        .arg("encrypt")
        .arg("--stdin")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .write_stdin("secret from stdin")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--stdin requires either --out or --stdout",
        ));
}

#[test]
fn test_encrypt_rejects_stdout_and_out_together() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let input_file = home_dir.path().join("data.txt");
    let output_file = home_dir.path().join("custom_output.encrypted");
    fs::write(&input_file, b"secret").unwrap();

    cmd()
        .arg("encrypt")
        .arg(input_file.to_str().unwrap())
        .arg("--stdout")
        .arg("--out")
        .arg(&output_file)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("--stdout").and(predicate::str::contains("--out")));
}

#[test]
fn test_encrypt_stdin_stdout_roundtrip_preserves_binary_bytes() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let plaintext = vec![0x00, 0x01, 0x02, b'a', b'\n', 0xff];

    let encrypted_output = cmd()
        .arg("encrypt")
        .arg("--stdin")
        .arg("--stdout")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .write_stdin(plaintext.clone())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let decrypted_output = cmd()
        .arg("decrypt")
        .arg("--stdin")
        .arg("--stdout")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .write_stdin(encrypted_output)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    assert_eq!(decrypted_output, plaintext);
}

#[test]
fn test_encrypt_rejects_control_character_input_filename_for_default_output() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let input_file = home_dir.path().join("bad\nname.txt");
    fs::write(&input_file, b"secret").unwrap();

    cmd()
        .arg("encrypt")
        .arg(&input_file)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("Invalid input filename"));
}

#[test]
fn test_encrypt_quiet_suppresses_output_path_notice() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let input_file = home_dir.path().join("quiet.txt");
    let output_file = home_dir.path().join("quiet.txt.encrypted");
    fs::write(&input_file, b"quiet secret").unwrap();

    let mut command = crate::cli::common::kapsaro_std_cmd();
    command
        .arg("encrypt")
        .arg(&input_file)
        .arg("--out")
        .arg(&output_file)
        .arg("--quiet")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", &ssh_priv);

    let output = crate::cli::common::assert_member_set_review_success(&mut command);

    assert!(output_file.exists());
    assert!(!output.contains("Encrypted to:"), "{output}");
}
