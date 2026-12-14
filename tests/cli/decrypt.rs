// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for decrypt command
//!
//! Tests the decrypt command with CommonOptions, member_handle resolution, and file-enc format

use crate::cli::common::{
    cmd, encrypt_file_with_member_set_review, kapsaro_std_cmd,
    run_command_with_optional_prompt_pty, run_command_with_pty, setup_unapproved_file_read_fixture,
    setup_workspace, zeroed_signature_for_alg, TEST_MEMBER_HANDLE,
};
use crate::test_utils::{build_expiring_soon_timestamp, update_active_private_key_expires_at};
use kapsaro_core::test_support::helpers::kid::format_kid_display;
use kapsaro_core::test_support::storage::keystore::member::find_active_key_document;
use predicates::prelude::*;
use std::fs;
use tempfile::TempDir;

/// Saves a valid file artifact for argument-conflict tests.
fn save_test_encrypted_file(path: &std::path::Path) {
    let content =
        include_str!("../../crates/kapsaro-core/tests/fixtures/golden/v0.99/file_enc.json");
    fs::write(path, content).unwrap();
}

#[test]
fn test_decrypt_help_aligns_multiline_usage() {
    cmd()
        .arg("decrypt")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Usage: kapsaro decrypt [OPTIONS] <INPUT> (--out <OUT> | --stdout)\n       kapsaro decrypt [OPTIONS] --stdin (--out <OUT> | --stdout)",
        ));
}

#[test]
fn test_decrypt_missing_input() {
    cmd()
        .arg("decrypt")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "required arguments were not provided",
        ));
}

#[cfg(unix)]
#[test]
fn test_decrypt_unknown_signer_non_interactive_error() {
    let fixture = setup_unapproved_file_read_fixture();
    let output_path = fixture.home.path().join("must-not-exist.txt");

    cmd()
        .arg("decrypt")
        .arg(&fixture.artifact_path)
        .arg("--out")
        .arg(&output_path)
        .arg("--member-handle")
        .arg(crate::cli::common::ALICE_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity)
        .env("KAPSARO_STRICT_KEY_CHECKING", "yes")
        .assert()
        .failure()
        .stdout(predicate::str::contains("MUST_NOT_BE_DECRYPTED").not())
        .stderr(predicate::str::contains("Unknown signer kid"))
        .stderr(predicate::str::contains(fixture.unapproved_member_handle))
        .stderr(predicate::str::contains(&fixture.unapproved_kid))
        .stderr(predicate::str::contains("Interactive confirmation requires a terminal").not());

    assert!(!output_path.exists());
    assert!(!fixture.trust_store_path.exists());
}

#[cfg(unix)]
#[test]
fn test_decrypt_missing_output_fails_before_signer_review() {
    let fixture = setup_unapproved_file_read_fixture();
    let mut command = kapsaro_std_cmd();
    command
        .arg("decrypt")
        .arg(&fixture.artifact_path)
        .arg("--member-handle")
        .arg(crate::cli::common::ALICE_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity)
        .env("KAPSARO_STRICT_KEY_CHECKING", "yes");

    let result = run_command_with_optional_prompt_pty(&mut command, "Approve this key?", b"n\r");

    assert!(!result.status.success(), "{}", result.output);
    assert!(
        result.output.contains("requires either --out or --stdout"),
        "{}",
        result.output
    );
    assert!(
        !result.output.contains("Approve this key?"),
        "{}",
        result.output
    );
    assert!(
        !result.output.contains("MUST_NOT_BE_DECRYPTED"),
        "{}",
        result.output
    );
    assert!(
        !result.output.contains("Unknown signer kid"),
        "{}",
        result.output
    );
    assert!(!fixture.trust_store_path.exists());
}

#[cfg(unix)]
#[test]
fn test_decrypt_skips_known_signer_review_when_strict_checking_is_disabled() {
    let fixture = setup_unapproved_file_read_fixture();
    let output_path = fixture.home.path().join("strict-disabled.txt");

    cmd()
        .arg("decrypt")
        .arg(&fixture.artifact_path)
        .arg("--out")
        .arg(&output_path)
        .arg("--member-handle")
        .arg(crate::cli::common::ALICE_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity)
        .env("KAPSARO_STRICT_KEY_CHECKING", "no")
        .assert()
        .success()
        .stderr(predicate::str::contains("Approve this key?").not());

    assert_eq!(fs::read(&output_path).unwrap(), b"MUST_NOT_BE_DECRYPTED\n");
    assert!(!fixture.trust_store_path.exists());
}

#[cfg(unix)]
#[test]
fn test_decrypt_non_member_enabled_by_env_non_interactive_error() {
    let fixture = setup_unapproved_file_read_fixture();
    fs::remove_file(
        fixture
            .workspace
            .join("members/active")
            .join(format!("{}.json", fixture.unapproved_member_handle)),
    )
    .unwrap();
    let output_path = fixture.home.path().join("must-not-exist.txt");

    cmd()
        .arg("decrypt")
        .arg(&fixture.artifact_path)
        .arg("--out")
        .arg(&output_path)
        .arg("--member-handle")
        .arg(crate::cli::common::ALICE_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity)
        .env("KAPSARO_ALLOW_NON_MEMBER", "yes")
        .assert()
        .failure()
        .stdout(predicate::str::contains("MUST_NOT_BE_DECRYPTED").not())
        .stderr(predicate::str::contains("Signer is not in active members"))
        .stderr(predicate::str::contains(fixture.unapproved_member_handle))
        .stderr(predicate::str::contains(&fixture.unapproved_kid))
        .stderr(predicate::str::contains("Accept this signed artifact once?").not());

    assert!(!output_path.exists());
    assert!(!fixture.trust_store_path.exists());
}

#[cfg(unix)]
#[test]
fn test_decrypt_non_member_cli_acceptance_is_one_shot() {
    let fixture = setup_unapproved_file_read_fixture();
    fs::remove_file(
        fixture
            .workspace
            .join("members/active")
            .join(format!("{}.json", fixture.unapproved_member_handle)),
    )
    .unwrap();
    let output_path = fixture.home.path().join("accepted.txt");
    let mut command = kapsaro_std_cmd();
    command
        .arg("decrypt")
        .arg(&fixture.artifact_path)
        .arg("--out")
        .arg(&output_path)
        .arg("--allow-non-member")
        .arg("--member-handle")
        .arg(crate::cli::common::ALICE_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity);

    let result = run_command_with_pty(&mut command, "Accept this signed artifact once?", b"y\r");

    assert!(result.status.success(), "{}", result.output);
    assert!(result.output.contains(fixture.unapproved_member_handle));
    assert!(result
        .output
        .contains(&format_kid_display(&fixture.unapproved_kid).unwrap()));
    assert!(result.output.contains("SSH fingerprint"));
    assert!(result.output.contains("will not save the signer key"));
    assert!(result.output.contains("Current recipients"));
    assert_eq!(fs::read(&output_path).unwrap(), b"MUST_NOT_BE_DECRYPTED\n");
    assert!(!fixture.trust_store_path.exists());
}

#[cfg(unix)]
#[test]
fn test_decrypt_non_member_cli_rejection_has_no_side_effect() {
    let fixture = setup_unapproved_file_read_fixture();
    fs::remove_file(
        fixture
            .workspace
            .join("members/active")
            .join(format!("{}.json", fixture.unapproved_member_handle)),
    )
    .unwrap();
    let output_path = fixture.home.path().join("rejected.txt");
    let mut command = kapsaro_std_cmd();
    command
        .arg("decrypt")
        .arg(&fixture.artifact_path)
        .arg("--out")
        .arg(&output_path)
        .arg("--allow-non-member")
        .arg("--member-handle")
        .arg(crate::cli::common::ALICE_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity);

    let result = run_command_with_pty(&mut command, "Accept this signed artifact once?", b"n\r");

    assert!(!result.status.success(), "{}", result.output);
    assert!(result
        .output
        .contains("Non-member signer acceptance was rejected"));
    assert!(!output_path.exists());
    assert!(!fixture.trust_store_path.exists());
}

// ============================================================================
// Format detection tests
// ============================================================================

#[test]
fn test_decrypt_rejects_kv_enc_format() {
    // kv-enc format should be rejected with guidance to use `get` command
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let test_dir = home_dir.path();

    let encrypted_path = test_dir.join("test.kv");
    let content = r#":KAPSARO_KV 1
:HEAD eyJzaWQiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDAiLCJjcmVhdGVkX2F0IjoiMjAyNC0wMS0wMVQwMDowMDowMFoiLCJ1cGRhdGVkX2F0IjoiMjAyNC0wMS0wMVQwMDowMDowMFoifQ
:WRAP eyJ3cmFwIjpbeyJtX2lkIjoiYWxpY2VAZXhhbXBsZS5jb20iLCJraWQiOiIwMUhURVNUIiwiZW5jX2NrIjoiZHVtbXkifV19
DATABASE_URL eyJ2IjozLCJrIjoiREFUQUJBU0VfVVJMIiwiZSI6ImR1bW15In0
"#;
    fs::write(&encrypted_path, content).unwrap();

    cmd()
        .arg("decrypt")
        .arg(encrypted_path.to_str().unwrap())
        .arg("--out")
        .arg(test_dir.join("out.dat").to_str().unwrap())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Expected file-enc format"));
}

#[test]
fn test_decrypt_rejects_unknown_format() {
    // Test that decrypt rejects files with unknown format
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let test_dir = home_dir.path();

    // Create a file with unknown content
    let unknown_path = test_dir.join("unknown.txt");
    let output_path = test_dir.join("unknown.out");
    let content = "This is just some random text that doesn't match any format\n";
    fs::write(&unknown_path, content).unwrap();

    // Try to decrypt unknown file - should fail with specific error
    cmd()
        .arg("decrypt")
        .arg(unknown_path.to_str().unwrap())
        .arg("--out")
        .arg(output_path)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Expected file-enc format"));
}

// ============================================================================
// Roundtrip tests
// ============================================================================

#[test]
fn test_decrypt_file_enc_roundtrip_with_out() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();

    // 暗号化するテストデータ
    let original_content = b"SECRET_VALUE=hello_world\n";
    let input_file = home_dir.path().join("secret.txt");
    fs::write(&input_file, original_content).unwrap();

    let encrypted_file = home_dir.path().join("secret.txt.encrypted");
    let decrypted_file = home_dir.path().join("decrypted.txt");

    // encrypt で暗号化
    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    assert!(encrypted_file.exists(), "Encrypted file should exist");

    // decrypt --out で復号
    cmd()
        .arg("decrypt")
        .arg(encrypted_file.to_str().unwrap())
        .arg("--out")
        .arg(decrypted_file.to_str().unwrap())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .arg("--debug")
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "[CRYPTO] HKDF-SHA256: key possession: extract artifact key schedule format=file",
        ))
        .stderr(predicate::str::contains(
            "[CRYPTO] HKDF-SHA256: key possession: expand mac key format=file",
        ))
        .stderr(predicate::str::contains(
            "[CRYPTO] HMAC-SHA256: key possession: build verification message format=file",
        ))
        .stderr(predicate::str::contains(
            "[CRYPTO] HMAC-SHA256: key possession: verify tag format=file",
        ))
        .stderr(predicate::str::contains("domain=kapsaro:context").not())
        .stderr(predicate::str::contains("body_bytes_len=").not())
        .stderr(predicate::str::contains("expected_tag_len=").not())
        .stderr(predicate::str::contains("SECRET_VALUE=hello_world").not())
        .stderr(predicate::str::contains("Decrypted to:"))
        .stderr(predicate::str::contains("decrypted.txt"));

    assert!(decrypted_file.exists(), "Decrypted file should exist");
}

#[test]
fn test_decrypt_rejects_tampered_file_enc_signature() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let input_file = home_dir.path().join("tampered-secret.txt");
    fs::write(&input_file, b"SECRET_VALUE=must_not_decrypt\n").unwrap();
    let encrypted_file = home_dir.path().join("tampered-secret.txt.encrypted");
    let decrypted_file = home_dir.path().join("tampered-secret.out");

    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    let content = fs::read_to_string(&encrypted_file).unwrap();
    let mut document: serde_json::Value = serde_json::from_str(&content).unwrap();
    let alg = document["signature"]["alg"].as_str().unwrap().to_string();
    document["signature"]["sig"] = serde_json::Value::String(zeroed_signature_for_alg(&alg));
    fs::write(
        &encrypted_file,
        serde_json::to_string_pretty(&document).unwrap(),
    )
    .unwrap();

    cmd()
        .arg("decrypt")
        .arg(encrypted_file.to_str().unwrap())
        .arg("--out")
        .arg(decrypted_file.to_str().unwrap())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("Signature verification failed"));
}

#[test]
fn test_decrypt_surfaces_private_key_expiry_warning_on_stderr() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let home_ssh_dir = home_dir.path().join(".ssh");
    fs::create_dir_all(&home_ssh_dir).unwrap();
    fs::copy(&ssh_priv, home_ssh_dir.join("test_ed25519")).unwrap();
    fs::copy(
        ssh_priv.with_extension("pub"),
        home_ssh_dir.join("test_ed25519.pub"),
    )
    .unwrap();
    let expires_at = build_expiring_soon_timestamp(15);
    update_active_private_key_expires_at(home_dir.path(), TEST_MEMBER_HANDLE, &expires_at);
    let active_key = find_active_key_document(TEST_MEMBER_HANDLE, &home_dir.path().join("keys"))
        .unwrap()
        .unwrap();
    fs::write(
        workspace_dir
            .path()
            .join("members/active")
            .join(format!("{TEST_MEMBER_HANDLE}.json")),
        serde_json::to_string_pretty(&active_key.public_key).unwrap(),
    )
    .unwrap();

    let original_content = b"SECRET_VALUE=hello_world\n";
    let input_file = home_dir.path().join("expiry-secret.txt");
    fs::write(&input_file, original_content).unwrap();

    let encrypted_file = home_dir.path().join("expiry-secret.txt.encrypted");
    let decrypted_file = home_dir.path().join("expiry-decrypted.txt");

    let output = encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );
    assert!(output.contains("Warning: Local key expires in"), "{output}");
    assert!(output.contains(". Expires at: "), "{output}");
    assert!(!output.contains("\n         Expires at: "), "{output}");

    cmd()
        .arg("decrypt")
        .arg(encrypted_file.to_str().unwrap())
        .arg("--out")
        .arg(decrypted_file.to_str().unwrap())
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains("Warning: Local key expires in"));
}

#[test]
fn test_decrypt_nonexistent_file_fails() {
    cmd()
        .arg("decrypt")
        .arg("/nonexistent/path/to/file.kvenc")
        .assert()
        .failure();
}

#[test]
fn test_decrypt_file_with_stdout_writes_bytes_to_stdout() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let plaintext = b"SECRET_VALUE=hello_stdout\n";
    let input_file = home_dir.path().join("stdout-secret.txt");
    let encrypted_file = home_dir.path().join("stdout-secret.txt.encrypted");
    fs::write(&input_file, plaintext).unwrap();

    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    let assert = cmd()
        .arg("decrypt")
        .arg(&encrypted_file)
        .arg("--stdout")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains("Decrypted to:").not());

    assert_eq!(assert.get_output().stdout, plaintext);
}

#[test]
fn test_decrypt_stdin_with_out_writes_decrypted_file() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let plaintext = b"SECRET_VALUE=stdin_out\n";
    let input_file = home_dir.path().join("stdin-out-secret.txt");
    let encrypted_file = home_dir.path().join("stdin-out-secret.txt.encrypted");
    let decrypted_file = home_dir.path().join("stdin-out-secret.txt.decrypted");
    fs::write(&input_file, plaintext).unwrap();

    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    let encrypted = fs::read_to_string(&encrypted_file).unwrap();

    cmd()
        .arg("decrypt")
        .arg("--stdin")
        .arg("--out")
        .arg(&decrypted_file)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .write_stdin(encrypted)
        .assert()
        .success()
        .stderr(predicate::str::contains("stdin-out-secret.txt.decrypted"));

    assert_eq!(fs::read(&decrypted_file).unwrap(), plaintext);
}

#[test]
fn test_decrypt_stdin_with_stdout_writes_bytes_to_stdout() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let plaintext = vec![0x00, 0x01, 0x02, b'a', b'\n', 0xff];
    let input_file = home_dir.path().join("stdin-stdout-secret.bin");
    let encrypted_file = home_dir.path().join("stdin-stdout-secret.bin.encrypted");
    fs::write(&input_file, &plaintext).unwrap();

    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    let assert = cmd()
        .arg("decrypt")
        .arg("--stdin")
        .arg("--stdout")
        .arg("--debug")
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .write_stdin(fs::read_to_string(&encrypted_file).unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains("Decrypted to:").not());

    assert_eq!(assert.get_output().stdout, plaintext);
}

#[test]
fn test_decrypt_file_requires_out_or_stdout() {
    let (workspace_dir, home_dir, _ssh_temp, ssh_priv) = setup_workspace();
    let plaintext = b"SECRET_VALUE=needs_output\n";
    let input_file = home_dir.path().join("needs-output.txt");
    let encrypted_file = home_dir.path().join("needs-output.txt.encrypted");
    fs::write(&input_file, plaintext).unwrap();

    encrypt_file_with_member_set_review(
        workspace_dir.path(),
        home_dir.path(),
        &ssh_priv,
        &input_file,
        &encrypted_file,
        TEST_MEMBER_HANDLE,
    );

    cmd()
        .arg("decrypt")
        .arg(&encrypted_file)
        .arg("--member-handle")
        .arg(TEST_MEMBER_HANDLE)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "requires either --out or --stdout",
        ));
}

#[test]
fn test_decrypt_rejects_stdout_and_out_together() {
    let temp_dir = TempDir::new().unwrap();
    let input_file = temp_dir.path().join("test.enc");
    let output_file = temp_dir.path().join("output.dat");
    save_test_encrypted_file(&input_file);

    cmd()
        .arg("decrypt")
        .arg(input_file.to_str().unwrap())
        .arg("--stdout")
        .arg("--out")
        .arg(&output_file)
        .assert()
        .failure()
        .stderr(predicate::str::contains("--stdout").and(predicate::str::contains("--out")));
}

#[test]
fn test_decrypt_rejects_input_and_stdin_together() {
    let temp_dir = TempDir::new().unwrap();
    let input_file = temp_dir.path().join("test.enc");
    save_test_encrypted_file(&input_file);

    cmd()
        .arg("decrypt")
        .arg(input_file.to_str().unwrap())
        .arg("--stdin")
        .arg("--stdout")
        .write_stdin(fs::read_to_string(&input_file).unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("--stdin").and(predicate::str::contains("<INPUT>")));
}

#[cfg(unix)]
#[test]
fn test_decrypt_accepts_lowercase_display_kid() {
    let fixture = setup_unapproved_file_read_fixture();
    let display_kid = format_kid_display(&fixture.unapproved_kid).unwrap();

    cmd()
        .arg("decrypt")
        .arg(&fixture.artifact_path)
        .arg("--stdout")
        .arg("--member-handle")
        .arg(fixture.unapproved_member_handle)
        .arg("--kid")
        .arg(display_kid.to_ascii_lowercase())
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity)
        .assert()
        .success()
        .stdout("MUST_NOT_BE_DECRYPTED\n");
}
