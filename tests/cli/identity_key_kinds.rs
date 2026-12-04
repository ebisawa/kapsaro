// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! E2E coverage for workspaces whose members generated hybrid or classical identity keys.
//! Runs the everyday commands in workspaces of hybrid members, classical members and a mix.

use crate::cli::common::{
    approve_member_key, approve_rewrap_with_new_member, assert_member_set_review_success, cmd,
    encrypt_file_with_member_set_review, Fixture, BOB_MEMBER_HANDLE, TEST_MEMBER_HANDLE,
};
use predicates::prelude::*;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const NO_PQC: &[&str] = &["--no-pqc"];
const DEFAULT_KEYS: &[&str] = &[];
const HYBRID_KEY_SUMMARY: &str = "  KEM: MLKEM768-X25519\n  Signature: MLDSA65-Ed25519-SHA512";
const CLASSICAL_KEY_SUMMARY: &str = "  KEM: X25519\n  Signature: Ed25519";

fn get(fixture: &Fixture, member_handle: &str, key: &str) -> String {
    let output = cmd()
        .args(["get", key, "--member-handle", member_handle, "--workspace"])
        .arg(fixture.workspace.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn join_second_member(fixture: &Fixture, key_args: &[&str]) {
    cmd()
        .args(["join"])
        .args(key_args)
        .args(["--member-handle", BOB_MEMBER_HANDLE, "--workspace"])
        .arg(fixture.workspace.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv)
        .assert()
        .success();
    approve_rewrap_with_new_member(&fixture.workspace, &fixture.home, &fixture.ssh_priv, &[]);
    approve_member_key(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        BOB_MEMBER_HANDLE,
        TEST_MEMBER_HANDLE,
    );
}

fn owner_encrypts_and_decrypts_a_file(fixture: &Fixture) {
    let plain = fixture.home.path().join("plain.txt");
    let encrypted = fixture.home.path().join("plain.txt.encrypted");
    let decrypted = fixture.home.path().join("decrypted.txt");
    fs::write(&plain, b"file contents").unwrap();
    encrypt_file_with_member_set_review(
        fixture.workspace.path(),
        fixture.home.path(),
        &fixture.ssh_priv,
        &plain,
        &encrypted,
        TEST_MEMBER_HANDLE,
    );
    cmd()
        .arg("decrypt")
        .arg(&encrypted)
        .arg("--out")
        .arg(&decrypted)
        .args(["--member-handle", TEST_MEMBER_HANDLE, "--workspace"])
        .arg(fixture.workspace.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv)
        .assert()
        .success();
    assert_eq!(fs::read(&decrypted).unwrap(), b"file contents");
}

/// Encrypts a file into the workspace as `member_handle` and returns its path.
fn member_encrypts_into_the_workspace(
    fixture: &Fixture,
    member_handle: &str,
    name: &str,
) -> PathBuf {
    let plain = fixture.home.path().join(format!("{name}.txt"));
    let encrypted = fixture.workspace.path().join("secrets").join(name);
    fs::write(&plain, b"file contents").unwrap();
    encrypt_file_with_member_set_review(
        fixture.workspace.path(),
        fixture.home.path(),
        &fixture.ssh_priv,
        &plain,
        &encrypted,
        member_handle,
    );
    encrypted
}

fn member_show_text(fixture: &Fixture, member_handle: &str) -> String {
    let output = cmd()
        .args(["member", "show", member_handle, "--workspace"])
        .arg(fixture.workspace.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn doctor_report(fixture: &Fixture) -> Value {
    let output = cmd()
        .args(["doctor", "--json", "--member-handle", TEST_MEMBER_HANDLE])
        .arg("--workspace")
        .arg(fixture.workspace.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_priv)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn owner_rewraps(fixture: &Fixture) {
    let mut command = fixture.rewrap_command(&[]);
    assert_member_set_review_success(&mut command);
}

/// Generates a replacement key for the owner, expecting `key_summary` in the
/// generated key's summary, and re-signs the trust store with it.
fn owner_replaces_the_key_and_resigns_the_trust_store(
    fixture: &Fixture,
    key_args: &[&str],
    key_summary: &str,
) {
    cmd()
        .args(["key", "new"])
        .args(key_args)
        .args(["--member-handle", TEST_MEMBER_HANDLE, "-i"])
        .arg(&fixture.ssh_priv)
        .env("KAPSARO_HOME", fixture.home.path())
        .assert()
        .success()
        .stderr(predicate::str::contains(key_summary));
    cmd()
        .args([
            "trust",
            "resign",
            "--member-handle",
            TEST_MEMBER_HANDLE,
            "-i",
        ])
        .arg(&fixture.ssh_priv)
        .env("KAPSARO_HOME", fixture.home.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("Re-signed local trust store"));
}

/// Initializes the workspace with the owner's key, joins a second member, and
/// runs the file, kv, rewrap and trust commands across both of them. The owner
/// finally replaces the key with one of the other kind and re-signs the trust store.
fn run_workspace_scenario(owner_key_args: &[&str], member_key_args: &[&str]) {
    let fixture = Fixture::with_init_args(owner_key_args);
    fixture.set_value("FIRST_TOKEN", "first-value");
    join_second_member(&fixture, member_key_args);

    fixture.set_value("SECOND_TOKEN", "second-value");
    assert!(get(&fixture, TEST_MEMBER_HANDLE, "FIRST_TOKEN").contains("first-value"));
    assert!(get(&fixture, BOB_MEMBER_HANDLE, "SECOND_TOKEN").contains("second-value"));
    owner_encrypts_and_decrypts_a_file(&fixture);
    owner_rewraps(&fixture);
    let (replacement_key_args, key_summary) = if owner_key_args == NO_PQC {
        (DEFAULT_KEYS, HYBRID_KEY_SUMMARY)
    } else {
        (NO_PQC, CLASSICAL_KEY_SUMMARY)
    };
    owner_replaces_the_key_and_resigns_the_trust_store(&fixture, replacement_key_args, key_summary);
}

#[test]
fn test_workspace_of_default_keys_runs_end_to_end_e2e() {
    run_workspace_scenario(DEFAULT_KEYS, DEFAULT_KEYS);
}

#[test]
fn test_workspace_of_no_pqc_keys_runs_end_to_end_e2e() {
    run_workspace_scenario(NO_PQC, NO_PQC);
}

#[test]
fn test_workspace_mixing_default_and_no_pqc_keys_runs_end_to_end_e2e() {
    run_workspace_scenario(DEFAULT_KEYS, NO_PQC);
}

fn inspect_text(path: &Path) -> String {
    let output = cmd().arg("inspect").arg(path).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn inspect_json(path: &Path) -> Value {
    let output = cmd()
        .args(["inspect", "--json"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn doctor_check<'a>(report: &'a Value, id: &str, subject_suffix: Option<&str>) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| {
            check["id"] == id
                && subject_suffix.is_none_or(|suffix| check["subject"].to_string().contains(suffix))
        })
        .unwrap_or_else(|| panic!("doctor reported no {id} check: {report}"))
}

#[test]
fn test_inspect_member_show_and_doctor_report_the_signature_algorithms_e2e() {
    let fixture = Fixture::with_init_args(DEFAULT_KEYS);
    fixture.set_value("FIRST_TOKEN", "first-value");
    join_second_member(&fixture, NO_PQC);
    let composite_signed = fixture.secrets_file();
    let ed25519_signed =
        member_encrypts_into_the_workspace(&fixture, BOB_MEMBER_HANDLE, "bob.txt.encrypted");

    let composite_text = inspect_text(&composite_signed);
    assert!(composite_text.contains("  Algorithm:   mldsa65-ed25519-sha512\n  Post-quantum: yes\n"));
    let ed25519_text = inspect_text(&ed25519_signed);
    assert!(ed25519_text
        .contains("  Algorithm:   eddsa-ed25519\n  Post-quantum: no (Ed25519 signature)\n"));
    let composite_json = inspect_json(&composite_signed);
    assert_eq!(composite_json["signature"]["hybrid_signed"], true);
    assert_eq!(
        composite_json["signature"]["signer_pub"]["protected"]["keys"]["sig"]["alg"],
        "MLDSA65-Ed25519-SHA512"
    );
    let ed25519_json = inspect_json(&ed25519_signed);
    assert_eq!(ed25519_json["signature"]["hybrid_signed"], false);
    assert_eq!(
        ed25519_json["signature"]["signer_pub"]["protected"]["keys"]["sig"]["crv"],
        "Ed25519"
    );

    assert!(member_show_text(&fixture, TEST_MEMBER_HANDLE)
        .contains("MLKEM768-X25519 + MLDSA65-Ed25519-SHA512"));
    assert!(member_show_text(&fixture, BOB_MEMBER_HANDLE).contains("X25519 + Ed25519"));

    let report = doctor_report(&fixture);
    let members = doctor_check(&report, "members.active.sig", None);
    assert_eq!(members["status"], "ok");
    assert_eq!(
        members["message"],
        format!("Verified active members with Ed25519 signing keys: {BOB_MEMBER_HANDLE}")
    );
    let composite = doctor_check(&report, "artifact.signature_alg", Some("default.kvenc"));
    assert_eq!(composite["status"], "ok");
    assert_eq!(
        composite["message"],
        "Signed with the hybrid post-quantum signature (mldsa65-ed25519-sha512)"
    );
    let classical = doctor_check(&report, "artifact.signature_alg", Some("bob.txt.encrypted"));
    assert_eq!(classical["status"], "ok");
    assert_eq!(classical["message"], "Signed with Ed25519 (eddsa-ed25519)");
    assert_ne!(report["status"], "fail", "{report}");
}
