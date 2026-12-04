// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! E2E coverage for workspaces whose members generated hybrid or classical identity keys.
//! Runs the everyday commands in workspaces of hybrid members, classical members and a mix.

use crate::cli::common::{
    approve_member_key, approve_rewrap_with_new_member, assert_member_set_review_success, cmd,
    encrypt_file_with_member_set_review, rewrap_std_command, set_value_with_member_set_review,
    setup_workspace_with_init_args, BOB_MEMBER_HANDLE, TEST_MEMBER_HANDLE,
};
use predicates::prelude::*;
use std::fs;
use tempfile::TempDir;

const NO_PQC: &[&str] = &["--no-pqc"];
const DEFAULT_KEYS: &[&str] = &[];

struct Scenario {
    workspace: TempDir,
    home: TempDir,
    _ssh: TempDir,
    ssh_priv: std::path::PathBuf,
}

impl Scenario {
    fn owner_set(&self, key: &str, value: &str) {
        set_value_with_member_set_review(
            self.workspace.path(),
            self.home.path(),
            &self.ssh_priv,
            key,
            value,
            Some(TEST_MEMBER_HANDLE),
            None,
        );
    }

    fn get(&self, member_handle: &str, key: &str) -> String {
        let output = cmd()
            .args(["get", key, "--member-handle", member_handle, "--workspace"])
            .arg(self.workspace.path())
            .env("KAPSARO_HOME", self.home.path())
            .env("KAPSARO_SSH_IDENTITY", &self.ssh_priv)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn join_second_member(&self, key_args: &[&str]) {
        cmd()
            .args(["join"])
            .args(key_args)
            .args(["--member-handle", BOB_MEMBER_HANDLE, "--workspace"])
            .arg(self.workspace.path())
            .env("KAPSARO_HOME", self.home.path())
            .env("KAPSARO_SSH_IDENTITY", &self.ssh_priv)
            .assert()
            .success();
        approve_rewrap_with_new_member(&self.workspace, &self.home, &self.ssh_priv, &[]);
        approve_member_key(
            &self.workspace,
            &self.home,
            &self.ssh_priv,
            BOB_MEMBER_HANDLE,
            TEST_MEMBER_HANDLE,
        );
    }

    fn owner_encrypts_and_decrypts_a_file(&self) {
        let plain = self.home.path().join("plain.txt");
        let encrypted = self.home.path().join("plain.txt.encrypted");
        let decrypted = self.home.path().join("decrypted.txt");
        fs::write(&plain, b"file contents").unwrap();
        encrypt_file_with_member_set_review(
            self.workspace.path(),
            self.home.path(),
            &self.ssh_priv,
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
            .arg(self.workspace.path())
            .env("KAPSARO_HOME", self.home.path())
            .env("KAPSARO_SSH_IDENTITY", &self.ssh_priv)
            .assert()
            .success();
        assert_eq!(fs::read(&decrypted).unwrap(), b"file contents");
    }

    fn owner_rewraps(&self) {
        let mut command =
            rewrap_std_command(self.workspace.path(), self.home.path(), &self.ssh_priv);
        assert_member_set_review_success(&mut command);
    }

    fn owner_replaces_the_key_and_resigns_the_trust_store(&self, key_args: &[&str]) {
        cmd()
            .args(["key", "new"])
            .args(key_args)
            .args(["--member-handle", TEST_MEMBER_HANDLE, "-i"])
            .arg(&self.ssh_priv)
            .env("KAPSARO_HOME", self.home.path())
            .assert()
            .success();
        cmd()
            .args([
                "trust",
                "resign",
                "--member-handle",
                TEST_MEMBER_HANDLE,
                "-i",
            ])
            .arg(&self.ssh_priv)
            .env("KAPSARO_HOME", self.home.path())
            .assert()
            .success()
            .stderr(predicate::str::contains("Re-signed local trust store"));
    }
}

/// Initializes the workspace with the owner's key, joins a second member, and
/// runs the file, kv, rewrap and trust commands across both of them. The owner
/// finally replaces the key with one of the other kind and re-signs the trust store.
fn run_workspace_scenario(owner_key_args: &[&str], member_key_args: &[&str]) {
    let (workspace, home, ssh, ssh_priv) = setup_workspace_with_init_args(owner_key_args);
    let scenario = Scenario {
        workspace,
        home,
        _ssh: ssh,
        ssh_priv,
    };
    scenario.owner_set("FIRST_TOKEN", "first-value");
    scenario.join_second_member(member_key_args);

    scenario.owner_set("SECOND_TOKEN", "second-value");
    assert!(scenario
        .get(TEST_MEMBER_HANDLE, "FIRST_TOKEN")
        .contains("first-value"));
    assert!(scenario
        .get(BOB_MEMBER_HANDLE, "SECOND_TOKEN")
        .contains("second-value"));
    scenario.owner_encrypts_and_decrypts_a_file();
    scenario.owner_rewraps();
    let replacement_key_args = if owner_key_args == NO_PQC {
        DEFAULT_KEYS
    } else {
        NO_PQC
    };
    scenario.owner_replaces_the_key_and_resigns_the_trust_store(replacement_key_args);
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
