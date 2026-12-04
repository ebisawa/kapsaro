// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

// Shared CLI test fixture for workspaces of any key kind, including mixed X-Wing and X25519 members.
// Builds workspaces (`Fixture::with_init_args`), adds and approves members, runs doctor and finds a doctor check.

use super::execution::{cmd, kapsaro_std_cmd, run_command_with_pty, run_command_with_pty_script};
use super::review::set_value_with_member_set_review;
use super::workspace::setup_workspace_with_init_args;
use kapsaro_test_support::constants::{BOB_MEMBER_HANDLE, TEST_MEMBER_HANDLE};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use tempfile::TempDir;

/// Value stored under `SERVICE_TOKEN` by `Fixture::with_hybrid_kv_file`.
pub const SERVICE_TOKEN_VALUE: &str = "mixed-suite-token";

/// A workspace, its home directory and the SSH identity of the workspace owner.
pub struct Fixture {
    pub workspace: TempDir,
    pub home: TempDir,
    _ssh: TempDir,
    pub ssh_priv: PathBuf,
}

impl Fixture {
    /// Builds a workspace initialized with `init_args` for the owner member.
    pub fn with_init_args(init_args: &[&str]) -> Self {
        let (workspace, home, ssh, ssh_priv) = setup_workspace_with_init_args(init_args);
        Self {
            workspace,
            home,
            _ssh: ssh,
            ssh_priv,
        }
    }

    /// Builds a workspace whose kv file was written by the X-Wing owner member.
    pub fn with_hybrid_kv_file() -> Self {
        let fixture = Self::with_init_args(&[]);
        fixture.set_value("SERVICE_TOKEN", SERVICE_TOKEN_VALUE);
        fixture
    }

    pub fn secrets_file(&self) -> PathBuf {
        self.workspace.path().join("secrets").join("default.kvenc")
    }

    /// Sets a kv entry as the owner member, handling the member set review.
    pub fn set_value(&self, key: &str, value: &str) -> String {
        set_value_with_member_set_review(
            self.workspace.path(),
            self.home.path(),
            &self.ssh_priv,
            key,
            value,
            Some(TEST_MEMBER_HANDLE),
            None,
        )
    }

    /// Builds `kapsaro rewrap` for the owner member with extra arguments, without running it.
    pub fn rewrap_command(&self, extra_args: &[&str]) -> StdCommand {
        let mut command =
            rewrap_std_command(self.workspace.path(), self.home.path(), &self.ssh_priv);
        command.args(extra_args);
        command
    }

    /// Runs `kapsaro doctor --json` for the owner member and returns the parsed report.
    pub fn doctor_report(&self) -> Value {
        let mut command = kapsaro_std_cmd();
        command.args(["doctor", "--json"]);
        let output = self.with_context(&mut command).output().unwrap();
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Adds the workspace, owner member handle and home/identity environment to a command.
    pub fn with_context<'a>(&self, command: &'a mut StdCommand) -> &'a mut StdCommand {
        apply_owner_context(
            command,
            self.workspace.path(),
            self.home.path(),
            &self.ssh_priv,
        )
    }
}

/// Finds the doctor check with `id`, narrowed to subjects containing `subject_suffix` when given.
pub fn find_doctor_check<'a>(
    report: &'a Value,
    id: &str,
    subject_suffix: Option<&str>,
) -> &'a Value {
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

/// A workspace whose kv file was written by an X-Wing member, then joined by an
/// X25519 member. Returns the output of the rewrap that added the new member.
pub fn setup_workspace_with_x25519_member() -> (Fixture, String) {
    let fixture = Fixture::with_hybrid_kv_file();
    let bob_public_key = fixture.home.path().join("bob-public.json");
    add_bob_to_incoming(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        &bob_public_key,
        &["--no-pqc"],
    );
    let rewrap_output =
        approve_rewrap_with_new_member(&fixture.workspace, &fixture.home, &fixture.ssh_priv, &[]);
    approve_member_key(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        BOB_MEMBER_HANDLE,
        TEST_MEMBER_HANDLE,
    );
    (fixture, rewrap_output)
}

/// Creates Bob's key, exports its public half and adds it to the workspace's incoming members.
pub fn add_bob_to_incoming(
    workspace_dir: &TempDir,
    home_dir: &TempDir,
    ssh_priv: &Path,
    bob_public_key: &Path,
    key_new_args: &[&str],
) {
    cmd()
        .arg("key")
        .arg("new")
        .args(key_new_args)
        .arg("--member-handle")
        .arg(BOB_MEMBER_HANDLE)
        .arg("-i")
        .arg(ssh_priv)
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .success();

    cmd()
        .arg("key")
        .arg("export")
        .arg("--member-handle")
        .arg(BOB_MEMBER_HANDLE)
        .arg("--out")
        .arg(bob_public_key)
        .env("KAPSARO_HOME", home_dir.path())
        .assert()
        .success();

    cmd()
        .arg("member")
        .arg("add")
        .arg(bob_public_key)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap())
        .assert()
        .success();
}

/// Runs `kapsaro rewrap` as the owner, approving the incoming member and the member set review.
pub fn approve_rewrap_with_new_member(
    workspace_dir: &TempDir,
    home_dir: &TempDir,
    ssh_priv: &Path,
    extra_args: &[&str],
) -> String {
    let mut command = rewrap_std_command(workspace_dir.path(), home_dir.path(), ssh_priv);
    command.args(extra_args);
    let result = run_command_with_pty_script(
        &mut command,
        &[
            ("Accept?", b"y"),
            ("Trust this member set for this secret? [y/N]", b"y\r"),
        ],
    );
    assert!(
        result.status.success(),
        "rewrap should approve new incoming member\n{}",
        result.output
    );
    result.output
}

/// Runs `kapsaro member verify --approve` for `subject_handle` as `owner_handle`.
pub fn approve_member_key(
    workspace_dir: &TempDir,
    home_dir: &TempDir,
    ssh_priv: &Path,
    owner_handle: &str,
    subject_handle: &str,
) {
    let mut command = kapsaro_std_cmd();
    command
        .arg("member")
        .arg("verify")
        .arg("--approve")
        .arg("--member-handle")
        .arg(owner_handle)
        .arg(subject_handle)
        .arg("--workspace")
        .arg(workspace_dir.path())
        .env("KAPSARO_HOME", home_dir.path())
        .env("KAPSARO_SSH_IDENTITY", ssh_priv.to_str().unwrap());
    let result = run_command_with_pty(&mut command, "Approve this key?", b"y\r");
    assert!(
        result.status.success(),
        "member verify --approve should approve {subject_handle} for {owner_handle}\n{}",
        result.output
    );
}

/// Builds `kapsaro rewrap` for the owner member without running it.
pub fn rewrap_std_command(workspace: &Path, home: &Path, ssh_priv: &Path) -> StdCommand {
    let mut command = kapsaro_std_cmd();
    command.arg("rewrap");
    apply_owner_context(&mut command, workspace, home, ssh_priv);
    command
}

/// Adds the workspace, owner member handle and home/identity environment to a command.
fn apply_owner_context<'a>(
    command: &'a mut StdCommand,
    workspace: &Path,
    home: &Path,
    ssh_priv: &Path,
) -> &'a mut StdCommand {
    command
        .arg("--workspace")
        .arg(workspace)
        .args(["--member-handle", TEST_MEMBER_HANDLE])
        .env("KAPSARO_HOME", home)
        .env("KAPSARO_SSH_IDENTITY", ssh_priv)
}
