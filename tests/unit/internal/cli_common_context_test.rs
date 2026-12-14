// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests CLI-owned environment and configuration input resolution.
//! Covers precedence and conditional SSH agent socket discovery.

use std::env;
use std::path::PathBuf;

use crate::cli::options::CommonOptions;
use crate::test_utils::EnvGuard;
use kapsaro_core::api::trust::{
    StrictKeyChecking, StrictKeyCheckingResolution, StrictKeyCheckingSource,
};
use kapsaro_test_support::fixture::{local_state_temp_dir, save_local_state_file};
use serial_test::serial;

use super::CliContext;

fn build_context(home: &std::path::Path) -> CliContext {
    CliContext::resolve(&CommonOptions {
        home: Some(home.to_path_buf()),
        ..CommonOptions::default()
    })
    .expect("CLI context should resolve")
}

#[test]
#[serial]
fn test_global_selection_uses_initial_home_over_workspace_environment() {
    let _guard = EnvGuard::new(&["HOME", "KAPSARO_WORKSPACE"]);
    let home = tempfile::TempDir::new().unwrap();
    env::set_var("HOME", home.path());
    env::set_var("KAPSARO_WORKSPACE", "/missing/lower-priority-workspace");
    let context = CliContext::resolve(&CommonOptions {
        global: true,
        ..CommonOptions::default()
    })
    .unwrap();
    env::set_var("HOME", "/different-home");
    assert_eq!(
        context.registration_workspace_target().unwrap().path(),
        home.path().join(".kapsaro")
    );
}

#[test]
#[serial]
fn test_global_selection_validates_home_before_workspace_access() {
    let _guard = EnvGuard::new(&["HOME"]);
    for value in [None, Some(""), Some("relative/home")] {
        match value {
            Some(value) => env::set_var("HOME", value),
            None => env::remove_var("HOME"),
        }
        let result = CliContext::resolve(&CommonOptions {
            global: true,
            ..CommonOptions::default()
        });
        let error = result
            .err()
            .expect("global selection requires an absolute HOME");
        assert!(error.to_string().contains("HOME"));
    }
}

fn save_github_user_config(home: &std::path::Path, github_user: &str) {
    save_local_state_file(
        &home.join("config.toml"),
        format!("github_user = \"{github_user}\"\n"),
    );
}

fn save_invalid_identity_agent_config(home: &std::path::Path) {
    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    std::fs::write(
        ssh_dir.join("config"),
        "Host *\n    IdentityAgent ${KAPSARO_UNDEFINED_IDENTITY_AGENT_TEST}/agent.sock\n",
    )
    .unwrap();
}

fn build_ssh_keygen_context(home: &std::path::Path, identity: PathBuf) -> CliContext {
    CliContext::resolve(&CommonOptions {
        home: Some(home.to_path_buf()),
        identity: Some(identity),
        ssh_keygen: true,
        ..CommonOptions::default()
    })
    .expect("CLI context should resolve")
}

#[test]
#[serial]
fn test_github_user_invalid_cli_value_error() {
    let _guard = EnvGuard::new(&["KAPSARO_GITHUB_USER"]);
    let home = local_state_temp_dir();
    env::remove_var("KAPSARO_GITHUB_USER");

    let result = build_context(home.path()).github_user(Some("alice/keys".to_string()));

    assert!(result.is_err());
}

#[test]
#[serial]
fn test_github_user_invalid_environment_value_error() {
    let _guard = EnvGuard::new(&["KAPSARO_GITHUB_USER"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_GITHUB_USER", "alice?tab=keys");

    let result = build_context(home.path()).github_user(None);

    assert!(result.is_err());
}

#[test]
#[serial]
fn test_github_user_invalid_config_value_error() {
    let _guard = EnvGuard::new(&["KAPSARO_GITHUB_USER"]);
    let home = local_state_temp_dir();
    env::remove_var("KAPSARO_GITHUB_USER");
    save_github_user_config(home.path(), "alice#keys");

    let result = build_context(home.path()).github_user(None);

    assert!(result.is_err());
}

#[test]
#[serial]
fn test_github_user_cli_value_precedes_invalid_lower_priority_values() {
    let _guard = EnvGuard::new(&["KAPSARO_GITHUB_USER"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_GITHUB_USER", "alice?tab=keys");
    save_github_user_config(home.path(), "alice#keys");

    let result = build_context(home.path())
        .github_user(Some("cli-user".to_string()))
        .expect("valid CLI value should take precedence");

    assert_eq!(result.as_deref(), Some("cli-user"));
}

#[test]
#[serial]
fn test_github_user_environment_value_precedes_invalid_config_value() {
    let _guard = EnvGuard::new(&["KAPSARO_GITHUB_USER"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_GITHUB_USER", "env-user");
    save_github_user_config(home.path(), "alice#keys");

    let result = build_context(home.path())
        .github_user(None)
        .expect("valid environment value should take precedence");

    assert_eq!(result.as_deref(), Some("env-user"));
}

#[test]
#[serial]
fn test_member_handle_cli_value_precedes_invalid_config_file() {
    let _guard = EnvGuard::new(&["KAPSARO_MEMBER_HANDLE"]);
    let home = local_state_temp_dir();
    env::remove_var("KAPSARO_MEMBER_HANDLE");
    save_local_state_file(&home.path().join("config.toml"), "member_handle = [\n");

    let result = build_context(home.path())
        .member_handle(Some("alice@example.com".to_string()))
        .expect("CLI member handle must avoid unrelated config parsing");

    assert_eq!(result.as_deref(), Some("alice@example.com"));
}

#[test]
#[serial]
fn test_member_handle_environment_value_precedes_invalid_config_file() {
    let _guard = EnvGuard::new(&["KAPSARO_MEMBER_HANDLE"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_MEMBER_HANDLE", "alice@example.com");
    save_local_state_file(&home.path().join("config.toml"), "member_handle = [\n");

    let result = build_context(home.path())
        .member_handle(None)
        .expect("environment member handle must avoid unrelated config parsing");

    assert_eq!(result.as_deref(), Some("alice@example.com"));
}

#[test]
#[serial]
fn test_strict_key_checking_defaults_to_enabled_without_the_environment_variable() {
    let _guard = EnvGuard::new(&["KAPSARO_STRICT_KEY_CHECKING"]);
    let home = local_state_temp_dir();
    env::remove_var("KAPSARO_STRICT_KEY_CHECKING");

    let resolution = build_context(home.path())
        .strict_key_checking()
        .expect("an unset value should resolve");

    assert_eq!(resolution.mode, StrictKeyChecking::Yes);
    assert_eq!(resolution.source, StrictKeyCheckingSource::Default);
}

#[test]
#[serial]
fn test_strict_key_checking_reads_no_regardless_of_letter_case() {
    let _guard = EnvGuard::new(&["KAPSARO_STRICT_KEY_CHECKING"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_STRICT_KEY_CHECKING", "NO");

    let resolution = build_context(home.path())
        .strict_key_checking()
        .expect("an upper-case no should resolve");

    assert_eq!(resolution.mode, StrictKeyChecking::No);
    assert_eq!(resolution.source, StrictKeyCheckingSource::ExplicitEnv);
}

#[test]
#[serial]
fn test_strict_key_checking_reads_yes_regardless_of_letter_case() {
    let _guard = EnvGuard::new(&["KAPSARO_STRICT_KEY_CHECKING"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_STRICT_KEY_CHECKING", "Yes");

    let resolution = build_context(home.path())
        .strict_key_checking()
        .expect("a mixed-case yes should resolve");

    assert_eq!(resolution.mode, StrictKeyChecking::Yes);
    assert_eq!(resolution.source, StrictKeyCheckingSource::ExplicitEnv);
}

/// An explicit `yes` carries the same mode as the default, so only the source
/// separates a caller that asked for strict checking from one that never set
/// the variable.
#[test]
#[serial]
fn test_strict_key_checking_reports_an_explicit_yes_as_environment_sourced() {
    let _guard = EnvGuard::new(&["KAPSARO_STRICT_KEY_CHECKING"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_STRICT_KEY_CHECKING", "yes");

    let resolution = build_context(home.path())
        .strict_key_checking()
        .expect("an explicit yes should resolve");

    assert_eq!(
        resolution,
        StrictKeyCheckingResolution::explicit(StrictKeyChecking::Yes)
    );
}

#[test]
#[serial]
fn test_strict_key_checking_rejects_a_value_that_is_neither_yes_nor_no() {
    let _guard = EnvGuard::new(&["KAPSARO_STRICT_KEY_CHECKING"]);
    let home = local_state_temp_dir();
    env::set_var("KAPSARO_STRICT_KEY_CHECKING", "maybe");

    let error = build_context(home.path())
        .strict_key_checking()
        .expect_err("a value outside yes and no should be rejected");

    assert_eq!(error.rule(), Some("E_CONFIG_VALUE_INVALID"));
    assert!(
        error
            .format_user_message()
            .contains("KAPSARO_STRICT_KEY_CHECKING"),
        "{error}"
    );
}

#[test]
#[serial]
fn test_configured_member_handle_stops_before_the_single_member_keystore() {
    let _guard = EnvGuard::new(&["KAPSARO_MEMBER_HANDLE"]);
    let home = local_state_temp_dir();
    env::remove_var("KAPSARO_MEMBER_HANDLE");
    save_local_state_file(
        &home.path().join("config.toml"),
        "member_handle = \"alice@example.com\"\n",
    );

    let resolved = build_context(home.path())
        .configured_member_handle(None)
        .expect("the configured member handle should resolve");

    assert_eq!(resolved.as_deref(), Some("alice@example.com"));
}

#[test]
#[serial]
fn test_optional_local_state_caches_missing_home() {
    let _guard = EnvGuard::new(&["HOME", "KAPSARO_HOME"]);
    env::remove_var("HOME");
    env::remove_var("KAPSARO_HOME");
    let context = CliContext::resolve(&CommonOptions::default()).unwrap();

    assert!(context.optional_local_state().unwrap().is_none());

    env::set_var("HOME", PathBuf::from("/must/not/be/re_resolved"));
    assert!(context.optional_local_state().unwrap().is_none());
}

#[test]
#[serial]
fn test_explicit_workspace_resolution_does_not_require_home() {
    let _guard = EnvGuard::new(&["HOME", "KAPSARO_HOME", "KAPSARO_WORKSPACE"]);
    let workspace = tempfile::TempDir::new().unwrap();
    env::remove_var("HOME");
    env::remove_var("KAPSARO_HOME");
    env::remove_var("KAPSARO_WORKSPACE");
    std::fs::create_dir_all(workspace.path().join("members/active")).unwrap();
    std::fs::create_dir_all(workspace.path().join("members/incoming")).unwrap();
    std::fs::create_dir(workspace.path().join("secrets")).unwrap();
    let context = CliContext::resolve(&CommonOptions {
        workspace: Some(workspace.path().to_path_buf()),
        ..CommonOptions::default()
    })
    .unwrap();

    assert_eq!(context.workspace_access().unwrap().path(), workspace.path());
}

#[test]
#[serial]
fn test_global_selection_is_independent_of_local_state_home() {
    let _guard = EnvGuard::new(&["HOME", "KAPSARO_HOME"]);
    let home = tempfile::TempDir::new().unwrap();
    let local = local_state_temp_dir();
    env::set_var("HOME", home.path());
    env::set_var("KAPSARO_HOME", local.path());
    for explicit in [None, Some(local.path().join("other"))] {
        let context = CliContext::resolve(&CommonOptions {
            global: true,
            home: explicit.clone(),
            ..CommonOptions::default()
        })
        .unwrap();
        assert_eq!(
            context.registration_workspace_target().unwrap().path(),
            home.path().join(".kapsaro")
        );
        assert_eq!(
            context.base_dir().unwrap(),
            explicit.as_deref().unwrap_or(local.path())
        );
    }
}

#[test]
#[serial]
fn test_explicit_global_alias_retains_global_kind() {
    use kapsaro_core::api::workspace::WorkspaceKind;
    let _guard = EnvGuard::new(&["HOME"]);
    let home = tempfile::TempDir::new().unwrap();
    let global = home.path().join(".kapsaro");
    std::fs::create_dir_all(global.join("members/active")).unwrap();
    std::fs::create_dir_all(global.join("members/incoming")).unwrap();
    std::fs::create_dir(global.join("secrets")).unwrap();
    let alias = home.path().join("alias");
    std::os::unix::fs::symlink(&global, &alias).unwrap();
    env::set_var("HOME", home.path());
    let context = CliContext::resolve(&CommonOptions {
        workspace: Some(alias),
        ..CommonOptions::default()
    })
    .unwrap();
    assert_eq!(
        context.workspace_access().unwrap().kind(),
        WorkspaceKind::Global
    );
}

#[test]
#[serial]
fn test_workspace_selection_retains_directory_after_root_replacement() {
    use kapsaro_core::api::workspace::{WorkspaceAccess, WorkspaceKind};
    let _guard = EnvGuard::new(&["HOME"]);
    let home = tempfile::TempDir::new().unwrap();
    let global = home.path().join(".kapsaro");
    std::fs::create_dir_all(global.join("members/active")).unwrap();
    std::fs::create_dir_all(global.join("members/incoming")).unwrap();
    std::fs::create_dir(global.join("secrets")).unwrap();
    env::set_var("HOME", home.path());
    let context = CliContext::resolve(&CommonOptions {
        global: true,
        ..CommonOptions::default()
    })
    .unwrap();
    let original = context.workspace_access().unwrap().clone();
    std::fs::rename(&global, home.path().join("original")).unwrap();
    std::fs::create_dir(&global).unwrap();
    let replacement = WorkspaceAccess::open(global, WorkspaceKind::Global).unwrap();
    assert!(context
        .workspace_access()
        .unwrap()
        .same_directory(&original)
        .unwrap());
    assert!(!context
        .workspace_access()
        .unwrap()
        .same_directory(&replacement)
        .unwrap());
}

#[test]
#[serial]
fn test_home_git_root_requires_explicit_global_registration() {
    let _guard = EnvGuard::new(&["HOME", "KAPSARO_HOME", "KAPSARO_WORKSPACE"]);
    let home = tempfile::TempDir::new().unwrap();
    let local = local_state_temp_dir();
    std::fs::create_dir(home.path().join(".git")).unwrap();
    env::set_var("HOME", home.path());
    env::set_var("KAPSARO_HOME", local.path());
    env::remove_var("KAPSARO_WORKSPACE");
    kapsaro_test_support::guards::with_temp_cwd(home.path(), || {
        for existing in [false, true] {
            if existing {
                std::fs::create_dir_all(home.path().join(".kapsaro/members/active")).unwrap();
                std::fs::create_dir(home.path().join(".kapsaro/secrets")).unwrap();
            }
            let context = CliContext::resolve(&CommonOptions::default()).unwrap();
            let error = context.registration_workspace_target().unwrap_err();
            assert!(error.to_string().contains("--global"));
            let error = context.workspace_access().unwrap_err();
            assert_eq!(error.kind(), kapsaro_core::ErrorKind::NotFound);
        }
    });
}

#[test]
#[serial]
fn test_worktree_global_candidate_reports_regular_workspace_missing() {
    let _guard = EnvGuard::new(&["HOME", "KAPSARO_HOME", "KAPSARO_WORKSPACE"]);
    let home = tempfile::TempDir::new().unwrap();
    let worktree = tempfile::TempDir::new().unwrap();
    let local = local_state_temp_dir();
    let gitdir = home.path().join(".git/worktrees/topic");
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();
    std::fs::write(
        worktree.path().join(".git"),
        format!("gitdir: {}\n", gitdir.display()),
    )
    .unwrap();
    std::fs::create_dir_all(home.path().join(".kapsaro/members/active")).unwrap();
    std::fs::create_dir(home.path().join(".kapsaro/secrets")).unwrap();
    env::set_var("HOME", home.path());
    env::set_var("KAPSARO_HOME", local.path());
    env::remove_var("KAPSARO_WORKSPACE");
    kapsaro_test_support::guards::with_temp_cwd(worktree.path(), || {
        let context = CliContext::resolve(&CommonOptions::default()).unwrap();
        let error = context.workspace_access().unwrap_err();
        assert_eq!(error.kind(), kapsaro_core::ErrorKind::NotFound);
        assert!(error.to_string().contains("--workspace"));
    });
}

#[test]
#[serial]
fn test_ssh_keygen_private_identity_skips_invalid_identity_agent() {
    let _guard = EnvGuard::new(&[
        "HOME",
        "SSH_AUTH_SOCK",
        "KAPSARO_UNDEFINED_IDENTITY_AGENT_TEST",
    ]);
    let home = local_state_temp_dir();
    env::set_var("HOME", home.path());
    env::remove_var("SSH_AUTH_SOCK");
    env::remove_var("KAPSARO_UNDEFINED_IDENTITY_AGENT_TEST");
    save_invalid_identity_agent_config(home.path());
    let context = build_ssh_keygen_context(home.path(), home.path().join("id_ed25519"));

    context
        .ssh_signing_inputs()
        .expect("private identity should not require SSH agent socket resolution");
}

#[test]
#[serial]
fn test_ssh_keygen_public_identity_invalid_identity_agent_error() {
    let _guard = EnvGuard::new(&[
        "HOME",
        "SSH_AUTH_SOCK",
        "KAPSARO_UNDEFINED_IDENTITY_AGENT_TEST",
    ]);
    let home = local_state_temp_dir();
    env::set_var("HOME", home.path());
    env::remove_var("SSH_AUTH_SOCK");
    env::remove_var("KAPSARO_UNDEFINED_IDENTITY_AGENT_TEST");
    save_invalid_identity_agent_config(home.path());
    let context = build_ssh_keygen_context(home.path(), home.path().join("id_ed25519.pub"));

    let error = context
        .ssh_signing_inputs()
        .expect_err("public identity should require SSH agent socket resolution");

    assert!(
        error
            .to_string()
            .contains("KAPSARO_UNDEFINED_IDENTITY_AGENT_TEST"),
        "{error}"
    );
}

#[test]
#[serial]
fn test_cli_ssh_identity_expands_tilde_from_initial_home() {
    let _guard = EnvGuard::new(&["HOME"]);
    let home = local_state_temp_dir();
    env::set_var("HOME", home.path());
    let context = build_ssh_keygen_context(home.path(), "~/identity".into());
    env::remove_var("HOME");
    assert_eq!(
        context
            .ssh_identity(kapsaro_core::api::ssh::SshSigningMethod::SshKeygen)
            .unwrap(),
        Some(home.path().join("identity"))
    );
}

#[cfg(unix)]
#[test]
#[serial]
fn test_member_handle_cli_value_precedes_non_unicode_environment() {
    use std::os::unix::ffi::OsStrExt;
    let _guard = EnvGuard::new(&["KAPSARO_MEMBER_HANDLE"]);
    let home = local_state_temp_dir();
    env::set_var(
        "KAPSARO_MEMBER_HANDLE",
        std::ffi::OsStr::from_bytes(&[0xff]),
    );
    let context = build_context(home.path());
    let explicit = "alice@example.com";
    assert_eq!(
        context
            .member_handle(Some(explicit.into()))
            .unwrap()
            .as_deref(),
        Some(explicit)
    );
    assert!(context
        .member_handle(None)
        .unwrap_err()
        .to_string()
        .contains("invalid UTF-8"));
}
