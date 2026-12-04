// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Registration use case entry points.
//! Decides whether a workspace and member key have to be created, then does it.

use crate::io::keystore::access::KeystoreAccess;
use crate::io::workspace::members::MemberWriteStore;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::public_key::GithubAccount;
use crate::service::key::generate::{
    generate_and_save_key_with_access, KeyGenerationHome, LocalKeyGenerationOptions,
};
use crate::service::key::github::{resolve_github_account, verify_preflight_github_binding};
use crate::service::key::timestamp::resolve_key_timestamps;
use crate::service::key::types::IdentityKeyKind;
use crate::service::online::{GitHubAccount, OnlineVerificationStatus};
use crate::service::ssh::SshSigningContextResolution;
use crate::service::workspace::WorkspaceCreationTarget;
use crate::Result;

use super::types::{
    ActiveMembershipState, MemberKeySetupResult, MemberSetupResult, RegistrationCommand,
    RegistrationKeyPlan, RegistrationKeyPlanResolution, RegistrationMode, RegistrationOutcome,
    RegistrationResult,
};
use super::workspace::{
    evaluate_init_workspace_status, require_join_workspace, resolve_active_membership_state,
    resolve_registration_paths, save_registration_member_with_access,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationDecision {
    Apply { overwrite: bool },
    Return(RegistrationResult),
    ConfirmOverwrite,
}

pub fn resolve_registration_command(
    workspace: &WorkspaceCreationTarget,
    member_handle: String,
    github_user: Option<String>,
    key_plan: RegistrationKeyPlan,
    mode: RegistrationMode,
    key_kind: IdentityKeyKind,
    ssh_ctx: Option<SshSigningContextResolution>,
) -> Result<RegistrationCommand> {
    match mode {
        RegistrationMode::Init => {
            evaluate_init_workspace_status(workspace)?;
        }
        RegistrationMode::Join => {
            require_join_workspace(workspace)?;
        }
    }
    let (setup, keystore) =
        ensure_registration_member_setup(member_handle, github_user, key_plan, key_kind, ssh_ctx)?;
    resolve_registration_context(workspace, mode, setup, keystore)
}

pub fn execute_registration_command(
    command: &RegistrationCommand,
    overwrite: bool,
) -> Result<RegistrationOutcome> {
    let result = save_registration_member_with_access(
        &command.members,
        &command.setup.member_handle,
        command.setup.kid(),
        overwrite,
        &command.keystore,
        command.target,
    )?;

    Ok(build_registration_outcome(command, result))
}

pub fn execute_registration_decision(
    command: &RegistrationCommand,
    decision: RegistrationDecision,
) -> Result<RegistrationOutcome> {
    match decision {
        RegistrationDecision::Apply { overwrite } => {
            execute_registration_command(command, overwrite)
        }
        RegistrationDecision::Return(result) => Ok(build_registration_outcome(command, result)),
        RegistrationDecision::ConfirmOverwrite => Err(crate::Error::build_invalid_operation_error(
            "Registration confirmation is required before finalizing".to_string(),
        )),
    }
}

pub fn evaluate_registration_decision(
    command: &RegistrationCommand,
    force: bool,
    prompt_available: bool,
) -> Result<RegistrationDecision> {
    match command.active_membership {
        ActiveMembershipState::SameKey => {
            return Ok(RegistrationDecision::Return(
                RegistrationResult::AlreadyExists,
            ));
        }
        ActiveMembershipState::None | ActiveMembershipState::DifferentKey => {}
    }

    if !command.conflict_exists {
        return Ok(RegistrationDecision::Apply { overwrite: force });
    }

    if force {
        return Ok(RegistrationDecision::Apply { overwrite: true });
    }

    if prompt_available {
        return Ok(RegistrationDecision::ConfirmOverwrite);
    }

    match command.mode {
        RegistrationMode::Init => Ok(RegistrationDecision::Return(RegistrationResult::Skipped)),
        RegistrationMode::Join => Err(crate::Error::build_invalid_operation_error(format!(
            "Member '{}' already exists. Use --force to overwrite.",
            command.setup.member_handle
        ))),
    }
}

fn build_registration_outcome(
    command: &RegistrationCommand,
    result: RegistrationResult,
) -> RegistrationOutcome {
    RegistrationOutcome {
        mode: command.mode,
        workspace_path: command.workspace_path.clone(),
        target: command.target,
        is_new_workspace: command.is_new_workspace,
        member_handle: command.setup.member_handle.clone(),
        key_result: command.setup.key_result.clone(),
        result,
    }
}

fn ensure_registration_member_setup(
    member_handle: String,
    github_user: Option<String>,
    key_plan: RegistrationKeyPlan,
    key_kind: IdentityKeyKind,
    ssh_ctx: Option<SshSigningContextResolution>,
) -> Result<(MemberSetupResult, KeystoreAccess)> {
    let member_handle = MemberHandle::try_from(member_handle)?;
    match key_plan.into_resolution() {
        RegistrationKeyPlanResolution::UseExisting {
            kid,
            expires_at,
            keystore,
        } => Ok((
            build_existing_member_setup(member_handle, kid, expires_at),
            keystore,
        )),
        RegistrationKeyPlanResolution::GenerateNew { home } => resolve_generated_member_setup(
            home,
            member_handle,
            github_user,
            key_kind,
            require_generation_ssh_context(ssh_ctx)?,
        ),
    }
}

fn resolve_generated_member_setup(
    home: KeyGenerationHome,
    member_handle: MemberHandle,
    github_user: Option<String>,
    key_kind: IdentityKeyKind,
    ssh_ctx: SshSigningContextResolution,
) -> Result<(MemberSetupResult, KeystoreAccess)> {
    let github_account = resolve_github_account(github_user)?;
    let github_verification =
        resolve_github_verification(&ssh_ctx.public_key, github_account.as_ref())?;
    let (key_result, keystore) = generate_member_key_result(
        home,
        member_handle.as_str(),
        github_account.map(|account| account.to_inner()),
        github_verification,
        key_kind,
        ssh_ctx,
    )?;

    Ok((
        build_generated_member_setup(member_handle, key_result),
        keystore,
    ))
}

fn build_existing_member_setup(
    member_handle: MemberHandle,
    kid: Kid,
    expires_at: String,
) -> MemberSetupResult {
    MemberSetupResult {
        member_handle,
        key_result: build_existing_member_key_result(kid, expires_at),
    }
}

fn resolve_registration_context(
    workspace: &WorkspaceCreationTarget,
    mode: RegistrationMode,
    setup: MemberSetupResult,
    keystore: KeystoreAccess,
) -> Result<RegistrationCommand> {
    let paths = resolve_registration_paths(workspace, mode, &setup.member_handle)?;
    let active_membership =
        resolve_active_membership_state(mode, &paths.workspace, &setup.member_handle, setup.kid())?;
    Ok(RegistrationCommand {
        mode,
        workspace_path: paths.workspace.path().to_path_buf(),
        members: MemberWriteStore::open(paths.workspace.directory())?,
        setup,
        target: paths.target,
        is_new_workspace: paths.is_new_workspace,
        conflict_exists: paths.conflict_exists,
        active_membership,
        keystore,
    })
}

fn resolve_github_verification(
    ssh_public_key: &str,
    github_account: Option<&GitHubAccount>,
) -> Result<OnlineVerificationStatus> {
    match github_account {
        Some(account) => verify_preflight_github_binding(ssh_public_key, account),
        None => Ok(OnlineVerificationStatus::NotConfigured),
    }
}

fn generate_member_key_result(
    home: KeyGenerationHome,
    member_handle: &str,
    github_account: Option<GithubAccount>,
    github_verification: OnlineVerificationStatus,
    key_kind: IdentityKeyKind,
    ssh_ctx: SshSigningContextResolution,
) -> Result<(MemberKeySetupResult, KeystoreAccess)> {
    let (created_at, expires_at) = resolve_key_timestamps(&None, &None)?;
    let saved = generate_and_save_key_with_access(LocalKeyGenerationOptions {
        member_handle: member_handle.to_string(),
        home,
        created_at,
        expires_at,
        no_activate: false,
        key_kind,
        github_account,
        github_verification,
        ssh_ctx,
    })?;
    let key_result = MemberKeySetupResult {
        kid: Kid::try_from(saved.result.kid)?,
        key_kind: Some(saved.result.key_kind),
        expires_at: saved.result.expires_at,
        ssh_fingerprint: Some(saved.result.ssh_fingerprint),
        ssh_determinism: Some(saved.result.ssh_determinism),
        github_verification: saved.result.github_verification,
    };
    Ok((key_result, saved.keystore))
}

fn build_generated_member_setup(
    member_handle: MemberHandle,
    key_result: MemberKeySetupResult,
) -> MemberSetupResult {
    MemberSetupResult {
        member_handle,
        key_result,
    }
}

fn build_existing_member_key_result(kid: Kid, expires_at: String) -> MemberKeySetupResult {
    MemberKeySetupResult {
        kid,
        key_kind: None,
        expires_at,
        ssh_fingerprint: None,
        ssh_determinism: None,
        github_verification: OnlineVerificationStatus::NotConfigured,
    }
}

fn require_generation_ssh_context(
    ssh_ctx: Option<SshSigningContextResolution>,
) -> Result<SshSigningContextResolution> {
    ssh_ctx.ok_or_else(|| {
        crate::Error::build_invalid_operation_error(
            "SSH signing context is required for key generation".to_string(),
        )
    })
}
