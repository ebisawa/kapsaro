// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Registration command entry point.
//! Drives workspace creation, key generation and member registration.

mod output;

use crate::cli::common::command::require_member_handle;
use crate::cli::common::context::CliContext;
use crate::cli::common::output::text::layout::escape_field;
use crate::cli::common::output::text::print_warning_line;
use crate::cli::common::output::text::registration::print_init_noop_summary;
use crate::cli::common::presentation::tty;
use crate::cli::common::ssh::resolve_ssh_context;
use crate::cli::identity_prompt;
use crate::cli::options::ToCommonOptions;
use kapsaro_core::api::registration::command::IdentityKeyKind;
use kapsaro_core::api::registration::command::{
    evaluate_registration_decision, execute_registration_decision, resolve_registration_command,
    RegistrationDecision,
};
use kapsaro_core::api::registration::key_plan::open_registration_local_state;
use kapsaro_core::api::registration::types::{RegistrationCommand, RegistrationMode};
use kapsaro_core::api::registration::{
    ensure_init_workspace_structure, evaluate_init_workspace_status, InitWorkspaceState,
};
use kapsaro_core::api::workspace::WorkspaceCreationTarget;
use kapsaro_core::Error;
use output::{print_missing_key_notice, print_registration_outcome};

pub(crate) fn run_registration_command(
    common: impl ToCommonOptions,
    force: bool,
    github_user: Option<String>,
    member_handle: Option<String>,
    key_kind: IdentityKeyKind,
    mode: RegistrationMode,
) -> Result<(), Error> {
    let context = CliContext::resolve(&common)?;
    let workspace = context.registration_workspace_target()?;
    if run_existing_init(workspace, mode)? {
        return Ok(());
    }
    validate_registration_workspace(workspace, mode)?;

    let command = resolve_registration_command_from_local_state(
        &context,
        workspace,
        member_handle,
        github_user,
        key_kind,
        mode,
    )?;
    let outcome =
        execute_registration_decision(&command, resolve_registration_decision(&command, force)?)?;
    print_registration_outcome(&outcome)?;
    Ok(())
}

/// Complete or reuse an initialized workspace without resolving a member identity.
/// Returns whether the command was fully answered here.
fn run_existing_init(
    workspace: &WorkspaceCreationTarget,
    mode: RegistrationMode,
) -> Result<bool, Error> {
    if let RegistrationMode::Init = mode {
        let init_workspace = evaluate_init_workspace_status(workspace)?;
        if matches!(
            init_workspace.state,
            InitWorkspaceState::NoOp | InitWorkspaceState::CompleteStructure
        ) {
            ensure_init_workspace_structure(workspace)?;
            if init_workspace.state == InitWorkspaceState::CompleteStructure {
                eprintln!(
                    "Completed workspace structure: {}",
                    escape_field(&workspace.path().display().to_string())
                );
            }
            print_init_noop_summary(&init_workspace.workspace_path);
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_registration_workspace(
    workspace: &WorkspaceCreationTarget,
    mode: RegistrationMode,
) -> Result<(), Error> {
    if mode == RegistrationMode::Join {
        workspace
            .existing_access()
            .ok_or_else(|| {
                Error::build_not_found_error(format!(
                    "Workspace does not exist: {}. Initialize it before joining.",
                    escape_field(&workspace.path().display().to_string())
                ))
            })?
            .validate()?;
    }
    Ok(())
}

/// Resolve the member handle, key plan, GitHub user and SSH context from local
/// state, then build the `RegistrationCommand` they decide together.
fn resolve_registration_command_from_local_state(
    context: &CliContext,
    workspace: &WorkspaceCreationTarget,
    member_handle: Option<String>,
    github_user: Option<String>,
    key_kind: IdentityKeyKind,
    mode: RegistrationMode,
) -> Result<RegistrationCommand, Error> {
    // One opened local state directory answers both the member handle fallback
    // and the key plan, so a generated key lands where the plan was decided.
    let local_state = open_registration_local_state(context.local_state()?)?;
    let member_handle = require_member_handle(context.member_handle(member_handle)?, true)?;
    let key_plan = local_state.resolve_key_plan(&member_handle)?;
    let needs_new_key = key_plan.needs_new_key();
    if needs_new_key {
        print_missing_key_notice(&member_handle);
    } else {
        print_unapplied_no_pqc_notice(key_kind);
    }
    let github_user = identity_prompt::resolve_cli_key_generation_github_user(
        needs_new_key,
        github_user,
        context,
    )?;
    let ssh_ctx = resolve_registration_ssh_context(needs_new_key, context)?;
    resolve_registration_command(
        workspace,
        member_handle,
        github_user,
        key_plan,
        mode,
        key_kind,
        ssh_ctx,
    )
}

/// An existing key keeps its algorithms, so a request for traditional keys cannot apply.
fn print_unapplied_no_pqc_notice(key_kind: IdentityKeyKind) {
    if key_kind == IdentityKeyKind::Traditional {
        print_warning_line("Warning: --no-pqc was not applied because an existing key is used");
    }
}

fn resolve_registration_decision(
    command: &RegistrationCommand,
    force: bool,
) -> Result<RegistrationDecision, Error> {
    let decision = evaluate_registration_decision(command, force, tty::is_interactive())?;
    match decision {
        RegistrationDecision::ConfirmOverwrite => {
            if identity_prompt::confirm_member_overwrite(&command.setup.member_handle)? {
                Ok(RegistrationDecision::Apply { overwrite: true })
            } else {
                Ok(RegistrationDecision::Return(
                    kapsaro_core::api::registration::types::RegistrationResult::AlreadyExists,
                ))
            }
        }
        other => Ok(other),
    }
}

fn resolve_registration_ssh_context(
    needs_new_key: bool,
    context: &CliContext,
) -> Result<Option<kapsaro_core::api::ssh::SshSigningContextResolution>, Error> {
    if needs_new_key {
        Ok(Some(resolve_ssh_context(context)?))
    } else {
        Ok(None)
    }
}
