// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! doctor command - read-only workspace health diagnostics.

use std::path::{Path, PathBuf};

use clap::Args;

use crate::cli::common::output::json::doctor::print_doctor_report;
use crate::cli::common::output::text::doctor::{
    format_doctor_report, DoctorReportView, DoctorTextOptions, LocalStateSource,
};
use crate::cli::common::{context::CliContext, env_mode::capture_doctor_ci_readiness};
use crate::cli::options::{DoctorOutputOptions, MemberHandleOption};
use kapsaro_core::api::doctor::{
    execute_doctor_command, DoctorCiReadiness, DoctorRequest, DoctorSelection,
};
use kapsaro_core::Result;

#[derive(Debug, Clone, Args)]
pub(crate) struct DoctorArgs {
    /// Common options shared across commands
    #[command(flatten)]
    pub common: DoctorOutputOptions,

    #[command(flatten)]
    pub member: MemberHandleOption,
}

pub(crate) fn run(args: DoctorArgs) -> Result<i32> {
    let context = CliContext::resolve_doctor(&args.common);
    let text_options = build_text_options(&args, &context);
    let ci = capture_doctor_ci_readiness(&context);
    let workspaces = context.doctor_workspace_resolutions();
    let selection = text_options.selection.clone();
    // Asked the way `kapsaro init` asks it, so `init` is offered only where it
    // would find where to create the workspace.
    let workspace_creatable = context.registration_workspace_target().is_ok();
    // Environment-variable key mode must not open the local state home just to
    // name an owner: the key names its own member, and only an explicitly
    // given handle stands in when the key cannot be loaded.
    let member_handle = match &ci {
        DoctorCiReadiness::Active { .. } => Ok(args.member.member_handle.clone()),
        DoctorCiReadiness::Inactive => context.configured_member_handle(args.member.member_handle),
    };
    let report = execute_doctor_command(DoctorRequest {
        local_state: context.into_optional_local_state().and_then(|state| {
            state.ok_or_else(|| {
                kapsaro_core::Error::build_config_error("Local state home could not be resolved")
            })
        }),
        workspaces,
        member_handle,
        ci,
        selection,
        workspace_creatable,
        current_dir: text_options.current_dir.clone(),
    })?;
    if args.common.json.json {
        print_doctor_report(&report)?;
    } else {
        let view = DoctorReportView::from(&report);
        print!("{}", format_doctor_report(&view, &text_options));
    }
    Ok(report.exit_code())
}

/// What the text output needs from the command line and the environment,
/// taken before the diagnosis starts.
///
/// `console` turns color off when stdout is not a terminal or NO_COLOR is set,
/// unless CLICOLOR_FORCE is set; NO_COLOR is checked again here so that it
/// wins over CLICOLOR_FORCE too.
fn build_text_options(args: &DoctorArgs, context: &CliContext) -> DoctorTextOptions {
    let local_state_source = if args.common.home.home.is_some() {
        LocalStateSource::Cli
    } else if std::env::var_os("KAPSARO_HOME").is_some() {
        LocalStateSource::Environment
    } else {
        LocalStateSource::Default
    };
    DoctorTextOptions {
        verbose: args.common.verbose.verbose,
        color: console::colors_enabled() && std::env::var_os("NO_COLOR").is_none(),
        current_dir: context.current_dir().ok().map(Path::to_path_buf),
        home_dir: std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from),
        selection: DoctorSelection {
            home: args.common.home.home.clone(),
            member_handle: args.member.member_handle.clone(),
            workspace: args.common.workspace.workspace.clone(),
        },
        local_state_source,
    }
}
