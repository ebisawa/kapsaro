// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Text renderer for doctor reports.
//! Answers first whether the secrets can be used now, then what to do and who does it.

mod area;
mod context;
mod issue;
mod note;
mod path;
mod shell;
mod start;
mod status;
mod style;
mod verbose;
mod wording;

use std::path::PathBuf;

use kapsaro_core::api::doctor::types::{
    DoctorCheck, DoctorDeviceSummary, DoctorIssue, DoctorKeySummary, DoctorNote, DoctorReport,
    DoctorTarget, DoctorWorkspaceSummary, OverallState,
};
use kapsaro_core::api::doctor::DoctorSelection;

use self::context::TextContext;

/// Where the local state root came from, which the report does not record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalStateSource {
    /// --home
    Cli,
    /// KAPSARO_HOME
    Environment,
    /// Below the home directory.
    Default,
}

/// What the text output depends on besides the report.
#[derive(Debug, Clone)]
pub(crate) struct DoctorTextOptions {
    pub(crate) verbose: bool,
    pub(crate) color: bool,
    /// The working directory regular workspaces are named from.
    pub(crate) current_dir: Option<PathBuf>,
    /// The home directory `~` stands for.
    pub(crate) home_dir: Option<PathBuf>,
    /// The targets the caller named, which the commands the output offers repeat.
    pub(crate) selection: DoctorSelection,
    pub(crate) local_state_source: LocalStateSource,
}

/// The parts of a doctor report the text output reads.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DoctorReportView<'a> {
    pub(crate) state: OverallState,
    pub(crate) targets: &'a [DoctorTarget],
    pub(crate) checks: &'a [DoctorCheck],
    pub(crate) issues: &'a [DoctorIssue],
    pub(crate) notes: &'a [DoctorNote],
    pub(crate) key: &'a DoctorKeySummary,
    pub(crate) device: &'a DoctorDeviceSummary,
    pub(crate) workspaces: &'a [DoctorWorkspaceSummary],
}

impl<'a> From<&'a DoctorReport> for DoctorReportView<'a> {
    fn from(report: &'a DoctorReport) -> Self {
        Self {
            state: report.overall_state(),
            targets: report.targets(),
            checks: report.checks(),
            issues: report.issues(),
            notes: report.notes(),
            key: report.key(),
            device: report.device(),
            workspaces: report.workspaces(),
        }
    }
}

/// The whole text output: blocks of lines separated by one blank line.
pub(crate) fn format_doctor_report(
    view: &DoctorReportView<'_>,
    options: &DoctorTextOptions,
) -> String {
    let context = TextContext::new(view, options);
    let mut blocks = vec![vec![status::format_status_line(&context)]];
    blocks.extend(area::format_area_blocks(&context));
    if view.state == OverallState::NoWorkspace {
        blocks.push(start::format_start_block(&context));
    }
    blocks.extend(issue::format_issue_blocks(&context));
    blocks.extend(note::format_note_block(&context));
    if options.verbose {
        blocks.push(verbose::format_paths_block(&context));
    } else if view.issues.is_empty() {
        let hint = context.palette.dim("kapsaro doctor -v lists every check");
        blocks.push(vec![format!("  {hint}")]);
    }
    let mut out = blocks
        .into_iter()
        .map(|block| block.join("\n"))
        .collect::<Vec<_>>()
        .join("\n\n");
    out.push('\n');
    out
}

#[cfg(test)]
#[path = "../../../../../tests/unit/internal/cli_common_output_text_doctor_test.rs"]
mod cli_common_output_text_doctor_test;
