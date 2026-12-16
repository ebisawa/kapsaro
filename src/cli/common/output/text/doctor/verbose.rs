// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! What -v adds to the doctor text output: every check under its area, and where each path came from.
//! Check lines keep the message the check wrote and put the check ID in a dim column on the right.

use std::path::Path;

use kapsaro_core::api::doctor::types::{
    CheckId, CheckOutcome, DoctorCheck, DoctorFinding, DoctorSubject, DoctorTargetKind,
};
use kapsaro_core::api::doctor::DoctorWorkspaceSource;

use super::context::TextContext;
use super::style::Mark;
use crate::cli::common::context::LocalStateSource;
use crate::cli::common::output::text::layout::escape_field;

/// Check IDs line up here unless the text runs past it.
const CHECK_TEXT_WIDTH: usize = 56;
const PATH_LABEL_WIDTH: usize = 14;

/// One check under its row. A check a prerequisite kept from running says
/// only that; the row points at the issue that kept it out.
pub(super) fn format_check_line(context: &TextContext<'_>, check: &DoctorCheck) -> String {
    let (mark, mut text) = match &check.outcome {
        _ if check.is_blocked() => (Mark::NotApplicable, escape_field(&check.message)),
        CheckOutcome::Ok => (Mark::Ok, escape_field(&check.message)),
        CheckOutcome::Finding(DoctorFinding::Issue(kind)) => (
            Mark::from_severity(kind.severity()),
            escape_field(&check.message),
        ),
        CheckOutcome::Finding(DoctorFinding::Note(_)) => (Mark::Note, escape_field(&check.message)),
        CheckOutcome::NotApplicable => (Mark::NotApplicable, escape_field(&check.message)),
        CheckOutcome::NotChecked => (
            Mark::Note,
            format!("not checked: {}", escape_field(&check.message)),
        ),
    };
    if let Some(subject) =
        format_subject(&check.subject).filter(|subject| !text.contains(subject.as_str()))
    {
        text.push_str(&format!(" \u{b7} {subject}"));
    }
    let unchecked = matches!(
        check.outcome,
        CheckOutcome::NotChecked | CheckOutcome::NotApplicable
    );
    if let Some(reason) = check.reason_line().filter(|_| unchecked) {
        text.push_str(&format!(" ({})", escape_field(&reason)));
    }
    let palette = context.palette;
    let id = palette.dim(check.id.as_str());
    format!(
        "      {} {text:<CHECK_TEXT_WIDTH$}  {id}",
        palette.mark(mark)
    )
}

/// The subject a check line names when its message does not: a member, or a
/// store or file inside the workspace. Absolute paths are left to the Paths block.
fn format_subject(subject: &DoctorSubject) -> Option<String> {
    match subject {
        DoctorSubject::Member(value) => Some(escape_field(value)),
        DoctorSubject::Artifact(store) => Some(format!("secrets/{}", escape_field(store))),
        DoctorSubject::Path(value) if !Path::new(value).is_absolute() => Some(escape_field(value)),
        DoctorSubject::Path(_) | DoctorSubject::Environment(_) | DoctorSubject::General(_) => None,
    }
}

/// One line of the Paths block.
struct PathRow {
    label: &'static str,
    path: String,
    source: String,
}

/// Each diagnosed path in full, and where it was taken from.
pub(super) fn format_paths_block(context: &TextContext<'_>) -> Vec<String> {
    let rows = collect_path_rows(context);
    let width = (rows.iter().map(|row| row.path.chars().count()))
        .max()
        .unwrap_or(0);
    let palette = context.palette;
    let mut lines = vec![format!("  {}", palette.bold("Paths"))];
    lines.extend(rows.iter().map(|row| {
        let label = palette.dim(&format!("{:<PATH_LABEL_WIDTH$}", row.label));
        let path = &row.path;
        format!("  {label}{path:<width$}   {}", palette.dim(&row.source))
    }));
    lines
}

/// The regular workspace first, then local state, then the global workspace.
fn collect_path_rows(context: &TextContext<'_>) -> Vec<PathRow> {
    let targets = context.view.report.targets().iter().enumerate();
    let mut rows: Vec<(u8, PathRow)> = targets
        .map(|(index, target)| {
            let path = format_full_path(target.path.as_deref());
            let (order, label, source) = match target.kind {
                DoctorTargetKind::Workspace => {
                    (0, "workspace", format_workspace_source(context, index))
                }
                DoctorTargetKind::LocalState => (
                    1,
                    "local state",
                    format_local_source(context.options.local_state_source),
                ),
                DoctorTargetKind::GlobalWorkspace => {
                    (2, "global", format_workspace_source(context, index))
                }
            };
            (
                order,
                PathRow {
                    label,
                    path,
                    source,
                },
            )
        })
        .collect();
    rows.sort_by_key(|(order, _)| *order);
    rows.into_iter().map(|(_, row)| row).collect()
}

fn format_full_path(path: Option<&str>) -> String {
    path.map_or_else(|| "(none)".to_string(), escape_field)
}

/// Where a workspace came from, or why there is none at that place.
fn format_workspace_source(context: &TextContext<'_>, index: usize) -> String {
    let resolve = (context.checks().iter())
        .find(|check| check.target == Some(index) && check.id == CheckId::WorkspaceTarget);
    let global = context.is_global(index);
    match resolve.map(|check| &check.outcome) {
        Some(CheckOutcome::NotApplicable) if global => "not set up".to_string(),
        Some(CheckOutcome::NotApplicable) => "not found".to_string(),
        Some(CheckOutcome::Finding(_) | CheckOutcome::NotChecked) => {
            "could not be resolved".to_string()
        }
        Some(CheckOutcome::Ok) | None => {
            let sources = context
                .target(index)
                .map_or(&[][..], |target| target.sources.as_slice());
            let names: Vec<&str> = sources
                .iter()
                .map(|source| format_source(*source))
                .collect();
            names.join(", ")
        }
    }
}

fn format_source(source: DoctorWorkspaceSource) -> &'static str {
    match source {
        DoctorWorkspaceSource::Cli => "--workspace",
        DoctorWorkspaceSource::Environment => "KAPSARO_WORKSPACE",
        DoctorWorkspaceSource::Config => "config.toml",
        DoctorWorkspaceSource::AutoDetect => "found from current directory",
        DoctorWorkspaceSource::Global => "default",
    }
}

fn format_local_source(source: LocalStateSource) -> String {
    match source {
        LocalStateSource::Cli => "--home",
        LocalStateSource::Environment => "KAPSARO_HOME",
        LocalStateSource::Default => "default",
    }
    .to_string()
}
