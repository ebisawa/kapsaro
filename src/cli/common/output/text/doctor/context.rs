// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The report and options every part of the doctor text output reads.
//! Decides once which workspaces the output names and how each one is spelled.

use std::path::Path;

use kapsaro_core::api::doctor::types::{
    DoctorArea, DoctorCheck, DoctorIssue, DoctorKeySource, DoctorReport, DoctorTarget,
    DoctorTargetKind, DoctorWorkspaceSummary, ReaderRole, Severity,
};
use kapsaro_core::api::doctor::DoctorWorkspaceSource;

use super::path::PathDisplay;
use super::style::Palette;
use super::DoctorTextOptions;

pub(super) struct TextContext<'a> {
    pub(super) report: &'a DoctorReport,
    pub(super) options: &'a DoctorTextOptions,
    pub(super) palette: Palette,
    pub(super) paths: PathDisplay<'a>,
    /// The workspace targets the output names, in report order.
    pub(super) shown: Vec<usize>,
}

impl<'a> TextContext<'a> {
    pub(super) fn new(report: &'a DoctorReport, options: &'a DoctorTextOptions) -> Self {
        Self {
            report,
            options,
            palette: Palette::new(options.color),
            paths: PathDisplay {
                current_dir: options.current_dir.as_deref(),
                home_dir: options.home_dir.as_deref(),
            },
            shown: collect_shown_workspaces(report),
        }
    }

    /// Whether the reader reads with the key in KAPSARO_PRIVATE_KEY.
    pub(super) fn is_ci(&self) -> bool {
        self.report.key().source == DoctorKeySource::Environment
    }

    pub(super) fn has_several_workspaces(&self) -> bool {
        self.shown.len() > 1
    }

    pub(super) fn reader_handle(&self) -> Option<&'a str> {
        self.report.key().member_handle.as_deref()
    }

    pub(super) fn reader_kid(&self) -> Option<&'a str> {
        self.report.key().kid.as_deref()
    }

    pub(super) fn summary(&self, workspace: usize) -> Option<&'a DoctorWorkspaceSummary> {
        let summaries = self.report.workspaces();
        summaries
            .iter()
            .find(|summary| summary.workspace == workspace)
    }

    /// Whether the reader is outside the members of a shown workspace.
    pub(super) fn is_outside_members(&self) -> bool {
        (self.shown.iter())
            .filter_map(|workspace| self.summary(*workspace))
            .any(|summary| summary.role == ReaderRole::NonMember)
    }

    pub(super) fn checks(&self) -> &'a [DoctorCheck] {
        self.report.checks()
    }

    pub(super) fn issues(&self) -> &'a [DoctorIssue] {
        self.report.issues()
    }

    pub(super) fn target(&self, index: usize) -> Option<&'a DoctorTarget> {
        self.report.targets().get(index)
    }

    pub(super) fn local_target(&self) -> Option<usize> {
        let targets = self.report.targets();
        targets
            .iter()
            .position(|target| target.kind == DoctorTargetKind::LocalState)
    }

    pub(super) fn is_global(&self, workspace: usize) -> bool {
        self.target(workspace)
            .is_some_and(|target| target.kind == DoctorTargetKind::GlobalWorkspace)
    }

    /// Whether the workspace was found from the working directory.
    pub(super) fn is_detected(&self, workspace: usize) -> bool {
        self.target(workspace)
            .is_some_and(|target| target.sources.contains(&DoctorWorkspaceSource::AutoDetect))
    }

    /// The workspace's path as the reader knows it: the global one from `~`,
    /// a regular one from the working directory.
    pub(super) fn format_workspace_name(&self, workspace: usize) -> String {
        let Some(path) = self
            .target(workspace)
            .and_then(|target| target.path.as_deref())
        else {
            return "an unresolved workspace".to_string();
        };
        match self.is_global(workspace) {
            true => self.paths.format_home(Path::new(path)),
            false => self.paths.format_workspace(Path::new(path)),
        }
    }

    /// Where the status line says the answer holds, when any workspace is shown.
    pub(super) fn format_location(&self) -> Option<String> {
        match self.shown.as_slice() {
            [] => None,
            [only] if self.is_global(*only) => {
                Some(format!("{} (global)", self.format_workspace_name(*only)))
            }
            [only] => Some(self.format_workspace_name(*only)),
            several => Some(format!("{} workspaces", several.len())),
        }
    }

    /// The issues one area of a workspace, or of local state with `None`,
    /// points at, as the report decides them for every output.
    pub(super) fn area_issues(
        &self,
        area: DoctorArea,
        workspace: Option<usize>,
    ) -> Vec<&'a DoctorIssue> {
        self.report.area_issues(area, workspace)
    }

    /// How urgent one area is, as the report decides it for every output.
    pub(super) fn area_severity(
        &self,
        area: DoctorArea,
        workspace: Option<usize>,
    ) -> Option<Severity> {
        self.report.area_severity(area, workspace)
    }

    pub(super) fn count_issues(&self, severity: Severity) -> usize {
        self.issues()
            .iter()
            .filter(|issue| issue.severity() == severity)
            .count()
    }
}

/// A workspace is named when it was read or when something was found about it.
/// A global workspace nobody set up is neither, so it stays out of the output.
fn collect_shown_workspaces(report: &DoctorReport) -> Vec<usize> {
    let mentioned = |index: usize| {
        report
            .workspaces()
            .iter()
            .any(|summary| summary.workspace == index)
            || (report.issues().iter()).any(|issue| issue.workspace == Some(index))
            || report
                .notes()
                .iter()
                .any(|note| note.workspace == Some(index))
    };
    let targets = report.targets().iter().enumerate();
    let workspaces = targets.filter(|(_, target)| target.kind != DoctorTargetKind::LocalState);
    workspaces
        .map(|(index, _)| index)
        .filter(|index| mentioned(*index))
        .collect()
}
