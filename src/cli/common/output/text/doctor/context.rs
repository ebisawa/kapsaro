// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The report and options every part of the doctor text output reads.
//! Decides once which workspaces the output names and how each one is spelled.

use std::path::Path;

use kapsaro_core::api::doctor::types::{
    DoctorArea, DoctorCheck, DoctorIssue, DoctorKeySource, DoctorTarget, DoctorTargetKind,
    DoctorWorkspaceSummary, ReaderRole, Severity,
};
use kapsaro_core::api::doctor::DoctorWorkspaceSource;

use super::path::PathDisplay;
use super::style::Palette;
use super::{DoctorReportView, DoctorTextOptions};

pub(super) struct TextContext<'a> {
    pub(super) view: &'a DoctorReportView<'a>,
    pub(super) options: &'a DoctorTextOptions,
    pub(super) palette: Palette,
    pub(super) paths: PathDisplay<'a>,
    /// The workspace targets the output names, in report order.
    pub(super) shown: Vec<usize>,
}

impl<'a> TextContext<'a> {
    pub(super) fn new(view: &'a DoctorReportView<'a>, options: &'a DoctorTextOptions) -> Self {
        Self {
            view,
            options,
            palette: Palette::new(options.color),
            paths: PathDisplay {
                current_dir: options.current_dir.as_deref(),
                home_dir: options.home_dir.as_deref(),
            },
            shown: collect_shown_workspaces(view),
        }
    }

    /// Whether the reader reads with the key in KAPSARO_PRIVATE_KEY.
    pub(super) fn is_ci(&self) -> bool {
        self.view.key.source == DoctorKeySource::Environment
    }

    pub(super) fn has_several_workspaces(&self) -> bool {
        self.shown.len() > 1
    }

    pub(super) fn reader_handle(&self) -> Option<&'a str> {
        self.view.key.member_handle.as_deref()
    }

    pub(super) fn reader_kid(&self) -> Option<&'a str> {
        self.view.key.kid.as_deref()
    }

    pub(super) fn summary(&self, workspace: usize) -> Option<&'a DoctorWorkspaceSummary> {
        let summaries = self.view.workspaces;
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
        self.view.report.checks()
    }

    pub(super) fn issues(&self) -> &'a [DoctorIssue] {
        self.view.report.issues()
    }

    pub(super) fn target(&self, index: usize) -> Option<&'a DoctorTarget> {
        self.view.report.targets().get(index)
    }

    pub(super) fn local_target(&self) -> Option<usize> {
        let targets = self.view.report.targets();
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
    /// points at: its own, and those that kept its checks from running.
    pub(super) fn area_issues(
        &self,
        area: DoctorArea,
        workspace: Option<usize>,
    ) -> Vec<&'a DoctorIssue> {
        self.view.report.area_issues(area, workspace)
    }

    /// How urgent one area is, as the report decides it for every output.
    pub(super) fn area_severity(
        &self,
        area: DoctorArea,
        workspace: Option<usize>,
    ) -> Option<Severity> {
        self.view.report.area_severity(area, workspace)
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
fn collect_shown_workspaces(view: &DoctorReportView<'_>) -> Vec<usize> {
    let mentioned = |index: usize| {
        view.workspaces
            .iter()
            .any(|summary| summary.workspace == index)
            || (view.report.issues().iter()).any(|issue| issue.workspace == Some(index))
            || view.notes.iter().any(|note| note.workspace == Some(index))
    };
    let targets = view.report.targets().iter().enumerate();
    let workspaces = targets.filter(|(_, target)| target.kind != DoctorTargetKind::LocalState);
    workspaces
        .map(|(index, _)| index)
        .filter(|index| mentioned(*index))
        .collect()
}
