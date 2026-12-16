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

    /// The reader's standing in a workspace, when the workspace was read.
    pub(super) fn role(&self, workspace: Option<usize>) -> Option<ReaderRole> {
        self.summary(workspace?).map(|summary| summary.role)
    }

    pub(super) fn target(&self, index: usize) -> Option<&'a DoctorTarget> {
        self.view.targets.get(index)
    }

    pub(super) fn local_target(&self) -> Option<usize> {
        let targets = self.view.targets;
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

    /// The issues filed under one area of a workspace, or of local state with `None`.
    pub(super) fn issues_in(
        &self,
        area: DoctorArea,
        workspace: Option<usize>,
    ) -> Vec<&'a DoctorIssue> {
        let issues = self.view.issues;
        let matching = issues
            .iter()
            .filter(|issue| issue.area() == area && issue.workspace == workspace);
        matching.collect()
    }

    /// The checks one issue came from.
    pub(super) fn checks_of(&self, issue: &DoctorIssue) -> Vec<&'a DoctorCheck> {
        let checks = self.view.checks;
        issue
            .checks
            .iter()
            .filter_map(|index| checks.get(*index))
            .collect()
    }

    pub(super) fn count_issues(&self, severity: Severity) -> usize {
        let issues = self.view.issues;
        issues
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
            || view
                .issues
                .iter()
                .any(|issue| issue.workspace == Some(index))
            || view.notes.iter().any(|note| note.workspace == Some(index))
    };
    let targets = view.targets.iter().enumerate();
    let workspaces = targets.filter(|(_, target)| target.kind != DoctorTargetKind::LocalState);
    workspaces
        .map(|(index, _)| index)
        .filter(|index| mentioned(*index))
        .collect()
}
