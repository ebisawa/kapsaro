// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Result types shared by the doctor checks.
//! Carries check outcomes, the overall state and the opened local-state root between stages.

use std::borrow::Cow;

use super::finding::{DoctorArea, DoctorFinding, DoctorIssueKind, DoctorNoteKind, Severity};
use super::DoctorWorkspaceSource;
use crate::support::fs::anchor::AnchoredDir;

pub(crate) enum LocalStateHome {
    Opened(AnchoredDir),
    Missing,
}

impl LocalStateHome {
    pub(crate) fn opened(&self) -> Option<&AnchoredDir> {
        match self {
            Self::Opened(home) => Some(home),
            Self::Missing => None,
        }
    }
}

/// What one check concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// Nothing wrong within what the check looked at.
    Ok,
    /// An issue to fix or do, or a note worth knowing.
    Finding(DoctorFinding),
    /// The feature is not in use, or the check's premise does not hold.
    NotApplicable,
    /// The check could not run, offline or because an earlier step failed.
    NotChecked,
}

impl CheckOutcome {
    /// The severity of the issue this outcome carries, when it carries one.
    pub fn severity(&self) -> Option<Severity> {
        match self {
            Self::Finding(DoctorFinding::Issue(kind)) => Some(kind.severity()),
            Self::Ok
            | Self::Finding(DoctorFinding::Note(_))
            | Self::NotApplicable
            | Self::NotChecked => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorSubject {
    Path(String),
    Member(String),
    Artifact(String),
    Environment(String),
    General(String),
}

impl DoctorSubject {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Path(value)
            | Self::Member(value)
            | Self::Artifact(value)
            | Self::Environment(value)
            | Self::General(value) => value,
        }
    }
}

/// Why a check reported what it did.
///
/// A reason built from names the filesystem holds keeps those names apart. The
/// names are chosen by whoever can write the directory, so one of them may
/// contain the separator a joined line would be split on, and a machine-readable
/// consumer would then read one name as two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorReason {
    Message(String),
    Names(Vec<String>),
}

const NAME_SEPARATOR: &str = ", ";

impl DoctorReason {
    /// The reason as the single line a reader sees.
    ///
    /// Joining is lossy in the other direction: a name that itself holds the
    /// separator reads on that line as two names, and two names whose join
    /// spells one entry read as one. The line is for a person, who has the
    /// entry in front of them; a consumer that has to tell the names apart
    /// reads the variant itself, which every structured rendering carries as
    /// the array it is.
    pub fn as_line(&self) -> Cow<'_, str> {
        match self {
            Self::Message(message) => Cow::Borrowed(message),
            Self::Names(names) => Cow::Owned(names.join(NAME_SEPARATOR)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub target: Option<usize>,
    pub id: &'static str,
    pub area: DoctorArea,
    pub outcome: CheckOutcome,
    pub subject: DoctorSubject,
    pub message: String,
    pub reason: Option<DoctorReason>,
    pub rule: Option<String>,
}

impl DoctorCheck {
    fn with_outcome(
        id: &'static str,
        area: DoctorArea,
        outcome: CheckOutcome,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        Self {
            target: None,
            id,
            area,
            outcome,
            subject,
            message: message.into(),
            reason: None,
            rule: None,
        }
    }

    pub fn ok(
        id: &'static str,
        area: DoctorArea,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        Self::with_outcome(id, area, CheckOutcome::Ok, subject, message)
    }

    pub fn not_applicable(
        id: &'static str,
        area: DoctorArea,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        Self::with_outcome(id, area, CheckOutcome::NotApplicable, subject, message)
    }

    pub fn not_checked(
        id: &'static str,
        area: DoctorArea,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        Self::with_outcome(id, area, CheckOutcome::NotChecked, subject, message)
    }

    /// A check that found an issue, filed under the area the issue belongs to.
    pub fn issue(
        id: &'static str,
        kind: impl Into<DoctorIssueKind>,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        let kind = kind.into();
        let area = kind.area();
        let outcome = CheckOutcome::Finding(DoctorFinding::Issue(kind));
        Self::with_outcome(id, area, outcome, subject, message)
    }

    /// A check that found something worth noting, filed under the note's area.
    pub fn note(
        id: &'static str,
        kind: DoctorNoteKind,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        let area = kind.area();
        let outcome = CheckOutcome::Finding(DoctorFinding::Note(kind));
        Self::with_outcome(id, area, outcome, subject, message)
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(DoctorReason::Message(reason.into()));
        self
    }

    /// Attach a reason that names separate entries.
    pub fn with_reason_names(mut self, names: Vec<String>) -> Self {
        self.reason = Some(DoctorReason::Names(names));
        self
    }

    /// The reason as the single line a reader sees, when the check has one.
    pub fn reason_line(&self) -> Option<Cow<'_, str>> {
        self.reason.as_ref().map(DoctorReason::as_line)
    }

    pub fn with_rule(mut self, rule: Option<&str>) -> Self {
        self.rule = rule.map(ToOwned::to_owned);
        self
    }
}

#[derive(Debug, Clone)]
pub struct DoctorTarget {
    pub kind: DoctorTargetKind,
    pub sources: Vec<DoctorWorkspaceSource>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorTargetKind {
    Workspace,
    GlobalWorkspace,
    LocalState,
}

impl DoctorTargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::GlobalWorkspace => "global_workspace",
            Self::LocalState => "local_state",
        }
    }
}

/// The answer to whether the reader can use the secrets now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverallState {
    /// Nothing to fix or do.
    Ready,
    /// Usable, with this many issues to do.
    ReadyWithActions(usize),
    /// At least one issue must be fixed.
    NotReady,
    /// No workspace was found to diagnose.
    NoWorkspace,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    targets: Vec<DoctorTarget>,
    workspaces_opened: usize,
    current_target: Option<usize>,
    checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    /// A report over `targets`, of which `workspaces_opened` workspaces were found and opened.
    pub fn new(targets: Vec<DoctorTarget>, workspaces_opened: usize) -> Self {
        Self {
            targets,
            workspaces_opened,
            current_target: None,
            checks: Vec::new(),
        }
    }

    pub fn extend(&mut self, checks: impl IntoIterator<Item = DoctorCheck>) {
        self.checks.extend(checks.into_iter().map(|mut check| {
            if check.target.is_none() {
                check.target = self.current_target;
            }
            check
        }));
    }

    pub fn checks(&self) -> &[DoctorCheck] {
        &self.checks
    }

    pub fn targets(&self) -> &[DoctorTarget] {
        &self.targets
    }

    pub(crate) fn select_target(&mut self, target: usize) {
        self.current_target = Some(target);
    }

    /// The overall state, where a must-fix issue outranks a missing workspace.
    pub fn overall_state(&self) -> OverallState {
        if self.count_issues(Severity::MustFix) > 0 {
            return OverallState::NotReady;
        }
        if self.workspaces_opened == 0 {
            return OverallState::NoWorkspace;
        }
        match self.count_issues(Severity::ToDo) {
            0 => OverallState::Ready,
            count => OverallState::ReadyWithActions(count),
        }
    }

    /// 1 when an issue must be fixed, 0 otherwise.
    pub fn exit_code(&self) -> i32 {
        i32::from(self.count_issues(Severity::MustFix) > 0)
    }

    fn count_issues(&self, severity: Severity) -> usize {
        self.checks
            .iter()
            .filter(|check| check.outcome.severity() == Some(severity))
            .count()
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_types_test.rs"]
mod service_doctor_types_test;
