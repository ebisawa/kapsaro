// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Result types shared by the doctor checks.
//! Carries check outcomes, the assembled report and the opened local-state root between stages.

use std::borrow::Cow;

use super::finding::{DoctorArea, DoctorFinding, DoctorIssueKind, DoctorNoteKind, Severity};
use super::issues::{DoctorIssue, DoctorNote};
use super::summary::{DoctorDeviceSummary, DoctorKeySummary, DoctorWorkspaceSummary};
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

/// What one check looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorSubject {
    /// A file or directory, relative to the working directory below it.
    Path(String),
    /// A member, by handle.
    Member(String),
    /// A store, by its name below secrets/.
    Artifact(String),
    /// An environment variable, by name.
    Environment(String),
    /// A scope the check covers as a whole.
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
    /// Some secrets the reader should reach are out of reach until another member acts.
    PartlyReady,
    /// The reader waits to be accepted in every workspace.
    Waiting,
    /// At least one issue must be fixed.
    NotReady,
    /// No workspace was found to diagnose.
    NoWorkspace,
}

/// The checks of one run as they are collected, each filed under its target.
#[derive(Debug, Clone)]
pub(crate) struct DoctorCheckLog {
    current_target: Option<usize>,
    checks: Vec<DoctorCheck>,
}

impl DoctorCheckLog {
    pub(crate) fn new() -> Self {
        Self {
            current_target: None,
            checks: Vec::new(),
        }
    }

    pub(crate) fn extend(&mut self, checks: impl IntoIterator<Item = DoctorCheck>) {
        self.checks.extend(checks.into_iter().map(|mut check| {
            if check.target.is_none() {
                check.target = self.current_target;
            }
            check
        }));
    }

    pub(crate) fn select_target(&mut self, target: usize) {
        self.current_target = Some(target);
    }

    pub(crate) fn into_checks(self) -> Vec<DoctorCheck> {
        self.checks
    }
}

/// Everything one doctor run found, read for one reader.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub(crate) targets: Vec<DoctorTarget>,
    pub(crate) checks: Vec<DoctorCheck>,
    pub(crate) issues: Vec<DoctorIssue>,
    pub(crate) notes: Vec<DoctorNote>,
    pub(crate) key: DoctorKeySummary,
    pub(crate) device: DoctorDeviceSummary,
    pub(crate) workspaces: Vec<DoctorWorkspaceSummary>,
    pub(crate) state: OverallState,
}

impl DoctorReport {
    /// A report put together from literal parts, for renderer tests; the
    /// summaries describe a reader with no key and no local state.
    #[cfg(any(test, feature = "cli-test-support"))]
    pub fn for_test(
        targets: Vec<DoctorTarget>,
        checks: Vec<DoctorCheck>,
        issues: Vec<DoctorIssue>,
        state: OverallState,
    ) -> Self {
        Self {
            targets,
            checks,
            issues,
            notes: Vec::new(),
            key: DoctorKeySummary {
                source: super::reader::DoctorKeySource::Keystore,
                member_handle: None,
                kid: None,
                expiry: None,
            },
            device: DoctorDeviceSummary {
                home: None,
                owner_only: None,
            },
            workspaces: Vec::new(),
            state,
        }
    }

    pub fn targets(&self) -> &[DoctorTarget] {
        &self.targets
    }

    pub fn checks(&self) -> &[DoctorCheck] {
        &self.checks
    }

    /// The issues in the order the reader takes them, numbered from 1.
    pub fn issues(&self) -> &[DoctorIssue] {
        &self.issues
    }

    pub fn notes(&self) -> &[DoctorNote] {
        &self.notes
    }

    /// The key the reader reads with.
    pub fn key(&self) -> &DoctorKeySummary {
        &self.key
    }

    pub fn device(&self) -> &DoctorDeviceSummary {
        &self.device
    }

    /// The opened workspaces, each with the reader's standing in it.
    pub fn workspaces(&self) -> &[DoctorWorkspaceSummary] {
        &self.workspaces
    }

    pub fn overall_state(&self) -> OverallState {
        self.state
    }

    /// 1 when an issue must be fixed, 0 otherwise.
    pub fn exit_code(&self) -> i32 {
        let must_fix = self
            .issues
            .iter()
            .any(|issue| issue.severity() == Severity::MustFix);
        i32::from(must_fix)
    }

    /// The most urgent severity among the issues of one area, for a workspace
    /// target or, with `None`, for local state.
    pub fn area_severity(&self, area: DoctorArea, workspace: Option<usize>) -> Option<Severity> {
        self.issues
            .iter()
            .filter(|issue| issue.area() == area && issue.workspace == workspace)
            .map(DoctorIssue::severity)
            .min()
    }
}
