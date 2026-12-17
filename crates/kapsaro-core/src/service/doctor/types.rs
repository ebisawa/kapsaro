// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Result types shared by the doctor checks.
//! Carries check outcomes, what kept a check from running, and the assembled report.

use std::borrow::Cow;

use crate::Error;

use super::catalog::CheckId;
use super::finding::{DoctorArea, DoctorFinding, DoctorIssueKind, DoctorNoteKind, Severity};
use super::issues::{DoctorIssue, DoctorNote};
use super::summary::{DoctorDeviceSummary, DoctorKeySummary, DoctorWorkspaceSummary};
use super::DoctorWorkspaceSource;

/// What one check concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// Nothing wrong within what the check looked at.
    Ok,
    /// An issue to fix or do, or a note worth knowing.
    Finding(DoctorFinding),
    /// The feature is not in use, or the check's premise does not hold.
    NotApplicable,
    /// The check could not run, offline or because what it rests on was
    /// found unusable first.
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

/// The subject of every check that judges the members directory as a whole.
pub(super) const MEMBERS: &str = "members";

/// The subject of every check that judges the workspace's active members.
pub(super) const MEMBERS_ACTIVE: &str = "members/active";

/// The subject of every check that judges members awaiting approval.
pub(super) const MEMBERS_INCOMING: &str = "members/incoming";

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
    pub id: CheckId,
    pub outcome: CheckOutcome,
    pub subject: DoctorSubject,
    pub message: String,
    pub reason: Option<DoctorReason>,
    pub rule: Option<String>,
    /// Set when the check did not run because a prerequisite found what it
    /// would read unusable: the positions in the report's checks of the
    /// checks whose issues stopped the chain. A prerequisite that did not run
    /// itself hands on what stopped it, so these may be further up the chain.
    /// Empty when nothing up the chain found an issue to point at.
    pub blocked_by: Option<Vec<usize>>,
}

impl DoctorCheck {
    fn with_outcome(
        id: CheckId,
        outcome: CheckOutcome,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        Self {
            target: None,
            id,
            outcome,
            subject,
            message: message.into(),
            reason: None,
            rule: None,
            blocked_by: None,
        }
    }

    pub fn ok(id: CheckId, subject: DoctorSubject, message: impl Into<String>) -> Self {
        Self::with_outcome(id, CheckOutcome::Ok, subject, message)
    }

    pub fn not_applicable(id: CheckId, subject: DoctorSubject, message: impl Into<String>) -> Self {
        Self::with_outcome(id, CheckOutcome::NotApplicable, subject, message)
    }

    pub fn not_checked(id: CheckId, subject: DoctorSubject, message: impl Into<String>) -> Self {
        Self::with_outcome(id, CheckOutcome::NotChecked, subject, message)
    }

    /// A check that found an issue of its own area.
    pub fn issue(
        id: CheckId,
        kind: impl Into<DoctorIssueKind>,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        let kind = kind.into();
        debug_assert_eq!(kind.area(), id.area(), "{id} reports {kind:?}");
        let outcome = CheckOutcome::Finding(DoctorFinding::Issue(kind));
        Self::with_outcome(id, outcome, subject, message)
    }

    /// A check that found something worth noting.
    pub fn note(
        id: CheckId,
        kind: DoctorNoteKind,
        subject: DoctorSubject,
        message: impl Into<String>,
    ) -> Self {
        debug_assert_eq!(kind.area(), id.area(), "{id} notes {kind:?}");
        let outcome = CheckOutcome::Finding(DoctorFinding::Note(kind));
        Self::with_outcome(id, outcome, subject, message)
    }

    /// A check that did not run because a prerequisite found what it would
    /// read unusable.
    pub(crate) fn blocked(id: CheckId, subject: DoctorSubject, blockers: Blockers) -> Self {
        let message = format!(
            "{} not checked: a check it depends on found a problem first",
            id.name()
        );
        let mut check = Self::with_outcome(id, CheckOutcome::NotChecked, subject, message);
        check.blocked_by = Some(blockers.0);
        check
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

    /// Name the rule `error` points the reader to, as every check that an
    /// error stopped names it.
    pub(crate) fn with_error_rule(self, error: &Error) -> Self {
        self.with_rule(select_error_rule(error))
    }

    pub fn area(&self) -> DoctorArea {
        self.id.area()
    }

    /// Whether the check stayed out because of a prerequisite.
    pub fn is_blocked(&self) -> bool {
        self.blocked_by.is_some()
    }

    /// Whether the check stayed out because of an issue up its chain, which
    /// its area then points at.
    pub fn points_at_issue(&self) -> bool {
        self.blocked_by.as_ref().is_some_and(|by| !by.is_empty())
    }

    /// The issue kind the check found, when it found one.
    pub fn issue_kind(&self) -> Option<&DoctorIssueKind> {
        match &self.outcome {
            CheckOutcome::Finding(DoctorFinding::Issue(kind)) => Some(kind),
            _ => None,
        }
    }
}

/// The prerequisite checks that kept a check from running, by their positions
/// in the report's checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Blockers(Vec<usize>);

impl Blockers {
    /// A prerequisite that stopped without an issue up its chain, such as one
    /// that could not confirm what it judges, so there is nothing to point at.
    pub(crate) fn none() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn by(index: usize) -> Self {
        Self(vec![index])
    }

    pub(crate) fn from_indexes(mut indexes: Vec<usize>) -> Self {
        indexes.sort_unstable();
        indexes.dedup();
        Self(indexes)
    }

    /// Every blocker of `all`, as the blockers of a check resting on each.
    pub(crate) fn merge(all: impl IntoIterator<Item = Self>) -> Self {
        Self::from_indexes(all.into_iter().flat_map(|blockers| blockers.0).collect())
    }

    #[cfg(test)]
    pub(crate) fn indexes(&self) -> &[usize] {
        &self.0
    }
}

/// What a check read for the checks that rest on it, or the blockers that
/// keep them from running.
pub(crate) type Gate<T> = std::result::Result<T, Blockers>;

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

    /// File one check under the current target and return its position.
    pub(crate) fn record(&mut self, mut check: DoctorCheck) -> usize {
        if check.target.is_none() {
            check.target = self.current_target;
        }
        self.checks.push(check);
        self.checks.len() - 1
    }

    /// File a check, and pass on what it read to the checks resting on it.
    ///
    /// Without a reading, those checks point at this check's issue when it
    /// found one, and at nothing when it found none, as when it could not
    /// confirm what it judges.
    pub(crate) fn record_gate<T>(&mut self, check: DoctorCheck, read: Option<T>) -> Gate<T> {
        let found_issue = check.issue_kind().is_some();
        let index = self.record(check);
        match read {
            Some(read) => Ok(read),
            None if found_issue => Err(Blockers::by(index)),
            None => Err(Blockers::none()),
        }
    }

    /// File a check that did not run, and hand its blockers on to the checks
    /// resting on it, so those point at the issue that stopped the chain.
    pub(crate) fn record_blocked<T>(
        &mut self,
        id: CheckId,
        subject: DoctorSubject,
        blockers: Blockers,
    ) -> Gate<T> {
        self.record_blocked_check(id, subject, blockers.clone());
        Err(blockers)
    }

    /// File a check that did not run, for a caller that has no gate to hand on.
    pub(crate) fn record_blocked_check(
        &mut self,
        id: CheckId,
        subject: DoctorSubject,
        blockers: Blockers,
    ) {
        self.record(DoctorCheck::blocked(id, subject, blockers));
    }

    pub(crate) fn extend(&mut self, checks: impl IntoIterator<Item = DoctorCheck>) {
        for check in checks {
            self.record(check);
        }
    }

    pub(crate) fn select_target(&mut self, target: usize) {
        self.current_target = Some(target);
    }

    pub(crate) fn checks(&self) -> &[DoctorCheck] {
        &self.checks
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
                unloadable: false,
            },
            device: DoctorDeviceSummary {
                home: None,
                owner_only: None,
            },
            workspaces: Vec::new(),
            state,
        }
    }

    /// Replace the notes and summaries of a report built by `for_test`.
    #[cfg(any(test, feature = "cli-test-support"))]
    pub fn with_summaries_for_test(
        mut self,
        notes: Vec<DoctorNote>,
        key: DoctorKeySummary,
        device: DoctorDeviceSummary,
        workspaces: Vec<DoctorWorkspaceSummary>,
    ) -> Self {
        self.notes = notes;
        self.key = key;
        self.device = device;
        self.workspaces = workspaces;
        self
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

    /// The issues one area points at, for a workspace target or, with `None`,
    /// for local state: those its own checks found, those of the
    /// prerequisites that kept its other checks from running, and, while the
    /// area waits on the reader's standing, the issue on that standing.
    pub fn area_issues(&self, area: DoctorArea, workspace: Option<usize>) -> Vec<&DoctorIssue> {
        let mut found = self.collect_found_issues(area, workspace);
        if self.awaits_standing(area, workspace) {
            self.add_issues_of(&mut found, self.collect_standing_causes(workspace));
        }
        found
    }

    /// How urgent one area is: the most urgent issue its checks found or
    /// were stopped by, and a wait while it waits on the reader's standing.
    /// The issue on the standing is that area's to weigh, not this one's.
    pub fn area_severity(&self, area: DoctorArea, workspace: Option<usize>) -> Option<Severity> {
        let waits = (self.awaits_standing(area, workspace)).then_some(Severity::Waiting);
        (self.collect_found_issues(area, workspace).into_iter())
            .map(DoctorIssue::severity)
            .chain(waits)
            .min()
    }

    /// The issues the area's own checks found, then those of the
    /// prerequisites that kept its other checks from running.
    fn collect_found_issues(
        &self,
        area: DoctorArea,
        workspace: Option<usize>,
    ) -> Vec<&DoctorIssue> {
        let own = self
            .issues
            .iter()
            .filter(|issue| issue.area() == area && issue.workspace == workspace);
        let mut found: Vec<&DoctorIssue> = own.collect();
        self.add_issues_of(&mut found, self.collect_area_blockers(area, workspace));
        found
    }

    /// The checks behind the reader's standing in a workspace: members.reader
    /// when it judged the standing, and what stopped it when it could not.
    fn collect_standing_causes(&self, workspace: Option<usize>) -> Vec<usize> {
        let standing = (self.checks.iter().enumerate()).filter(|(_, check)| {
            check.id == CheckId::MembersReader && self.workspace_of(check) == workspace
        });
        (standing)
            .flat_map(|(index, check)| check.blocked_by.clone().unwrap_or_else(|| vec![index]))
            .collect()
    }

    /// Whether the area waits on the reader's standing: a store not shared
    /// with a reader outside the active members, which store.reader does not
    /// judge, is shared only once they stand among them.
    fn awaits_standing(&self, area: DoctorArea, workspace: Option<usize>) -> bool {
        area == DoctorArea::Secrets
            && (self.checks.iter()).any(|check| {
                check.id == CheckId::StoreReader
                    && check.outcome == CheckOutcome::NotApplicable
                    && self.workspace_of(check) == workspace
            })
    }

    /// Add to `found` the issues the checks at `indexes` came from, each once,
    /// keeping them in the reader's order.
    fn add_issues_of<'a>(&'a self, found: &mut Vec<&'a DoctorIssue>, indexes: Vec<usize>) {
        for index in indexes {
            let issue = (self.issues.iter()).find(|issue| issue.checks.contains(&index));
            if let Some(issue) = issue.filter(|issue| !found.contains(issue)) {
                found.push(issue);
            }
        }
        found.sort_by_key(|issue| issue.number);
    }

    fn collect_area_blockers(&self, area: DoctorArea, workspace: Option<usize>) -> Vec<usize> {
        let in_area =
            |check: &&DoctorCheck| check.area() == area && self.workspace_of(check) == workspace;
        (self.checks.iter().filter(in_area))
            .filter_map(|check| check.blocked_by.as_deref())
            .flatten()
            .copied()
            .collect()
    }

    /// The workspace target a check is filed under; local state checks have none.
    pub fn workspace_of(&self, check: &DoctorCheck) -> Option<usize> {
        let target = check.target?;
        let kind = self.targets.get(target)?.kind;
        (kind != DoctorTargetKind::LocalState).then_some(target)
    }
}

/// The rule a check stopped by `error` names: the recovery the error offers,
/// or else the rule it broke.
pub(crate) fn select_error_rule(error: &Error) -> Option<&str> {
    error.recovery().or_else(|| error.rule())
}
