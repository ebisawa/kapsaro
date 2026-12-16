// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Turns check outcomes into the numbered issues and the notes one reader is shown.
//! Merges what belongs together, orders the rest, and attaches what the reader's standing lets them do.

use super::action::{ActionWithheld, CommandOptions, DoctorAction};
use super::finding::{
    DoctorArea, DoctorFinding, DoctorIssueKind, DoctorNoteKind, MemberIssue, SecretIssue, Severity,
};
use super::reader::{ReaderRole, WorkspaceView};
use super::remedy::{derive_actions, RemedyContext};
use super::summary::DoctorKeySummary;
use super::types::{CheckOutcome, DoctorCheck, DoctorReason, OverallState};

/// One event the reader has to fix, do or wait on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorIssue {
    /// Position in the reader's list, from 1.
    pub number: usize,
    pub kind: DoctorIssueKind,
    /// The workspace target the issue is about; absent for local state.
    pub workspace: Option<usize>,
    pub actions: Vec<DoctorAction>,
    /// Why a command the issue would offer was left out.
    pub withheld: Option<ActionWithheld>,
    /// The cause, taken from the checks the issue came from, when their
    /// reason explains it.
    pub detail: Option<DoctorReason>,
    /// Positions in the report's checks of the checks the issue came from.
    pub checks: Vec<usize>,
}

impl DoctorIssue {
    pub fn severity(&self) -> Severity {
        self.kind.severity()
    }

    pub fn area(&self) -> DoctorArea {
        self.kind.area()
    }
}

/// Something worth knowing, gathered across the checks that said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorNote {
    pub kind: DoctorNoteKind,
    /// The workspace target the note is about; absent for local state.
    pub workspace: Option<usize>,
    /// Positions in the report's checks of the checks the note came from.
    pub checks: Vec<usize>,
}

impl DoctorNote {
    pub fn area(&self) -> DoctorArea {
        self.kind.area()
    }
}

/// What the assembly reads besides the checks.
pub(super) struct AssemblyInput<'a> {
    pub(super) checks: &'a [DoctorCheck],
    pub(super) local_target: usize,
    pub(super) reader: &'a DoctorKeySummary,
    pub(super) views: &'a [WorkspaceView],
    pub(super) options: &'a CommandOptions,
    pub(super) workspace_creatable: bool,
    /// Whether the reader's own key loaded, which commands that sign need.
    pub(super) key_usable: bool,
}

impl AssemblyInput<'_> {
    /// The command that registers the reader's key: joining a workspace that
    /// was opened, or creating one where `kapsaro init` can.
    fn registration(&self) -> Option<&'static str> {
        if !self.views.is_empty() {
            Some("join")
        } else if self.workspace_creatable {
            Some("init")
        } else {
            None
        }
    }

    fn view(&self, workspace: Option<usize>) -> Option<&WorkspaceView> {
        let target = workspace?;
        self.views.iter().find(|view| view.target == target)
    }

    fn workspace_of(&self, check: &DoctorCheck) -> Option<usize> {
        check.target.filter(|target| *target != self.local_target)
    }
}

struct Draft<T> {
    kind: T,
    workspace: Option<usize>,
    checks: Vec<usize>,
}

pub(super) fn assemble_issues(input: &AssemblyInput<'_>) -> (Vec<DoctorIssue>, Vec<DoctorNote>) {
    let mut issues: Vec<Draft<DoctorIssueKind>> = Vec::new();
    let mut notes: Vec<Draft<DoctorNoteKind>> = Vec::new();
    for (index, check) in input.checks.iter().enumerate() {
        let CheckOutcome::Finding(finding) = &check.outcome else {
            continue;
        };
        let workspace = input.workspace_of(check);
        match finding {
            DoctorFinding::Issue(kind) => {
                add_draft(&mut issues, kind.clone(), workspace, index, merge_issue)
            }
            DoctorFinding::Note(kind) => {
                add_draft(&mut notes, kind.clone(), workspace, index, merge_note)
            }
        }
    }
    issues.sort_by_key(|draft| (draft.kind.severity(), draft.kind.stage()));
    let notes = notes
        .into_iter()
        .map(|draft| DoctorNote {
            kind: draft.kind,
            workspace: draft.workspace,
            checks: draft.checks,
        })
        .collect();
    (number_issues(issues, input), notes)
}

fn add_draft<T>(
    drafts: &mut Vec<Draft<T>>,
    kind: T,
    workspace: Option<usize>,
    check: usize,
    merge: fn(&mut T, &T) -> bool,
) {
    for draft in drafts.iter_mut() {
        if draft.workspace == workspace && merge(&mut draft.kind, &kind) {
            draft.checks.push(check);
            return;
        }
    }
    drafts.push(Draft {
        kind,
        workspace,
        checks: vec![check],
    });
}

/// Fold `from` into `into` when both describe one event, listing every member
/// or store the event names.
fn merge_issue(into: &mut DoctorIssueKind, from: &DoctorIssueKind) -> bool {
    match (into, from) {
        (
            DoctorIssueKind::Members(MemberIssue::NotApproved { members }),
            DoctorIssueKind::Members(MemberIssue::NotApproved { members: more }),
        ) => extend_unique(members, more),
        (
            DoctorIssueKind::Secrets(SecretIssue::ReaderNotRecipient { stores }),
            DoctorIssueKind::Secrets(SecretIssue::ReaderNotRecipient { stores: more }),
        )
        | (
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient { stores }),
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient { stores: more }),
        )
        | (
            DoctorIssueKind::Secrets(SecretIssue::ReadRefused { stores }),
            DoctorIssueKind::Secrets(SecretIssue::ReadRefused { stores: more }),
        ) => extend_unique(stores, more),
        (into, from) => *into == *from,
    }
}

fn merge_note(into: &mut DoctorNoteKind, from: &DoctorNoteKind) -> bool {
    match (into, from) {
        (
            DoctorNoteKind::GithubUnbound { members },
            DoctorNoteKind::GithubUnbound { members: more },
        ) => extend_unique(members, more),
        (into, from) => *into == *from,
    }
}

fn extend_unique<T: Clone + PartialEq>(into: &mut Vec<T>, more: &[T]) -> bool {
    for item in more {
        if !into.contains(item) {
            into.push(item.clone());
        }
    }
    true
}

/// Number the ordered issues and attach what each one offers to do.
///
/// A key that cannot be used blocks every command that signs, so those
/// commands are held back until the issue ahead of them is fixed.
fn number_issues(
    drafts: Vec<Draft<DoctorIssueKind>>,
    input: &AssemblyInput<'_>,
) -> Vec<DoctorIssue> {
    let key_usable = input.key_usable
        && !drafts.iter().any(|draft| {
            draft.kind.area() == DoctorArea::Key && draft.kind.severity() == Severity::MustFix
        });
    drafts
        .into_iter()
        .enumerate()
        .map(|(index, draft)| {
            let context = RemedyContext {
                reader: input.reader,
                key_usable,
                workspace: input.view(draft.workspace),
                registration: input.registration(),
                options: input.options,
            };
            let list = derive_actions(&draft.kind, &context);
            DoctorIssue {
                number: index + 1,
                detail: find_detail(&draft.kind, &draft.checks, input.checks),
                kind: draft.kind,
                workspace: draft.workspace,
                actions: list.actions,
                withheld: list.withheld,
                checks: draft.checks,
            }
        })
        .collect()
}

/// The first reason the issue's checks recorded, when it is the issue's cause.
fn find_detail(
    kind: &DoctorIssueKind,
    indexes: &[usize],
    checks: &[DoctorCheck],
) -> Option<DoctorReason> {
    if !kind.reason_is_cause() {
        return None;
    }
    (indexes.iter())
        .filter_map(|index| checks.get(*index)?.reason.as_ref())
        .find(|reason| !reason.as_line().is_empty())
        .cloned()
}

/// The answer to whether the reader can use the secrets now.
pub(super) fn derive_overall_state(
    issues: &[DoctorIssue],
    workspaces_opened: usize,
    views: &[WorkspaceView],
    reader: &DoctorKeySummary,
) -> OverallState {
    let count = |severity| {
        issues
            .iter()
            .filter(|issue| issue.severity() == severity)
            .count()
    };
    if count(Severity::MustFix) > 0 {
        return OverallState::NotReady;
    }
    if workspaces_opened == 0 {
        return OverallState::NoWorkspace;
    }
    let incoming = views
        .iter()
        .filter(|view| view.role == ReaderRole::Incoming)
        .count();
    if !views.is_empty() && incoming == views.len() {
        return OverallState::Waiting;
    }
    if incoming > 0 || views.iter().any(|view| leaves_reader_out(view, reader)) {
        return OverallState::PartlyReady;
    }
    match count(Severity::ToDo) {
        0 => OverallState::Ready,
        to_do => OverallState::ReadyWithActions(to_do),
    }
}

/// Whether a reader with a key, active or outside the workspace, finds a
/// store in this workspace they cannot read.
fn leaves_reader_out(view: &WorkspaceView, reader: &DoctorKeySummary) -> bool {
    let Some(kid) = reader.kid.as_deref() else {
        return false;
    };
    matches!(view.role, ReaderRole::Active | ReaderRole::NonMember)
        && view.count_readable_stores(Some(kid)) < view.stores.len()
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_issues_test.rs"]
mod service_doctor_issues_test;
