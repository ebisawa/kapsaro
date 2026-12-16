// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Turns check outcomes into the numbered issues and the notes one reader is shown.
//! Interprets each finding by the reader's standing, merges what belongs together, and orders the rest.

use super::action::{ActionWithheld, CommandOptions, DoctorAction};
use super::finding::{
    DoctorArea, DoctorFinding, DoctorIssueKind, DoctorMemberKey, DoctorNoteKind, MemberIssue,
    SecretIssue, Severity,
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

/// A finding as this reader reads it, before it is numbered.
enum Reading {
    Issue(DoctorIssueKind),
    Note(DoctorNoteKind),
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
        match build_reading(finding, input.view(workspace), input.reader) {
            Some(Reading::Issue(kind)) => {
                add_draft(&mut issues, kind, workspace, index, merge_issue)
            }
            Some(Reading::Note(kind)) => add_draft(&mut notes, kind, workspace, index, merge_note),
            None => {}
        }
    }
    issues.extend(collect_membership_drafts(input));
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

/// A reader with a key that a workspace does not list is shown how to join it.
///
/// No check reports this: it follows from the reader's standing, which the
/// workspace's member lists decided. A reader with no key at all is shown
/// how to get one by the key issues instead.
fn collect_membership_drafts<'a>(
    input: &'a AssemblyInput<'_>,
) -> impl Iterator<Item = Draft<DoctorIssueKind>> + 'a {
    let has_key = input.reader.kid.is_some();
    (input.views.iter())
        .filter(move |view| has_key && view.role == ReaderRole::NonMember)
        .map(|view| Draft {
            kind: MemberIssue::NotAMember.into(),
            workspace: Some(view.target),
            checks: Vec::new(),
        })
}

/// Read one finding the way this reader is affected by it.
///
/// The member waiting to join cannot accept themself, so the pending members
/// become their own wait. A reader with an environment key cannot sign, so a
/// to-do on members or stores is someone else's and becomes a note. A store
/// that leaves out the environment key itself is the key's own must fix, so
/// it joins that issue instead of being said again as a note.
fn build_reading(
    finding: &DoctorFinding,
    view: Option<&WorkspaceView>,
    reader: &DoctorKeySummary,
) -> Option<Reading> {
    let kind = match finding {
        DoctorFinding::Note(kind) => return Some(Reading::Note(kind.clone())),
        DoctorFinding::Issue(kind) => kind,
    };
    let Some(role) = view.map(|view| view.role) else {
        return Some(Reading::Issue(kind.clone()));
    };
    match (role, kind) {
        (
            ReaderRole::Incoming,
            DoctorIssueKind::Members(MemberIssue::IncomingMembersPending { .. }),
        ) => {
            let member = reader.member_handle.clone()?;
            Some(Reading::Issue(
                MemberIssue::AwaitingApproval { member }.into(),
            ))
        }
        (
            ReaderRole::Ci,
            DoctorIssueKind::Secrets(SecretIssue::MissingRecipients { store, members }),
        ) if members.iter().any(|member| is_reader(member, reader)) => {
            let stores = vec![store.clone()];
            Some(Reading::Issue(
                SecretIssue::EnvKeyNotRecipient { stores }.into(),
            ))
        }
        (ReaderRole::Ci, kind) if is_for_other_members(kind) => {
            let issue = Box::new(kind.clone());
            Some(Reading::Note(DoctorNoteKind::ForOtherMembers { issue }))
        }
        (_, kind) => Some(Reading::Issue(kind.clone())),
    }
}

fn is_reader(member: &DoctorMemberKey, reader: &DoctorKeySummary) -> bool {
    reader.kid.as_deref() == Some(member.kid.as_str())
}

fn is_for_other_members(kind: &DoctorIssueKind) -> bool {
    kind.severity() == Severity::ToDo
        && matches!(kind.area(), DoctorArea::Members | DoctorArea::Secrets)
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
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient { stores }),
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient { stores: more }),
        ) => extend_unique(stores, more),
        (
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyRefused { stores }),
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyRefused { stores: more }),
        ) => extend_unique(stores, more),
        (
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyRejected { stores }),
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyRejected { stores: more }),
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
/// commands are held back until the key issue ahead of them is fixed.
fn number_issues(
    drafts: Vec<Draft<DoctorIssueKind>>,
    input: &AssemblyInput<'_>,
) -> Vec<DoctorIssue> {
    let key_usable = !drafts.iter().any(|draft| {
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
        && view.stores.iter().any(|store| {
            !store
                .recipient_kids
                .iter()
                .any(|recipient| recipient == kid)
        })
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_issues_test.rs"]
mod service_doctor_issues_test;
