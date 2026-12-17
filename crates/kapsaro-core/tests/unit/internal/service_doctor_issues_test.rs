// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests how check outcomes become numbered issues and notes, and the overall
//! state and exit code a report derives from them.

use super::{assemble_issues, derive_overall_state, AssemblyInput, DoctorIssue};
use crate::service::doctor::action::{CommandOptions, DoctorAction, DoctorFingerprint};
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::finding::{
    DeviceIssue, DoctorArea, DoctorIssueKind, DoctorMemberKey, DoctorNoteKind, KeyIssue,
    MemberIssue, SecretIssue, Severity,
};
use crate::service::doctor::reader::{
    DoctorKeySource, MemberRoster, ReaderRole, RosterMember, StoreFacts, StoreReach, WorkspaceView,
};
use crate::service::doctor::summary::DoctorKeySummary;
use crate::service::doctor::types::{DoctorCheck, DoctorReport, DoctorSubject, OverallState};
use crate::service::doctor::DoctorSelection;

const WORKSPACE: usize = 0;
const LOCAL: usize = 1;
const READER_KID: &str = "ALICEKID";

fn subject() -> DoctorSubject {
    DoctorSubject::General("test".to_string())
}

fn reader() -> DoctorKeySummary {
    DoctorKeySummary {
        source: DoctorKeySource::Keystore,
        member_handle: Some("alice".to_string()),
        kid: Some(READER_KID.to_string()),
        expiry: None,
        unloadable: false,
    }
}

fn view(role: ReaderRole, stores: Vec<StoreFacts>) -> WorkspaceView {
    WorkspaceView {
        target: WORKSPACE,
        role,
        roster: MemberRoster::default(),
        discovered: stores.len(),
        stores,
        global: false,
    }
}

/// A store encrypted for `recipient_kids`, which the reader reads when it
/// lists them.
fn store(recipient_kids: &[&str]) -> StoreFacts {
    StoreFacts {
        name: "default.kvenc".to_string(),
        signer: member("bob"),
        recipient_kids: recipient_kids.iter().map(ToString::to_string).collect(),
        left_out: Vec::new(),
        opened_by_reader: recipient_kids.contains(&READER_KID),
        reach: match recipient_kids.contains(&READER_KID) {
            true => StoreReach::Readable,
            false => StoreReach::Unreadable,
        },
    }
}

fn member(handle: &str) -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: handle.to_string(),
        kid: format!("{}KID", handle.to_uppercase()),
    }
}

fn on(target: usize, mut check: DoctorCheck) -> DoctorCheck {
    check.target = Some(target);
    check
}

fn issue(id: CheckId, kind: impl Into<DoctorIssueKind>) -> DoctorCheck {
    DoctorCheck::issue(id, kind, subject(), "issue")
}

fn not_approved(handle: &str) -> DoctorCheck {
    let kind = MemberIssue::NotApproved {
        members: vec![member(handle)],
    };
    on(WORKSPACE, issue(CheckId::MembersApproval, kind))
}

fn must_fix() -> DoctorCheck {
    let kind = SecretIssue::StoreDamaged {
        store: "default.kvenc".to_string(),
        path: "secrets/default.kvenc".into(),
    };
    on(WORKSPACE, issue(CheckId::StoreIntegrity, kind))
}

fn quiet_checks() -> Vec<DoctorCheck> {
    let unbound = DoctorNoteKind::GithubUnbound {
        members: vec!["alice".to_string()],
    };
    vec![
        DoctorCheck::ok(CheckId::DeviceConfig, subject(), "ok"),
        on(
            WORKSPACE,
            DoctorCheck::note(CheckId::MembersGithub, unbound, subject(), "unbound"),
        ),
        DoctorCheck::not_applicable(CheckId::KeyEnv, subject(), "off"),
        DoctorCheck::not_checked(CheckId::KeyExpiry, subject(), "unknown"),
    ]
}

/// Assemble `checks` for a reader whose key loaded, and answer the state
/// they leave.
fn assemble(
    checks: Vec<DoctorCheck>,
    opened: usize,
    views: Vec<WorkspaceView>,
) -> (Vec<DoctorIssue>, OverallState) {
    assemble_with_key(checks, opened, views, true)
}

fn assemble_with_key(
    checks: Vec<DoctorCheck>,
    opened: usize,
    views: Vec<WorkspaceView>,
    key_usable: bool,
) -> (Vec<DoctorIssue>, OverallState) {
    let reader = reader();
    let options = CommandOptions::derive(&DoctorSelection::default(), None);
    let input = AssemblyInput {
        checks: &checks,
        local_target: LOCAL,
        reader: &reader,
        views: &views,
        options: &options,
        workspace_creatable: false,
        key_usable,
    };
    let (issues, _notes) = assemble_issues(&input);
    let state = derive_overall_state(&issues, opened, &views, &reader);
    (issues, state)
}

#[test]
fn test_doctor_report_is_ready_when_only_notes_and_skipped_checks_remain() {
    let (issues, state) = assemble(
        quiet_checks(),
        1,
        vec![view(ReaderRole::Active, Vec::new())],
    );

    assert!(issues.is_empty());
    assert_eq!(state, OverallState::Ready);
}

/// Unapproved members are one thing to do however many there are.
#[test]
fn test_doctor_report_counts_merged_issues_once() {
    let checks = vec![not_approved("bob"), not_approved("carol")];

    let (issues, state) = assemble(checks, 1, vec![view(ReaderRole::Active, Vec::new())]);

    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].checks, vec![0, 1]);
    assert_eq!(state, OverallState::ReadyWithActions(1));
}

#[test]
fn test_doctor_report_is_not_ready_on_a_must_fix_issue_even_without_a_workspace() {
    let (_, with_workspace) = assemble(vec![not_approved("bob"), must_fix()], 1, Vec::new());
    let (_, without_workspace) = assemble(vec![must_fix()], 0, Vec::new());

    assert_eq!(with_workspace, OverallState::NotReady);
    assert_eq!(without_workspace, OverallState::NotReady);
}

#[test]
fn test_doctor_report_without_a_workspace_says_so() {
    let residue = DeviceIssue::WriteResidue {
        path: "keys/.tmp-1".into(),
    };
    let (_, state) = assemble(
        vec![on(LOCAL, issue(CheckId::DeviceResidue, residue))],
        0,
        Vec::new(),
    );

    assert_eq!(state, OverallState::NoWorkspace);
}

#[test]
fn test_doctor_report_waits_when_the_reader_is_incoming_everywhere() {
    let (_, state) = assemble(Vec::new(), 1, vec![view(ReaderRole::Incoming, Vec::new())]);

    assert_eq!(state, OverallState::Waiting);
}

#[test]
fn test_doctor_report_is_partly_ready_when_some_workspaces_still_wait() {
    let mut other = view(ReaderRole::Active, Vec::new());
    other.target = 2;

    let (_, state) = assemble(
        Vec::new(),
        2,
        vec![view(ReaderRole::Incoming, Vec::new()), other],
    );

    assert_eq!(state, OverallState::PartlyReady);
}

#[test]
fn test_doctor_report_is_partly_ready_when_an_active_reader_cannot_read_a_store() {
    let readable = view(ReaderRole::Active, vec![store(&[READER_KID, "BOBKID"])]);
    let unreadable = view(ReaderRole::Active, vec![store(&["BOBKID"])]);

    let (_, ready) = assemble(Vec::new(), 1, vec![readable]);
    let (_, partly) = assemble(Vec::new(), 1, vec![unreadable]);

    assert_eq!(ready, OverallState::Ready);
    assert_eq!(partly, OverallState::PartlyReady);
}

/// Issues come must fix first, then to do, then waiting, and within one
/// severity the key, the approvals and the re-encryption go before the rest.
#[test]
fn test_doctor_issues_are_numbered_in_the_order_they_are_taken() {
    let incoming = MemberIssue::IncomingMembersPending {
        members: vec!["carol".to_string()],
    };
    let awaiting = MemberIssue::AwaitingApproval {
        member: "alice".to_string(),
    };
    let missing = SecretIssue::MissingRecipients {
        store: "default.kvenc".to_string(),
        members: vec![member("bob")],
    };
    let residue = DeviceIssue::WriteResidue {
        path: "keys/.tmp-1".into(),
    };
    let checks = vec![
        on(LOCAL, issue(CheckId::DeviceResidue, residue)),
        on(WORKSPACE, issue(CheckId::StoreRecipients, missing)),
        on(WORKSPACE, issue(CheckId::MembersIncoming, incoming)),
        on(WORKSPACE, issue(CheckId::MembersReader, awaiting)),
        must_fix(),
        on(
            LOCAL,
            issue(
                CheckId::KeyExpiry,
                KeyIssue::ActiveKeyExpiring {
                    expires_at: "2027-01-01T00:00:00Z".to_string(),
                    days_remaining: 10,
                },
            ),
        ),
    ];

    let (issues, _) = assemble(checks, 1, vec![view(ReaderRole::Incoming, Vec::new())]);

    let order: Vec<(usize, Severity, DoctorArea)> = issues
        .iter()
        .map(|issue| (issue.number, issue.severity(), issue.area()))
        .collect();
    assert_eq!(
        order,
        vec![
            (1, Severity::MustFix, DoctorArea::Secrets),
            (2, Severity::ToDo, DoctorArea::Key),
            (3, Severity::ToDo, DoctorArea::Members),
            (4, Severity::ToDo, DoctorArea::Secrets),
            (5, Severity::ToDo, DoctorArea::Device),
            (6, Severity::Waiting, DoctorArea::Members),
        ]
    );
    assert_eq!(issues[0].workspace, Some(WORKSPACE));
    assert_eq!(issues[4].workspace, None);
}

#[test]
fn test_doctor_report_exit_code_follows_must_fix_issues_only() {
    let (to_do, _) = assemble(vec![not_approved("bob")], 1, Vec::new());
    let (failing, _) = assemble(vec![must_fix()], 1, Vec::new());

    let passing = DoctorReport::for_test(Vec::new(), Vec::new(), to_do, OverallState::Ready);
    let failing = DoctorReport::for_test(Vec::new(), Vec::new(), failing, OverallState::NotReady);

    assert_eq!(passing.exit_code(), 0);
    assert_eq!(failing.exit_code(), 1);
    assert_eq!(
        failing.area_severity(DoctorArea::Secrets, Some(WORKSPACE)),
        Some(Severity::MustFix)
    );
    assert_eq!(
        failing.area_severity(DoctorArea::Members, Some(WORKSPACE)),
        None
    );
}

fn roster_member(handle: &str, kid: &str, fingerprint: &str) -> RosterMember {
    RosterMember {
        key: DoctorMemberKey {
            member_handle: handle.to_string(),
            kid: kid.to_string(),
        },
        fingerprint: Some(fingerprint.to_string()),
    }
}

/// The actions an active reader is offered for members waiting to join
/// `roster` under `handles`.
fn incoming_actions(roster: MemberRoster, handles: &[&str]) -> Vec<DoctorAction> {
    let pending = MemberIssue::IncomingMembersPending {
        members: handles.iter().map(ToString::to_string).collect(),
    };
    let mut workspace = view(ReaderRole::Active, Vec::new());
    workspace.roster = roster;
    let checks = vec![on(WORKSPACE, issue(CheckId::MembersIncoming, pending))];
    let (issues, _) = assemble(checks, 1, vec![workspace]);
    issues[0].actions.clone()
}

/// The fingerprint to compare is the one of the key waiting to join, even when
/// an active member already goes by the same handle.
#[test]
fn test_incoming_member_is_verified_by_the_fingerprint_of_the_incoming_key() {
    let roster = MemberRoster {
        active: vec![
            roster_member("alice", READER_KID, "SHA256:alice"),
            roster_member("bob", "BOBKID", "SHA256:bob"),
        ],
        incoming: vec![roster_member("bob", "MALLORYKID", "SHA256:mallory")],
    };

    let actions = incoming_actions(roster, &["bob"]);

    let verify = DoctorAction::Verify {
        value: DoctorFingerprint {
            member_handle: "bob".to_string(),
            fingerprint: "SHA256:mallory".to_string(),
        },
    };
    let rewrap = DoctorAction::Run {
        argv: vec!["kapsaro".to_string(), "rewrap".to_string()],
    };
    assert_eq!(actions, vec![verify, rewrap]);
}

/// An incoming file that did not verify has no key to compare, so nothing is
/// offered to verify for it.
#[test]
fn test_incoming_member_without_a_verified_key_has_no_fingerprint_to_verify() {
    let roster = MemberRoster {
        active: vec![
            roster_member("alice", READER_KID, "SHA256:alice"),
            roster_member("bob", "BOBKID", "SHA256:bob"),
        ],
        incoming: Vec::new(),
    };

    let actions = incoming_actions(roster, &["bob"]);

    let rewrap = DoctorAction::Run {
        argv: vec!["kapsaro".to_string(), "rewrap".to_string()],
    };
    assert_eq!(actions, vec![rewrap]);
}

/// A reader outside a workspace with no stores yet has nothing left out, so
/// joining is the one thing to do.
#[test]
fn test_reader_outside_a_workspace_without_stores_has_joining_to_do() {
    let mut checks = quiet_checks();
    checks.push(on(
        WORKSPACE,
        issue(CheckId::MembersReader, MemberIssue::NotAMember),
    ));

    let (issues, state) = assemble(checks, 1, vec![view(ReaderRole::NonMember, Vec::new())]);

    let [issue] = issues.as_slice() else {
        panic!("{issues:#?}");
    };
    assert_eq!(issue.kind, DoctorIssueKind::from(MemberIssue::NotAMember));
    let join = DoctorAction::Run {
        argv: vec!["kapsaro".to_string(), "join".to_string()],
    };
    assert_eq!(issue.actions, vec![join]);
    assert_eq!(state, OverallState::ReadyWithActions(1));
}

/// A key that cannot be used blocks every command that signs, so approving
/// members is not offered until the key issue ahead of it is fixed.
#[test]
fn test_signing_commands_wait_for_an_unusable_key() {
    let unloadable = KeyIssue::KeyPairUnloadable {
        path: "keys/alice/K/private.json".to_string(),
    };
    let views = || vec![view(ReaderRole::Active, Vec::new())];
    let with_key_issue = vec![
        on(LOCAL, issue(CheckId::KeyPair, unloadable)),
        not_approved("bob"),
    ];

    let (blocked_by_issue, _) = assemble(with_key_issue, 1, views());
    let (blocked_by_reading, _) = assemble_with_key(vec![not_approved("bob")], 1, views(), false);
    let (offered, _) = assemble(vec![not_approved("bob")], 1, views());

    let approval = |issues: &[DoctorIssue]| {
        let found = issues
            .iter()
            .find(|issue| issue.area() == DoctorArea::Members);
        found.unwrap().actions.clone()
    };
    assert!(approval(&blocked_by_issue).is_empty());
    assert!(approval(&blocked_by_reading).is_empty());
    let approve = ["kapsaro", "member", "verify", "--approve"];
    let approve = DoctorAction::Run {
        argv: approve.iter().map(ToString::to_string).collect(),
    };
    assert_eq!(approval(&offered), vec![approve]);
}

/// A store a read refuses for its signer or recipients is not re-encrypted by
/// anybody, so its stale recipient offers no rewrap, where a store the reader
/// reads offers one.
#[test]
fn test_stale_recipient_of_a_store_a_read_refuses_offers_no_rewrap() {
    let stale = || {
        let kind = SecretIssue::StaleRecipients {
            store: "default.kvenc".to_string(),
            recipients: vec![member("carol")],
        };
        on(WORKSPACE, issue(CheckId::StoreRecipients, kind))
    };
    let facts = |reach| StoreFacts {
        reach,
        ..store(&[READER_KID])
    };
    let actions = |reach| {
        let mut workspace = view(ReaderRole::Active, vec![facts(reach)]);
        workspace.roster.active.push(RosterMember {
            key: member("bob"),
            fingerprint: None,
        });
        let (issues, _) = assemble(vec![stale()], 1, vec![workspace]);
        issues[0].actions.clone()
    };

    let rewrap = DoctorAction::Run {
        argv: ["kapsaro", "rewrap"].map(ToString::to_string).to_vec(),
    };
    assert_eq!(actions(StoreReach::Readable), vec![rewrap]);
    assert_eq!(actions(StoreReach::Refused), Vec::new());
}

/// A store a read refuses whoever reads it cannot be re-encrypted, so members
/// waiting to join are accepted only while every store reads.
#[test]
fn test_incoming_members_of_a_store_a_read_refuses_offer_no_acceptance() {
    let actions = |reach| {
        let facts = StoreFacts {
            reach,
            ..store(&[READER_KID])
        };
        let pending = MemberIssue::IncomingMembersPending {
            members: vec!["bob".to_string()],
        };
        let checks = vec![on(WORKSPACE, issue(CheckId::MembersIncoming, pending))];
        let mut workspace = view(ReaderRole::Active, vec![facts]);
        // Another active member a refused store could otherwise be asked of.
        workspace.roster.active.push(RosterMember {
            key: member("carol"),
            fingerprint: None,
        });
        let (issues, _) = assemble(checks, 1, vec![workspace]);
        issues[0].actions.clone()
    };

    let rewrap = DoctorAction::Run {
        argv: ["kapsaro", "rewrap"].map(ToString::to_string).to_vec(),
    };
    assert_eq!(actions(StoreReach::Readable), vec![rewrap]);
    assert_eq!(actions(StoreReach::Refused), Vec::new());
}
