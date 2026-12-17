// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Builds whole doctor reports for the workspace states a reader meets, and
//! checks the reader's role, the overall state, and the numbered issues with
//! the actions each one offers.

use std::fs;
use std::path::{Path, PathBuf};

use super::service_doctor_fixtures::{
    argv, ask, checks_of, execute_doctor, fingerprint_of, kid_of, member_key, relabel_wrap_suite,
    run, Scene,
};
use crate::io::keystore::paths::get_private_key_file_path_from_root;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::kv_enc::header::KvWrap;
use crate::service::config::LocalStateSession;
use crate::service::doctor::action::{ActionWithheld, DoctorAction};
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::ci::{DoctorCiReadiness, DoctorStrictKeyChecking};
use crate::service::doctor::finding::{
    DeviceIssue, DoctorArea, DoctorIssueKind, DoctorNoteKind, KeyIssue, MemberIssue, SecretIssue,
    Severity,
};
use crate::service::doctor::issues::DoctorIssue;
use crate::service::doctor::reader::ReaderRole;
use crate::service::doctor::types::{
    Blockers, CheckOutcome, DoctorCheck, DoctorReport, DoctorSubject, DoctorTarget,
    DoctorTargetKind, OverallState,
};
use crate::service::doctor::{
    DoctorRequest, DoctorSelection, DoctorWorkspaceResolution, DoctorWorkspaceSource,
};
use crate::service::workspace::WorkspaceKind;
use crate::test_utils::{ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE, CAROL_MEMBER_HANDLE};
use tempfile::TempDir;

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;
const CAROL: &str = CAROL_MEMBER_HANDLE;

/// Every kapsaro command the reader is offered to run.
fn kapsaro_commands(report: &DoctorReport) -> Vec<&Vec<String>> {
    let actions = report.issues().iter().flat_map(|issue| &issue.actions);
    actions
        .filter_map(|action| match action {
            DoctorAction::Run { argv } | DoctorAction::Find { argv } => Some(argv),
            _ => None,
        })
        .filter(|argv| argv[0] == "kapsaro")
        .collect()
}

fn role(report: &DoctorReport) -> ReaderRole {
    report.workspaces()[0].role
}

fn find_issue(report: &DoctorReport, matches: impl Fn(&DoctorIssueKind) -> bool) -> &DoctorIssue {
    report
        .issues()
        .iter()
        .find(|issue| matches(&issue.kind))
        .unwrap_or_else(|| panic!("issue not found: {:#?}", report.issues()))
}

fn github_unbound_notes(report: &DoctorReport) -> Vec<&DoctorNoteKind> {
    report
        .notes()
        .iter()
        .map(|note| &note.kind)
        .filter(|kind| matches!(kind, DoctorNoteKind::GithubUnbound { .. }))
        .collect()
}

#[test]
fn test_fresh_workspace_is_ready_with_one_github_note() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(ALICE);

    assert_eq!(role(&report), ReaderRole::Active);
    assert!(report.issues().is_empty(), "{:#?}", report.issues());
    assert_eq!(report.overall_state(), OverallState::Ready);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        github_unbound_notes(&report),
        vec![&DoctorNoteKind::GithubUnbound {
            members: vec![ALICE.to_string()]
        }]
    );
}

/// An active member who sees a member waiting to join verifies the newcomer's
/// fingerprint and re-encrypts, which accepts them.
#[test]
fn test_incoming_member_seen_by_an_active_member_is_a_to_do_with_verify_and_rewrap() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.move_to_incoming(BOB);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(ALICE);

    assert_eq!(role(&report), ReaderRole::Active);
    let issue = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::IncomingMembersPending { .. })
        )
    });
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::ToDo);
    assert_eq!(
        issue.actions,
        vec![
            DoctorAction::Verify {
                value: fingerprint_of(BOB)
            },
            run(&["kapsaro", "rewrap"]),
        ]
    );
    assert_eq!(report.overall_state(), OverallState::ReadyWithActions(1));
    assert_eq!(report.exit_code(), 0);
}

/// The member waiting to join cannot accept themself; they wait, asking an
/// active member to re-encrypt and handing over their own fingerprint. Their
/// approval of the active members is judged once they have joined, so the
/// wait is the one issue they are shown.
#[test]
fn test_incoming_member_seen_by_themself_is_waiting_on_an_active_member() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.move_to_incoming(BOB);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::Incoming);
    let kinds: Vec<&DoctorIssueKind> = report.issues().iter().map(|issue| &issue.kind).collect();
    let awaiting = DoctorIssueKind::Members(MemberIssue::AwaitingApproval {
        member: BOB.to_string(),
    });
    assert_eq!(kinds, vec![&awaiting]);
    let issue = &report.issues()[0];
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::Waiting);
    let approvals: Vec<&CheckOutcome> = (checks_of(&report, CheckId::MembersApproval).into_iter())
        .map(|check| &check.outcome)
        .collect();
    assert_eq!(approvals, vec![&CheckOutcome::NotApplicable]);
    assert_eq!(
        issue.actions,
        vec![
            ask(ALICE, &["kapsaro", "rewrap"]),
            DoctorAction::Share {
                value: fingerprint_of(BOB)
            },
        ]
    );
    assert_eq!(report.overall_state(), OverallState::Waiting);
    assert_eq!(report.exit_code(), 0);
}

/// The numbers of the issues the secrets area of the first workspace points at.
fn secrets_issue_numbers(report: &DoctorReport) -> Vec<usize> {
    let workspace = Some(report.workspaces()[0].workspace);
    (report
        .area_issues(DoctorArea::Secrets, workspace)
        .into_iter())
    .map(|issue| issue.number)
    .collect()
}

fn secrets_severity(report: &DoctorReport) -> Option<Severity> {
    let workspace = Some(report.workspaces()[0].workspace);
    report.area_severity(DoctorArea::Secrets, workspace)
}

/// A store not shared with the member waiting to join is shared once they
/// are accepted, so the secrets area waits on their approval.
#[test]
fn test_store_not_shared_with_an_incoming_reader_waits_on_their_approval() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.move_to_incoming(BOB);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(BOB);

    let awaiting = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::AwaitingApproval { .. })
        )
    });
    assert_eq!(secrets_severity(&report), Some(Severity::Waiting));
    assert_eq!(secrets_issue_numbers(&report), vec![awaiting.number]);
}

/// A reader outside the members reads the stores still listing their key and
/// waits on their standing for the others, though joining is their own to do.
#[test]
fn test_store_not_shared_with_a_non_member_waits_on_their_standing() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    scene.write_store("later", ALICE, &[ALICE]);
    scene.remove_member(BOB);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::NonMember);
    assert_eq!(report.workspaces()[0].secrets.readable, 1);
    let standing = find_issue(&report, |kind| *kind == MemberIssue::NotAMember.into());
    assert_eq!(secrets_severity(&report), Some(Severity::Waiting));
    assert_eq!(secrets_issue_numbers(&report), vec![standing.number]);
}

/// A secrets area that waits on the reader's standing points at the issue
/// that kept members.reader from judging it, when one did.
#[test]
fn test_secrets_area_waiting_on_an_unjudged_standing_points_at_its_cause() {
    let workspace = DoctorTarget {
        kind: DoctorTargetKind::Workspace,
        sources: Vec::new(),
        path: None,
    };
    let invalid = MemberIssue::IncomingMemberFileInvalid {
        member: CAROL.to_string(),
        path: "members/incoming/carol.json".to_string(),
    };
    let subject = |name: &str| DoctorSubject::General(name.to_string());
    let mut checks = vec![
        DoctorCheck::issue(
            CheckId::MembersFiles,
            invalid.clone(),
            subject("carol"),
            "invalid",
        ),
        DoctorCheck::blocked(CheckId::MembersReader, subject("reader"), Blockers::by(0)),
        DoctorCheck::not_applicable(CheckId::StoreReader, subject("default"), "not shared"),
    ];
    for check in &mut checks {
        check.target = Some(0);
    }
    let issue = DoctorIssue {
        number: 1,
        kind: invalid.into(),
        workspace: Some(0),
        actions: Vec::new(),
        withheld: None,
        detail: None,
        checks: vec![0],
    };
    let report =
        DoctorReport::for_test(vec![workspace], checks, vec![issue], OverallState::NotReady);

    let numbers: Vec<usize> = (report.area_issues(DoctorArea::Secrets, Some(0)).into_iter())
        .map(|issue| issue.number)
        .collect();
    assert_eq!(numbers, vec![1]);
    assert_eq!(
        report.area_severity(DoctorArea::Secrets, Some(0)),
        Some(Severity::Waiting)
    );
}

/// A member waiting to join whom every store still lists reads them all, so
/// the secrets area has nothing to wait on.
#[test]
fn test_incoming_reader_listed_in_every_store_finds_the_secrets_ok() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.move_to_incoming(BOB);
    scene.write_store("default", ALICE, &[ALICE, BOB]);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::Incoming);
    assert_eq!(report.workspaces()[0].secrets.readable, 1);
    assert_eq!(secrets_severity(&report), None);
    assert_eq!(secrets_issue_numbers(&report), Vec::<usize>::new());
}

/// A member accepted by hand but never re-encrypted for cannot read the store
/// yet, which is the reader's own issue with the store; the reader asks the
/// member who last signed it.
#[test]
fn test_active_member_missing_from_a_store_is_partly_ready_and_asks_the_last_signer() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::Active);
    let approval = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::NotApproved { .. })
        )
    });
    let not_recipient = find_issue(&report, |kind| {
        *kind
            == SecretIssue::ReaderNotRecipient {
                stores: vec!["default.kvenc".to_string()],
            }
            .into()
    });
    assert!(approval.number < not_recipient.number);
    assert_eq!(not_recipient.severity(), Severity::ToDo);
    assert_eq!(
        not_recipient.actions,
        vec![ask(ALICE, &["kapsaro", "rewrap"])]
    );
    assert_eq!(report.overall_state(), OverallState::PartlyReady);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        github_unbound_notes(&report),
        vec![&DoctorNoteKind::GithubUnbound {
            members: vec![ALICE.to_string(), BOB.to_string()]
        }]
    );
}

/// A command the reader copies acts on the home, member and workspace the
/// diagnosis was run against.
#[test]
fn test_offered_commands_repeat_the_home_member_and_workspace_the_reader_selected() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run_selected(ALICE, scene.selection(ALICE));

    let selected = scene.selected_options(ALICE);
    let approve = argv(&["kapsaro", "member", "verify", "--approve"]);
    let rewrap = argv(&["kapsaro", "rewrap"]);
    assert_eq!(
        kapsaro_commands(&report),
        vec![
            &[approve, selected.clone()].concat(),
            &[rewrap, selected].concat()
        ]
    );
}

/// A selected home whose name holds a control character is not repeated in a
/// command to copy; the commands that would carry it are withheld instead.
#[test]
fn test_selected_home_with_a_control_character_withholds_the_commands_repeating_it() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    let mut selection = scene.selection(ALICE);
    selection.home = Some(PathBuf::from("home\u{1b}]0;title\u{7}"));

    let report = scene.run_selected(ALICE, selection);

    assert!(kapsaro_commands(&report).is_empty());
    let withheld: Vec<_> = report.issues().iter().map(|issue| issue.withheld).collect();
    assert_eq!(
        withheld,
        vec![Some(ActionWithheld::UndisplayableCharacters); 2]
    );
}

/// A command about the key alone takes the home and member but no workspace.
#[test]
fn test_key_command_repeats_the_selected_home_and_member() {
    let scene = Scene::new(&[ALICE]);
    fs::remove_file(scene.home.path().join("keys").join(ALICE).join("active")).unwrap();

    let report = scene.run_selected(ALICE, scene.selection(ALICE));

    let home = scene.home.path().to_str().unwrap();
    assert_eq!(
        kapsaro_commands(&report),
        vec![&argv(&[
            "kapsaro", "key", "activate", "--home", home, "-m", ALICE
        ])]
    );
}

/// A path an offered command repeats is spelled against the working directory
/// the caller started in, which the request names.
#[test]
fn test_offered_commands_spell_paths_against_the_callers_working_directory() {
    let scene = Scene::new(&[ALICE]);
    fs::remove_file(scene.home.path().join("keys").join(ALICE).join("active")).unwrap();
    let member_handle = Ok(Some(ALICE.to_string()));
    let ci = DoctorCiReadiness::Inactive;
    let mut request = scene.build_request(DoctorWorkspaceSource::Cli, member_handle, ci);
    request.selection = scene.selection(ALICE);
    request.current_dir = scene.home.path().parent().map(Path::to_path_buf);

    let report = execute_doctor(request);

    let home = scene.home.path().file_name().unwrap().to_str().unwrap();
    assert_eq!(
        kapsaro_commands(&report),
        vec![&argv(&[
            "kapsaro", "key", "activate", "--home", home, "-m", ALICE
        ])]
    );
}

/// With neither a key nor a workspace, the reader is offered `kapsaro init`
/// only where it can create the workspace, which outside a Git repository it
/// cannot.
#[test]
fn test_reader_without_a_key_or_workspace_is_offered_init_where_it_can_create_one() {
    for (workspace_creatable, expected) in
        [(true, vec![run(&["kapsaro", "init"])]), (false, vec![])]
    {
        let home = TempDir::new().unwrap();
        let report = execute_doctor(DoctorRequest {
            local_state: LocalStateSession::open(home.path().to_path_buf()),
            workspaces: vec![DoctorWorkspaceResolution::Missing {
                path: None,
                source: DoctorWorkspaceSource::AutoDetect,
                kind: WorkspaceKind::Regular,
            }],
            member_handle: Ok(Some(ALICE.to_string())),
            ci: DoctorCiReadiness::Inactive,
            strict_key_checking: DoctorStrictKeyChecking::Enabled,
            selection: DoctorSelection::default(),
            workspace_creatable,
            current_dir: None,
        });

        let issue = find_issue(&report, |kind| {
            matches!(kind, DoctorIssueKind::Key(KeyIssue::NoKeystore { .. }))
        });
        assert_eq!(issue.actions, expected, "creatable: {workspace_creatable}");
    }
}

/// A reader whose key neither member list holds is shown how to join the
/// selected workspace, and is partly ready while a store leaves them out.
#[test]
fn test_reader_outside_the_workspace_is_partly_ready_and_offered_to_join() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.remove_member(BOB);

    let report = scene.run_selected(BOB, scene.selection(BOB));

    assert_eq!(role(&report), ReaderRole::NonMember);
    let issue = find_issue(&report, |kind| {
        matches!(kind, DoctorIssueKind::Members(MemberIssue::NotAMember))
    });
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::ToDo);
    let join = [argv(&["kapsaro", "join"]), scene.selected_options(BOB)].concat();
    assert_eq!(issue.actions, vec![DoctorAction::Run { argv: join }]);
    assert_eq!(report.overall_state(), OverallState::PartlyReady);
    assert_eq!(report.exit_code(), 0);
}

/// The report counts the stores the reader can read, so a reader outside the
/// workspace who is still a recipient of one store reads that one.
#[test]
fn test_report_counts_the_stores_a_reader_outside_the_workspace_still_reads() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    scene.write_store("deploy", ALICE, &[ALICE]);
    scene.remove_member(BOB);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::NonMember);
    let secrets = &report.workspaces()[0].secrets;
    assert_eq!((secrets.readable, secrets.stores), (1, 2));
}

/// A command about the global workspace names it by --global, which no
/// command takes with -w.
#[test]
fn test_commands_for_the_global_workspace_name_it_by_its_flag() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run_global(ALICE);

    let missing = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::MissingRecipients { .. })
        )
    });
    assert_eq!(
        missing.actions,
        vec![run(&["kapsaro", "rewrap", "--global"])]
    );
}

/// Unapproved members become one issue listing them all.
#[test]
fn test_unapproved_members_are_one_issue_with_the_approve_command() {
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    scene.write_store("default", ALICE, &[ALICE, BOB, CAROL]);

    let report = scene.run(ALICE);

    let approvals: Vec<_> = report
        .issues()
        .iter()
        .filter(|issue| {
            matches!(
                issue.kind,
                DoctorIssueKind::Members(MemberIssue::NotApproved { .. })
            )
        })
        .collect();
    assert_eq!(approvals.len(), 1, "{:#?}", report.issues());
    assert_eq!(
        approvals[0].kind,
        DoctorIssueKind::Members(MemberIssue::NotApproved {
            members: vec![member_key(BOB), member_key(CAROL)]
        })
    );
    assert_eq!(
        approvals[0].actions,
        vec![run(&["kapsaro", "member", "verify", "--approve"])]
    );
    assert_eq!(report.overall_state(), OverallState::ReadyWithActions(1));
}

/// A removed member who is still a recipient can read the store, which the
/// reader repairs by re-encrypting.
#[test]
fn test_stale_recipient_must_be_fixed_by_rewrapping() {
    let scene = Scene::new(&[ALICE, CAROL]);
    scene.write_store("default", ALICE, &[ALICE, CAROL]);
    scene.remove_member(CAROL);

    let report = scene.run(ALICE);

    let issue = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StaleRecipients { .. })
        )
    });
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::MustFix);
    assert_eq!(issue.actions, vec![run(&["kapsaro", "rewrap"])]);
    assert_eq!(report.overall_state(), OverallState::NotReady);
    assert_eq!(report.exit_code(), 1);
}

/// A wrap suite a read refuses stops a rewrap of the store too, whoever runs
/// it, so the removed recipient it lists is not an issue to rewrap away.
#[test]
fn test_store_a_read_refuses_offers_no_rewrap_for_its_stale_recipient() {
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    let alice = kid_of(ALICE);
    let mutate = |wrap: &mut KvWrap| relabel_wrap_suite(wrap, &alice);
    scene.write_store_with("default", (ALICE, &[ALICE, BOB, CAROL]), mutate);
    scene.remove_member(CAROL);

    let report = scene.run(ALICE);

    let stale = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StaleRecipients { .. })
        )
    });
    assert_eq!(stale.actions, Vec::new());
}

/// A store a removed member signed is rewrapped only with --allow-non-member,
/// so that command is the one offered, on the signer issue. Its recipients
/// are judged once the signer is settled, so the removed member's place among
/// them is not a second issue.
#[test]
fn test_store_signed_by_a_removed_member_offers_only_the_rewrap_that_accepts_the_signer() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", BOB, &[ALICE, BOB]);
    scene.remove_member(BOB);

    let report = scene.run(ALICE);

    let signer = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::SignerNotActive { .. })
        )
    });
    let rewrap = run(&["kapsaro", "rewrap", "--allow-non-member"]);
    assert_eq!(signer.actions, vec![rewrap]);
    let recipients = checks_of(&report, CheckId::StoreRecipients);
    let [recipients] = recipients.as_slice() else {
        panic!("{:#?}", report.checks());
    };
    let blockers = recipients.blocked_by.as_deref().unwrap_or_default();
    let blocked_by: Vec<CheckId> = (blockers.iter())
        .map(|index| report.checks()[*index].id)
        .collect();
    assert_eq!(blocked_by, vec![CheckId::StoreSigner]);
}

/// A read takes a key the reader's keystore still holds for their own, so a
/// store signed by the key they replaced is read; it is still signed by no
/// member, which the other members' reads refuse.
#[test]
fn test_store_signed_by_the_readers_former_key_is_read_and_still_must_be_fixed() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    let former = scene.rotate_key(BOB);
    scene.write_store_signed_with("default", (BOB, &former), &[ALICE, BOB]);

    let report = scene.run(BOB);

    let signer = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::SignerNotActive { .. })
        )
    });
    assert_eq!(signer.severity(), Severity::MustFix);
    let reader = checks_of(&report, CheckId::StoreReader);
    let [reader] = reader.as_slice() else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(reader.outcome, CheckOutcome::Ok);
    assert_eq!(report.workspaces()[0].secrets.readable, 1);
    assert_eq!(report.exit_code(), 1);
}

/// Re-encrypting a store reads it first, so a store the reader's approval
/// record keeps them from reading is re-encrypted by a member who can read
/// it, even though the reader is one of its recipients.
#[test]
fn test_store_the_reader_cannot_read_is_rewrapped_by_a_member_who_can() {
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    scene.write_store("default", ALICE, &[ALICE, CAROL]);
    scene.record_known_key(ALICE, "dave", &kid_of(CAROL));

    let report = scene.run(ALICE);

    let missing = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::MissingRecipients { .. })
        )
    });
    assert_eq!(missing.actions, vec![ask(CAROL, &["kapsaro", "rewrap"])]);
    assert_eq!(report.workspaces()[0].secrets.readable, 0);
}

/// Accepting a newcomer re-encrypts every store, so an active reader whose
/// approval record keeps them from reading one asks a member who can.
#[test]
fn test_newcomer_is_accepted_by_a_member_who_reads_every_store() {
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    scene.write_store("default", ALICE, &[ALICE, CAROL]);
    scene.record_known_key(ALICE, "dave", &kid_of(CAROL));
    scene.move_to_incoming(BOB);

    let report = scene.run(ALICE);

    let pending = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::IncomingMembersPending { .. })
        )
    });
    assert_eq!(pending.actions, vec![ask(CAROL, &["kapsaro", "rewrap"])]);
}

/// The issue's checks, by catalog id.
fn check_ids(report: &DoctorReport, issue: &DoctorIssue) -> Vec<CheckId> {
    (issue.checks.iter())
        .map(|index| report.checks()[*index].id)
        .collect()
}

/// An environment key must read every store, so a store it is not a recipient
/// of is store.reader's must fix, asking the member who signed it; a member
/// the other store leaves out stays that store's own issue.
#[test]
fn test_env_key_names_the_store_it_cannot_read_and_keeps_other_members_missing_apart() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("deploy", BOB, &[BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run_with_env_key(BOB, false);

    assert_eq!(role(&report), ReaderRole::Ci);
    let kinds: Vec<&DoctorIssueKind> = report.issues().iter().map(|issue| &issue.kind).collect();
    let not_recipient = DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient {
        stores: vec!["default.kvenc".to_string()],
    });
    let alice_missing = DoctorIssueKind::Secrets(SecretIssue::MissingRecipients {
        store: "deploy.kvenc".to_string(),
        members: vec![member_key(ALICE)],
    });
    assert_eq!(kinds, vec![&not_recipient, &alice_missing]);
    let issue = &report.issues()[0];
    assert_eq!(issue.severity(), Severity::MustFix);
    assert_eq!(issue.actions, vec![ask(ALICE, &["kapsaro", "rewrap"])]);
    assert_eq!(check_ids(&report, issue), vec![CheckId::StoreReader]);
    assert_eq!(report.overall_state(), OverallState::NotReady);
    assert_eq!(report.exit_code(), 1);
}

/// Under strict key checking a runner with no approvals cannot answer the
/// prompt a read shows, so the member it has not approved is a must fix with
/// nothing the runner can run; with strict key checking off it is never asked.
#[test]
fn test_env_key_under_strict_checking_cannot_read_a_store_another_member_signed() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);

    let strict = scene.run_with_env_key(BOB, true);
    let relaxed = scene.run_with_env_key(BOB, false);

    let issue = find_issue(&strict, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::ApprovalRequired { .. })
        )
    });
    assert_eq!(
        issue.kind,
        DoctorIssueKind::Members(MemberIssue::ApprovalRequired {
            members: vec![member_key(ALICE)],
            stores: vec!["shared.kvenc".to_string()],
        })
    );
    assert!(issue.actions.is_empty());
    assert_eq!(strict.workspaces()[0].secrets.readable, 0);
    assert_eq!(strict.exit_code(), 1);
    assert!(relaxed.issues().is_empty(), "{:#?}", relaxed.issues());
    assert_eq!(relaxed.workspaces()[0].secrets.readable, 1);
    assert_eq!(relaxed.exit_code(), 0);
}

/// With strict key checking off a read takes the active members' keys as
/// members/active lists them, so for a reader with their own key the
/// approval check does not apply and a store another member signed reads.
#[test]
fn test_keystore_reader_with_strict_checking_off_reads_a_store_an_unapproved_member_signed() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);

    let report = execute_doctor(scene.build_keystore_request(BOB, false));

    assert!(report.issues().is_empty(), "{:#?}", report.issues());
    let approval = checks_of(&report, CheckId::MembersApproval);
    let [approval] = approval.as_slice() else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(approval.outcome, CheckOutcome::NotApplicable);
    assert_eq!(report.workspaces()[0].secrets.readable, 1);
    assert_eq!(report.exit_code(), 0);
}

/// A runner whose home holds the trust store of the environment key's member
/// reads with the approvals in it, as the read path does.
#[test]
fn test_env_key_reads_a_store_whose_signer_its_members_trust_store_approves() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);
    scene.approve(BOB, ALICE);

    let report = scene.run_with_env_key(BOB, true);

    assert!(report.issues().is_empty(), "{:#?}", report.issues());
    assert_eq!(report.workspaces()[0].secrets.readable, 1);
    assert_eq!(report.exit_code(), 0);
}

/// A store the key is not a recipient of and a signer the runner has not
/// approved are fixed differently, so each is its own issue and only the
/// first asks for a re-encryption. The approval comes first, as the stores
/// cannot be read until it is settled, and it names only the store the key
/// would read once it is.
#[test]
fn test_env_key_keeps_missing_recipients_and_unapproved_signers_apart() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);

    let report = scene.run_with_env_key(BOB, true);

    let kinds: Vec<(&DoctorIssueKind, &[DoctorAction])> = report
        .issues()
        .iter()
        .map(|issue| (&issue.kind, issue.actions.as_slice()))
        .collect();
    let unapproved = DoctorIssueKind::Members(MemberIssue::ApprovalRequired {
        members: vec![member_key(ALICE)],
        stores: vec!["shared.kvenc".to_string()],
    });
    let not_recipient = DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient {
        stores: vec!["default.kvenc".to_string()],
    });
    let rewrap = [ask(ALICE, &["kapsaro", "rewrap"])];
    assert_eq!(
        kinds,
        vec![(&unapproved, &[][..]), (&not_recipient, &rewrap[..])]
    );
}

/// The one store.reader check over the store the scene holds.
fn reader_check(report: &DoctorReport) -> &DoctorCheck {
    let checks = checks_of(report, CheckId::StoreReader);
    let [check] = checks.as_slice() else {
        panic!("{:#?}", report.checks());
    };
    check
}

/// The catalog ids of the checks that kept `check` from running.
fn blocker_ids(report: &DoctorReport, check: &DoctorCheck) -> Vec<CheckId> {
    let blockers = check.blocked_by.as_deref().unwrap_or_default();
    (blockers.iter())
        .map(|index| report.checks()[*index].id)
        .collect()
}

/// A store whose signer has left is one the environment key cannot read,
/// whether or not strict key checking is on: the signer issue says why, and
/// the reader check rests on it.
#[test]
fn test_env_key_cannot_read_a_store_whose_signer_left_with_or_without_strict_checking() {
    for strict in [true, false] {
        let scene = Scene::new(&[ALICE, BOB]);
        scene.write_store("shared", ALICE, &[ALICE, BOB]);
        scene.remove_member(ALICE);

        let report = scene.run_with_env_key(BOB, strict);

        let signer = find_issue(&report, |kind| {
            matches!(
                kind,
                DoctorIssueKind::Secrets(SecretIssue::SignerNotActive { .. })
            )
        });
        assert_eq!(signer.severity(), Severity::MustFix, "strict: {strict}");
        let reader = reader_check(&report);
        assert_eq!(reader.outcome, CheckOutcome::NotChecked, "strict: {strict}");
        assert_eq!(blocker_ids(&report, reader), vec![CheckId::StoreSigner]);
        assert_eq!(report.workspaces()[0].secrets.readable, 0);
        assert_eq!(report.exit_code(), 1);
    }
}

/// With members/active unreadable the read path's rules cannot be applied, so
/// whether the key reads a store it is a recipient of goes unjudged rather than
/// counted as readable.
#[test]
fn test_env_key_access_goes_unjudged_while_the_active_members_cannot_be_read() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);
    fs::write(
        scene.workspace.join("members/active/carol.json"),
        "not a member document",
    )
    .unwrap();

    let report = scene.run_with_env_key(BOB, true);

    assert_eq!(reader_check(&report).outcome, CheckOutcome::NotChecked);
    assert_eq!(report.workspaces()[0].secrets.readable, 0);
}

/// A local trust store that cannot be verified leaves unknown what the read
/// path would accept, so the key's access goes unjudged rather than being
/// judged as if nothing were approved.
#[test]
fn test_env_key_access_goes_unjudged_while_the_trust_store_cannot_be_verified() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    fs::write(scene.trust_path(BOB), "not a trust store").unwrap();

    let report = scene.run_with_env_key(BOB, true);

    find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Device(DeviceIssue::TrustStoreUnverifiable { .. })
        )
    });
    assert_eq!(reader_check(&report).outcome, CheckOutcome::NotChecked);
    assert_eq!(report.workspaces()[0].secrets.readable, 0);
}

/// A store whose name holds a control character, or a format character that
/// reorders or hides text, gets no command to copy: what a terminal shows of
/// the command is not what it runs. The issue says why instead.
#[test]
fn test_damaged_store_with_an_undisplayable_character_in_its_name_offers_no_command() {
    for character in ['\u{1b}', '\u{202e}', '\u{2066}', '\u{200b}'] {
        let scene = Scene::new(&[ALICE]);
        let name = format!("bad{character}name.kvenc");
        fs::write(
            scene.workspace.join("secrets").join(name),
            "not an encrypted artifact",
        )
        .unwrap();

        let report = scene.run(ALICE);

        let issue = find_issue(&report, |kind| {
            matches!(
                kind,
                DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. })
            )
        });
        assert_eq!(issue.severity(), Severity::MustFix);
        assert_eq!(issue.actions, Vec::new(), "{character:?}");
        assert_eq!(
            issue.withheld,
            Some(ActionWithheld::UndisplayableCharacters),
            "{character:?}"
        );
    }
}

/// A damaged store is restored from history, which the reader finds with git.
#[test]
fn test_damaged_store_offers_the_history_to_restore_from() {
    let scene = Scene::new(&[ALICE]);
    fs::write(scene.store_path("default"), "not an encrypted artifact").unwrap();

    let report = scene.run(ALICE);

    let issue = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. })
        )
    });
    let path = scene.store_path("default");
    assert_eq!(
        issue.actions,
        vec![DoctorAction::Find {
            argv: vec![
                "git".to_string(),
                "log".to_string(),
                "--oneline".to_string(),
                "--".to_string(),
                path.to_str().unwrap().to_string(),
            ]
        }]
    );
    assert_eq!(issue.withheld, None);
}

/// Re-encrypting needs the reader's key, so while the key cannot be loaded the
/// rewrap is not offered.
#[test]
fn test_rewrap_is_not_offered_while_the_readers_key_cannot_be_loaded() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    let kid = Kid::try_from(kid_of(ALICE)).unwrap();
    let handle = MemberHandle::try_from(ALICE).unwrap();
    fs::remove_file(get_private_key_file_path_from_root(
        &scene.home.path().join("keys"),
        &handle,
        &kid,
    ))
    .unwrap();

    let report = scene.run(ALICE);

    let key_issue = &report.issues()[0];
    assert_eq!(key_issue.severity(), Severity::MustFix);
    assert!(matches!(key_issue.kind, DoctorIssueKind::Key(_)));
    let missing = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::MissingRecipients { .. })
        )
    });
    assert!(missing.actions.is_empty(), "{:#?}", missing.actions);
    assert_eq!(report.exit_code(), 1);
}
