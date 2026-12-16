// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the overall state and exit code a doctor report derives from its checks.

use super::{DoctorCheck, DoctorReport, DoctorSubject, OverallState};
use crate::service::doctor::finding::{
    DeviceIssue, DoctorArea, DoctorNoteKind, MemberIssue, SecretIssue,
};

fn subject() -> DoctorSubject {
    DoctorSubject::General("test".to_string())
}

fn must_fix() -> DoctorCheck {
    DoctorCheck::issue(
        "artifact.signature",
        SecretIssue::StoreDamaged {
            store: "default.kvenc".to_string(),
        },
        subject(),
        "damaged",
    )
}

fn to_do() -> DoctorCheck {
    DoctorCheck::issue(
        "local_state.write_residue",
        DeviceIssue::WriteResidue {
            path: "keys/.tmp-1".to_string(),
        },
        subject(),
        "residue",
    )
}

fn quiet_checks() -> Vec<DoctorCheck> {
    vec![
        DoctorCheck::ok("config.paths", DoctorArea::Device, subject(), "ok"),
        DoctorCheck::note(
            "github.verify",
            DoctorNoteKind::GithubUnbound {
                member: "alice".to_string(),
            },
            subject(),
            "unbound",
        ),
        DoctorCheck::not_applicable("ci.env_key.present", DoctorArea::Key, subject(), "off"),
        DoctorCheck::not_checked("key.expiry", DoctorArea::Members, subject(), "unknown"),
    ]
}

fn report(workspaces_opened: usize, checks: Vec<DoctorCheck>) -> DoctorReport {
    let mut report = DoctorReport::new(Vec::new(), workspaces_opened);
    report.extend(checks);
    report
}

#[test]
fn test_doctor_report_is_ready_when_only_notes_and_skipped_checks_remain() {
    let report = report(1, quiet_checks());

    assert_eq!(report.overall_state(), OverallState::Ready);
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn test_doctor_report_counts_to_do_issues_without_failing() {
    let report = report(1, vec![to_do(), to_do()]);

    assert_eq!(report.overall_state(), OverallState::ReadyWithActions(2));
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn test_doctor_report_is_not_ready_and_fails_on_a_must_fix_issue() {
    let report = report(1, vec![to_do(), must_fix()]);

    assert_eq!(report.overall_state(), OverallState::NotReady);
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn test_doctor_report_without_a_workspace_says_so_without_failing() {
    let report = report(0, vec![to_do()]);

    assert_eq!(report.overall_state(), OverallState::NoWorkspace);
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn test_doctor_report_must_fix_outranks_a_missing_workspace() {
    let report = report(0, vec![must_fix()]);

    assert_eq!(report.overall_state(), OverallState::NotReady);
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn test_doctor_issue_is_filed_under_the_area_of_its_kind() {
    let check = DoctorCheck::issue(
        "members.incoming.pending",
        MemberIssue::IncomingMembersPending {
            members: vec!["bob".to_string()],
        },
        subject(),
        "pending",
    );

    assert_eq!(check.area, DoctorArea::Members);
}
