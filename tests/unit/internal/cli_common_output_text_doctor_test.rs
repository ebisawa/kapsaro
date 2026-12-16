// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::cli::common::output::text::doctor::format_doctor_report;
use kapsaro_core::api::doctor::types::{
    DeviceIssue, DoctorAction, DoctorArea, DoctorCheck, DoctorIssue, DoctorIssueKind,
    DoctorNoteKind, DoctorReport, DoctorSubject, DoctorTarget, DoctorTargetKind, OverallState,
    SecretIssue,
};

fn local_state_target() -> DoctorTarget {
    DoctorTarget {
        kind: DoctorTargetKind::LocalState,
        path: Some("/home/alice/.kapsaro".into()),
        sources: Vec::new(),
    }
}

#[test]
fn test_doctor_text_output_lists_findings_after_status_and_targets() {
    let mut finding = DoctorCheck::issue(
        "local_state.write_residue",
        DeviceIssue::WriteResidue {
            path: "keys/.tmp-1".into(),
        },
        DoctorSubject::Path("keys/.tmp-1".into()),
        "Local state holds an entry an unfinished write staged",
    )
    .with_reason("an interrupted write left it behind");
    finding.target = Some(0);
    let report = DoctorReport::for_test(
        vec![local_state_target()],
        vec![finding],
        Vec::new(),
        OverallState::ReadyWithActions(1),
    );

    let output = format_doctor_report(&report, false);

    let status = output.find("Status: Ready \u{b7} 1 to do\n").unwrap();
    let target = output.find("local_state: /home/alice/.kapsaro\n").unwrap();
    let findings = output.find("\nFindings\n").unwrap();
    let message = output.find("TO DO  Local state holds an entry").unwrap();
    assert!(status < target);
    assert!(target < findings);
    assert!(findings < message);
    assert!(output.contains("      Reason: an interrupted write left it behind\n"));
}

#[test]
fn test_doctor_text_output_labels_each_kind_of_finding() {
    let checks = vec![
        DoctorCheck::issue(
            "artifact.signature",
            SecretIssue::StoreDamaged {
                store: "default.kvenc".into(),
                path: "secrets/default.kvenc".into(),
            },
            DoctorSubject::Path("secrets/default.kvenc".into()),
            "Artifact signature verification failed",
        ),
        DoctorCheck::note(
            "github.verify",
            DoctorNoteKind::GithubUnbound {
                members: vec!["alice".into()],
            },
            DoctorSubject::Member("alice".into()),
            "GitHub binding is not configured",
        ),
        DoctorCheck::not_checked(
            "key.expiry",
            DoctorArea::Members,
            DoctorSubject::Member("bob".into()),
            "Key expiry could not be checked",
        ),
        DoctorCheck::not_applicable(
            "ci.env_key.present",
            DoctorArea::Key,
            DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".into()),
            "Environment-variable key mode is not active",
        ),
    ];
    let report = DoctorReport::for_test(
        vec![local_state_target()],
        checks,
        Vec::new(),
        OverallState::NotReady,
    );

    let output = format_doctor_report(&report, false);

    assert!(output.starts_with("Status: Not ready\n"), "{output}");
    assert!(output.contains("MUST FIX  Artifact signature verification failed\n"));
    assert!(output.contains("NOTE  GitHub binding is not configured\n"));
    assert!(output.contains("NOT CHECKED  Key expiry could not be checked\n"));
    assert!(!output.contains("Environment-variable key mode is not active"));
}

#[test]
fn test_doctor_text_output_keeps_long_messages_and_paths_inline() {
    let workspace = format!("/workspace/{}", "nested-directory/".repeat(8));
    let subject = format!("secrets/{}.kvenc", "long-path-segment".repeat(10));
    let message = format!(
        "Artifact recipient handle {} does not match an active workspace member",
        "alice.release.engineering.".repeat(5)
    );
    let reason = format!(
        "recipient hash {} could not be matched to current members",
        "abcdef0123456789".repeat(8)
    );
    let target = DoctorTarget {
        kind: DoctorTargetKind::Workspace,
        path: Some(workspace),
        sources: Vec::new(),
    };
    let checks = vec![DoctorCheck::issue(
        "artifact.recipient_handle",
        SecretIssue::RecipientHandleConflict {
            store: "default.kvenc".into(),
            kid: "KID".into(),
            artifact_handle: "mallory".into(),
            active_handle: "alice".into(),
        },
        DoctorSubject::Path(subject),
        message,
    )
    .with_reason(reason)];
    let report = DoctorReport::for_test(vec![target], checks, Vec::new(), OverallState::NotReady);

    let output = format_doctor_report(&report, true);

    assert!(output.contains("/workspace/nested-directory/"));
    assert!(output.contains("alice.release.engineering."));
    assert!(output.contains("abcdef0123456789"));
    assert!(output.contains("secrets/long-path-segment"));
}

#[test]
fn test_doctor_text_output_lists_numbered_issues_with_their_actions() {
    let issue = DoctorIssue {
        number: 1,
        kind: DoctorIssueKind::Secrets(SecretIssue::StaleRecipients {
            store: "default.kvenc".into(),
            recipients: Vec::new(),
        }),
        workspace: Some(0),
        actions: vec![DoctorAction::Run {
            argv: vec!["kapsaro".into(), "rewrap".into()],
        }],
        withheld: None,
        checks: Vec::new(),
    };
    let report = DoctorReport::for_test(
        vec![local_state_target()],
        Vec::new(),
        vec![issue],
        OverallState::NotReady,
    );

    let output = format_doctor_report(&report, false);

    let heading = output.find("\nIssues\n").unwrap();
    let issue = output.find("1  MustFix  Secrets(StaleRecipients").unwrap();
    let action = output.find("      Run: kapsaro rewrap\n").unwrap();
    assert!(heading < issue && issue < action, "{output}");
}
