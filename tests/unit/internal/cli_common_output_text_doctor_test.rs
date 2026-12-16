// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::cli::common::output::text::doctor::format_doctor_report;
use kapsaro_core::api::doctor::types::{
    DeviceIssue, DoctorArea, DoctorCheck, DoctorNoteKind, DoctorReport, DoctorSubject,
    DoctorTarget, DoctorTargetKind, SecretIssue,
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
    let mut report = DoctorReport::new(vec![local_state_target()], 1);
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
    report.extend([finding]);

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
    let mut report = DoctorReport::new(vec![local_state_target()], 1);
    report.extend([
        DoctorCheck::issue(
            "artifact.signature",
            SecretIssue::StoreDamaged {
                store: "default.kvenc".into(),
            },
            DoctorSubject::Path("secrets/default.kvenc".into()),
            "Artifact signature verification failed",
        ),
        DoctorCheck::note(
            "github.verify",
            DoctorNoteKind::GithubUnbound {
                member: "alice".into(),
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
    ]);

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
    let mut report = DoctorReport::new(
        vec![DoctorTarget {
            kind: DoctorTargetKind::Workspace,
            path: Some(workspace),
            sources: Vec::new(),
        }],
        1,
    );
    report.extend([DoctorCheck::issue(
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
    .with_reason(reason)]);

    let output = format_doctor_report(&report, true);

    assert!(output.contains("/workspace/nested-directory/"));
    assert!(output.contains("alice.release.engineering."));
    assert!(output.contains("abcdef0123456789"));
    assert!(output.contains("secrets/long-path-segment"));
}
