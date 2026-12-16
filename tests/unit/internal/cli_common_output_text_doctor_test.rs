// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::cli::common::output::text::doctor::format_doctor_report;
use kapsaro_core::api::doctor::types::{
    DoctorCategory, DoctorCheck, DoctorReport, DoctorStatus, DoctorSubject, DoctorTarget,
    DoctorTargetKind,
};

#[test]
fn test_doctor_text_output_lists_findings_after_status_and_targets() {
    let mut report = DoctorReport::new(vec![DoctorTarget {
        kind: DoctorTargetKind::LocalState,
        path: Some("/home/alice/.kapsaro".into()),
        sources: Vec::new(),
    }]);
    let mut finding = DoctorCheck::new(
        "trust_store.present",
        DoctorCategory::LocalTrustStore,
        DoctorStatus::Warn,
        DoctorSubject::Path("trust/alice@example.com.json".into()),
        "Local trust store is missing",
    )
    .with_reason("approval cache is not available")
    .with_next_action("run kapsaro member verify --approve");
    finding.target = Some(0);
    report.extend([finding]);

    let output = format_doctor_report(&report, false);

    let status = output.find("Status: WARN\n").unwrap();
    let target = output.find("local_state: /home/alice/.kapsaro\n").unwrap();
    let findings = output.find("\nFindings\n").unwrap();
    let message = output.find("Local trust store is missing").unwrap();
    assert!(status < target);
    assert!(target < findings);
    assert!(findings < message);
    assert!(output.contains("      Reason: approval cache is not available\n"));
    assert!(output.contains("      Next: run kapsaro member verify --approve\n"));
}

#[test]
fn test_doctor_report_exit_code_fails_only_on_fail() {
    let mut report = DoctorReport::new(Vec::new());
    report.extend([DoctorCheck::new(
        "members.incoming.pending",
        DoctorCategory::MembersIncoming,
        DoctorStatus::Warn,
        DoctorSubject::Path("members/incoming/bob@example.com.json".into()),
        "Incoming member is pending",
    )]);
    assert_eq!(report.exit_code(), 0);

    report.extend([DoctorCheck::new(
        "artifact.signature",
        DoctorCategory::Artifacts,
        DoctorStatus::Fail,
        DoctorSubject::Path("secrets/default.kvenc".into()),
        "Artifact signature verification failed",
    )]);
    assert_eq!(report.exit_code(), 1);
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
    let next_action = format!("run kapsaro rewrap --target {subject}");
    let mut report = DoctorReport::new(vec![DoctorTarget {
        kind: DoctorTargetKind::Workspace,
        path: Some(workspace),
        sources: Vec::new(),
    }]);
    report.extend([DoctorCheck::new(
        "artifact.recipient_handle",
        DoctorCategory::Artifacts,
        DoctorStatus::Fail,
        DoctorSubject::Path(subject),
        message,
    )
    .with_reason(reason)
    .with_next_action(next_action)]);

    let output = format_doctor_report(&report, true);

    assert!(output.contains("/workspace/nested-directory/"));
    assert!(output.contains("alice.release.engineering."));
    assert!(output.contains("abcdef0123456789"));
    assert!(output.contains("run kapsaro rewrap --target secrets/"));
}
