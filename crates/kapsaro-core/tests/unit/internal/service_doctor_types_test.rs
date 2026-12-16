// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::{DoctorCategory, DoctorCheck, DoctorReport, DoctorStatus, DoctorSubject};

fn check(status: DoctorStatus, category: DoctorCategory, subject: DoctorSubject) -> DoctorCheck {
    DoctorCheck::new("test.check", category, status, subject, "message")
}

#[test]
fn test_doctor_report_overall_status_prefers_fail() {
    let mut report = DoctorReport::new(Vec::new());
    report.extend([
        check(
            DoctorStatus::Warn,
            DoctorCategory::Workspace,
            DoctorSubject::General("warn".to_string()),
        ),
        check(
            DoctorStatus::Fail,
            DoctorCategory::Artifacts,
            DoctorSubject::General("fail".to_string()),
        ),
    ]);

    assert_eq!(report.overall_status(), DoctorStatus::Fail);
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn test_doctor_report_overall_status_all_skip() {
    let mut report = DoctorReport::new(Vec::new());
    report.extend([check(
        DoctorStatus::Skip,
        DoctorCategory::CiReadiness,
        DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".to_string()),
    )]);

    assert_eq!(report.overall_status(), DoctorStatus::Skip);
    assert_eq!(report.exit_code(), 0);
}
