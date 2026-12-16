// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The individual checks of a doctor JSON report, each linked to the issue it produced.
//! A check's result says what the reader was shown, so a finding read as a note is a note here.

use serde::Serialize;

use super::area_name;
use super::subject::{build_check_subject, SubjectContext, SubjectOutput};
use kapsaro_core::api::doctor::types::{
    CheckOutcome, DoctorCheck, DoctorFinding, DoctorReason, DoctorReport, DoctorTargetKind,
};

#[derive(Serialize)]
pub(super) struct CheckOutput<'a> {
    id: &'static str,
    area: &'static str,
    workspace: Option<usize>,
    subject: Option<SubjectOutput<'a>>,
    result: &'static str,
    issue: Option<usize>,
    /// The warning or error code attached to the check.
    code: Option<&'a str>,
    message: &'a str,
    reason: Option<&'a str>,
    /// The names a reason was built from, kept apart.
    ///
    /// Entry names come from the filesystem, so one of them may hold whatever
    /// separator a joined line would use. A consumer reads them from here
    /// instead, and `reason` stays empty for such a check so nothing invites
    /// splitting a line that cannot be split back.
    reason_entries: Option<&'a [String]>,
}

/// How the reader was shown what one check found.
#[derive(Clone, Copy)]
enum Shown {
    Issue(usize),
    Note,
}

pub(super) fn build_checks(report: &DoctorReport) -> Vec<CheckOutput<'_>> {
    let shown = collect_shown(report);
    (report.checks().iter().zip(shown))
        .map(|(check, shown)| {
            let (reason, reason_entries) = split_reason(check.reason.as_ref());
            let workspace = find_workspace(report, check);
            let context = SubjectContext::new(report, workspace);
            CheckOutput {
                id: check.id,
                area: area_name(check.area),
                workspace,
                subject: build_check_subject(&check.subject, &context),
                result: derive_result(check, shown),
                issue: match shown {
                    Some(Shown::Issue(number)) => Some(number),
                    Some(Shown::Note) | None => None,
                },
                code: check.rule.as_deref(),
                message: &check.message,
                reason,
                reason_entries,
            }
        })
        .collect()
}

/// For each check, the issue or note the assembly made of it.
fn collect_shown(report: &DoctorReport) -> Vec<Option<Shown>> {
    let mut shown = vec![None; report.checks().len()];
    for note in report.notes() {
        for index in &note.checks {
            shown[*index] = Some(Shown::Note);
        }
    }
    for issue in report.issues() {
        for index in &issue.checks {
            shown[*index] = Some(Shown::Issue(issue.number));
        }
    }
    shown
}

fn derive_result(check: &DoctorCheck, shown: Option<Shown>) -> &'static str {
    match (shown, &check.outcome) {
        (Some(Shown::Issue(_)), _) => "issue",
        (Some(Shown::Note), _) => "note",
        (None, CheckOutcome::Ok) => "ok",
        (None, CheckOutcome::NotApplicable) => "not_applicable",
        (None, CheckOutcome::NotChecked) => "not_checked",
        // A finding the reader's standing left without an issue is still
        // worth knowing, and has no issue to point at.
        (None, CheckOutcome::Finding(DoctorFinding::Issue(_) | DoctorFinding::Note(_))) => "note",
    }
}

/// The workspace a check is filed under; local state checks have none.
fn find_workspace(report: &DoctorReport, check: &DoctorCheck) -> Option<usize> {
    let target = check.target?;
    let kind = report.targets().get(target)?.kind;
    (kind != DoctorTargetKind::LocalState).then_some(target)
}

/// Route a reason to the field that carries it without losing its boundaries.
fn split_reason(reason: Option<&DoctorReason>) -> (Option<&str>, Option<&[String]>) {
    match reason {
        None => (None, None),
        Some(DoctorReason::Message(message)) => (Some(message.as_str()), None),
        Some(DoctorReason::Names(names)) => (None, Some(names.as_slice())),
    }
}
