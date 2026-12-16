// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! JSON rendering for the doctor command.
//! Converts the diagnostic report into the serializable shape the CLI prints.

use serde::Serialize;

use crate::cli::common::output::json::print_json_output;
use kapsaro_core::api::doctor::types::{
    CheckOutcome, DoctorArea, DoctorCheck, DoctorFinding, DoctorReason, DoctorReport, OverallState,
    Severity,
};
use kapsaro_core::Result;

#[derive(Serialize)]
struct DoctorReportOutput<'a> {
    status: &'static str,
    exit_code: i32,
    targets: Vec<DoctorTargetOutput<'a>>,
    checks: Vec<DoctorCheckOutput<'a>>,
}

#[derive(Serialize)]
struct DoctorTargetOutput<'a> {
    id: usize,
    kind: &'static str,
    sources: Vec<&'static str>,
    path: Option<&'a str>,
}

#[derive(Serialize)]
struct DoctorCheckOutput<'a> {
    target: Option<usize>,
    id: &'a str,
    area: &'static str,
    result: &'static str,
    severity: Option<&'static str>,
    subject: &'a str,
    message: &'a str,
    reason: Option<&'a str>,
    /// The names a reason was built from, kept apart.
    ///
    /// Entry names come from the filesystem, so one of them may hold whatever
    /// separator a joined line would use. A consumer reads them from here
    /// instead, and `reason` stays empty for such a check so nothing invites
    /// splitting a line that cannot be split back.
    reason_entries: Option<&'a [String]>,
    rule: Option<&'a str>,
}

pub(crate) fn print_doctor_report(report: &DoctorReport) -> Result<()> {
    let output = DoctorReportOutput {
        status: state_name(report.overall_state()),
        exit_code: report.exit_code(),
        targets: report
            .targets()
            .iter()
            .enumerate()
            .map(|(id, target)| DoctorTargetOutput {
                id,
                kind: target.kind.as_str(),
                sources: target
                    .sources
                    .iter()
                    .map(|source| source.as_str())
                    .collect(),
                path: target.path.as_deref(),
            })
            .collect(),
        checks: report
            .checks()
            .iter()
            .map(DoctorCheckOutput::from)
            .collect(),
    };
    print_json_output(&output)
}

impl<'a> From<&'a DoctorCheck> for DoctorCheckOutput<'a> {
    fn from(check: &'a DoctorCheck) -> Self {
        let (reason, reason_entries) = split_reason(check.reason.as_ref());
        Self {
            target: check.target,
            id: check.id,
            area: area_name(check.area),
            result: result_name(&check.outcome),
            severity: check.outcome.severity().map(severity_name),
            subject: check.subject.as_str(),
            message: &check.message,
            reason,
            reason_entries,
            rule: check.rule.as_deref(),
        }
    }
}

/// Route a reason to the field that carries it without losing its boundaries.
fn split_reason(reason: Option<&DoctorReason>) -> (Option<&str>, Option<&[String]>) {
    match reason {
        None => (None, None),
        Some(DoctorReason::Message(message)) => (Some(message.as_str()), None),
        Some(DoctorReason::Names(names)) => (None, Some(names.as_slice())),
    }
}

fn state_name(state: OverallState) -> &'static str {
    match state {
        OverallState::Ready => "ready",
        OverallState::ReadyWithActions(_) => "ready_with_actions",
        OverallState::PartlyReady => "partly_ready",
        OverallState::Waiting => "waiting",
        OverallState::NotReady => "not_ready",
        OverallState::NoWorkspace => "no_workspace",
    }
}

fn result_name(outcome: &CheckOutcome) -> &'static str {
    match outcome {
        CheckOutcome::Ok => "ok",
        CheckOutcome::Finding(DoctorFinding::Issue(_)) => "issue",
        CheckOutcome::Finding(DoctorFinding::Note(_)) => "note",
        CheckOutcome::NotApplicable => "not_applicable",
        CheckOutcome::NotChecked => "not_checked",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::MustFix => "must_fix",
        Severity::ToDo => "to_do",
        Severity::Waiting => "waiting",
    }
}

fn area_name(area: DoctorArea) -> &'static str {
    match area {
        DoctorArea::Key => "key",
        DoctorArea::Members => "members",
        DoctorArea::Secrets => "secrets",
        DoctorArea::Device => "device",
        DoctorArea::Workspace => "workspace",
    }
}
