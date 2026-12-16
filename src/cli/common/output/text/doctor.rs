// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Text renderer for doctor reports.

use console::Style;

use crate::cli::common::output::text::layout;
use kapsaro_core::api::doctor::types::{
    CheckOutcome, DoctorAction, DoctorCheck, DoctorFinding, DoctorIssue, DoctorReport,
    OverallState, Severity,
};

pub(crate) fn format_doctor_report(report: &DoctorReport, verbose: bool) -> String {
    let mut out = format!("Status: {}\n", format_state(report.overall_state()));
    push_targets(&mut out, report);
    push_issues(&mut out, report);
    push_notes(&mut out, report);
    push_findings(&mut out, report, verbose);
    out
}

fn push_issues(out: &mut String, report: &DoctorReport) {
    if report.issues().is_empty() {
        return;
    }
    out.push_str("\nIssues\n");
    for issue in report.issues() {
        push_issue(out, issue);
    }
}

fn push_issue(out: &mut String, issue: &DoctorIssue) {
    let prefix = format!("{}  {:?}  ", issue.number, issue.severity());
    push_value(out, &prefix, &format!("{:?}", issue.kind));
    for action in &issue.actions {
        push_value(out, "      ", &format_action(action));
    }
    if let Some(withheld) = issue.withheld {
        push_value(out, "      Withheld: ", &format!("{withheld:?}"));
    }
}

fn format_action(action: &DoctorAction) -> String {
    match action {
        DoctorAction::Run { argv } => format!("Run: {}", argv.join(" ")),
        DoctorAction::Ask { member, argv } => format!("Ask {member}: {}", argv.join(" ")),
        DoctorAction::Verify { value } => {
            format!("Verify: {} {}", value.member_handle, value.fingerprint)
        }
        DoctorAction::Share { value } => format!("Share: {}", value.fingerprint),
        DoctorAction::Find { argv } => format!("Find: {}", argv.join(" ")),
    }
}

fn push_notes(out: &mut String, report: &DoctorReport) {
    if report.notes().is_empty() {
        return;
    }
    out.push_str("\nNotes\n");
    for note in report.notes() {
        push_value(out, "NOTE  ", &format!("{:?}", note.kind));
    }
}

fn push_findings(out: &mut String, report: &DoctorReport, verbose: bool) {
    out.push_str("\nFindings\n");
    let findings = report
        .checks()
        .iter()
        .filter(|check| finding_label(&check.outcome).is_some())
        .collect::<Vec<_>>();
    if findings.is_empty() {
        out.push_str("No findings.\n");
        return;
    }
    for (target, descriptor) in report.targets().iter().enumerate() {
        let group: Vec<_> = findings
            .iter()
            .filter(|check| check.target == Some(target))
            .collect();
        if group.is_empty() {
            continue;
        }
        push_value(out, "\n", descriptor.kind.as_str());
        for check in group {
            push_finding(out, check, verbose);
        }
    }
    for check in findings.iter().filter(|check| check.target.is_none()) {
        push_finding(out, check, verbose);
    }
}

fn push_finding(out: &mut String, check: &DoctorCheck, verbose: bool) {
    let Some(label) = finding_label(&check.outcome) else {
        return;
    };
    let prefix = format!("{label}  ");
    push_value(out, &prefix, &check.message);
    if verbose {
        push_value(out, "      Check: ", check.id);
        if let Some(rule) = check.rule.as_deref() {
            push_value(out, "      Rule: ", rule);
        }
    }
    push_value(out, "      Target: ", check.subject.as_str());
    if let Some(reason) = check.reason_line() {
        push_value(out, "      Reason: ", &reason);
    }
    out.push('\n');
}

fn push_targets(out: &mut String, report: &DoctorReport) {
    for target in report.targets() {
        let sources = target
            .sources
            .iter()
            .map(|source| source.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        push_value(
            out,
            &format!("{}: ", target.kind.as_str()),
            target.path.as_deref().unwrap_or("(unresolved)"),
        );
        if !sources.is_empty() {
            push_value(out, "  Sources: ", &sources);
        }
    }
}

fn push_value(out: &mut String, prefix: &str, value: &str) {
    for line in layout::format_value_lines(prefix, value) {
        out.push_str(&line);
        out.push('\n');
    }
}

fn format_state(state: OverallState) -> String {
    match state {
        OverallState::Ready => "Ready".to_string(),
        OverallState::ReadyWithActions(count) => format!("Ready \u{b7} {count} to do"),
        OverallState::PartlyReady => "Partly ready".to_string(),
        OverallState::Waiting => "Waiting for approval".to_string(),
        OverallState::NotReady => "Not ready".to_string(),
        OverallState::NoWorkspace => "No workspace".to_string(),
    }
}

/// The colored label a finding is listed under, or none for a check that
/// found nothing to report.
fn finding_label(outcome: &CheckOutcome) -> Option<String> {
    let (label, style) = match outcome {
        CheckOutcome::Finding(DoctorFinding::Issue(kind)) => match kind.severity() {
            Severity::MustFix => ("MUST FIX", Style::new().red()),
            Severity::ToDo => ("TO DO", Style::new().yellow()),
            Severity::Waiting => ("WAITING", Style::new().dim()),
        },
        CheckOutcome::Finding(DoctorFinding::Note(_)) => ("NOTE", Style::new().dim()),
        CheckOutcome::NotChecked => ("NOT CHECKED", Style::new().dim()),
        CheckOutcome::Ok | CheckOutcome::NotApplicable => return None,
    };
    Some(style.for_stdout().apply_to(label).to_string())
}

#[cfg(test)]
#[path = "../../../../../tests/unit/internal/cli_common_output_text_doctor_test.rs"]
mod cli_common_output_text_doctor_test;
