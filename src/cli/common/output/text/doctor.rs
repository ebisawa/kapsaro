// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Text renderer for doctor reports.

use console::Style;

use crate::cli::common::output::text::layout;
use kapsaro_core::api::doctor::types::{DoctorCheck, DoctorReport, DoctorStatus};

pub(crate) fn format_doctor_report(report: &DoctorReport, verbose: bool) -> String {
    let mut out = format!("Status: {}\n", report.overall_status().as_str());
    push_targets(&mut out, report);
    push_findings(&mut out, report, verbose);
    out
}

fn push_findings(out: &mut String, report: &DoctorReport, verbose: bool) {
    out.push_str("\nFindings\n");
    let findings = report.finding_checks().collect::<Vec<_>>();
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
    let prefix = format!("{}  ", color_status(check.status));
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
    if let Some(next) = check.next_action.as_deref() {
        push_value(out, "      Next: ", next);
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

fn color_status(status: DoctorStatus) -> String {
    let label = status.as_str();
    match status {
        DoctorStatus::Ok => Style::new()
            .green()
            .for_stdout()
            .apply_to(label)
            .to_string(),
        DoctorStatus::Warn => Style::new()
            .yellow()
            .for_stdout()
            .apply_to(label)
            .to_string(),
        DoctorStatus::Fail => Style::new().red().for_stdout().apply_to(label).to_string(),
        DoctorStatus::Skip => Style::new().dim().for_stdout().apply_to(label).to_string(),
    }
}

#[cfg(test)]
#[path = "../../../../../tests/unit/internal/cli_common_output_text_doctor_test.rs"]
mod cli_common_output_text_doctor_test;
