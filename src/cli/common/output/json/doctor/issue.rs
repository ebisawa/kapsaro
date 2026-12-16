// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The numbered issues and the notes of a doctor JSON report, with their actions and subjects.
//! Commands stay argv arrays, so a consumer can run one without handing it to a shell.

use serde::Serialize;

use super::code::{derive_issue_code, derive_note_code};
use super::subject::{build_issue_subjects, build_note_subjects, SubjectContext, SubjectOutput};
use super::wording::{format_issue_text, format_note_message};
use super::{area_name, severity_name};
use kapsaro_core::api::doctor::types::{
    ActionWithheld, DoctorAction, DoctorFingerprint, DoctorIssue, DoctorNote, DoctorReason,
    DoctorReport,
};

#[derive(Serialize)]
pub(super) struct IssueOutput<'a> {
    number: usize,
    severity: &'static str,
    code: &'static str,
    area: &'static str,
    workspace: Option<usize>,
    title: String,
    explanation: String,
    /// The cause in one line, taken from the checks the issue came from.
    detail: Option<&'a str>,
    actions: Vec<ActionOutput<'a>>,
    /// Why a command the issue would carry was left out rather than shown in part.
    withheld: Option<&'static str>,
    subjects: Vec<SubjectOutput<'a>>,
    checks: Vec<&'static str>,
}

#[derive(Serialize)]
pub(super) struct NoteOutput<'a> {
    code: &'static str,
    area: &'static str,
    workspace: Option<usize>,
    message: String,
    subjects: Vec<SubjectOutput<'a>>,
}

#[derive(Serialize)]
struct ActionOutput<'a> {
    kind: &'static str,
    /// "self", or the handle of the member asked to act.
    by: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<FingerprintOutput<'a>>,
}

#[derive(Serialize)]
struct FingerprintOutput<'a> {
    member_handle: &'a str,
    fingerprint: &'a str,
}

const READER: &str = "self";

pub(super) fn build_issues(report: &DoctorReport) -> Vec<IssueOutput<'_>> {
    let reader = report.key().member_handle.as_deref();
    report
        .issues()
        .iter()
        .map(|issue| {
            let text = format_issue_text(&issue.kind, reader);
            let context = SubjectContext::new(report, issue.workspace);
            IssueOutput {
                number: issue.number,
                severity: severity_name(issue.severity()),
                code: derive_issue_code(&issue.kind),
                area: area_name(issue.area()),
                workspace: issue.workspace,
                title: text.title,
                explanation: text.explanation,
                detail: extract_detail(report, issue),
                actions: issue.actions.iter().map(build_action).collect(),
                withheld: issue.withheld.map(withheld_name),
                subjects: build_issue_subjects(&issue.kind, &context),
                checks: collect_check_ids(report, &issue.checks),
            }
        })
        .collect()
}

pub(super) fn build_notes(report: &DoctorReport) -> Vec<NoteOutput<'_>> {
    let reader = report.key().member_handle.as_deref();
    report
        .notes()
        .iter()
        .map(|note: &DoctorNote| NoteOutput {
            code: derive_note_code(&note.kind),
            area: area_name(note.area()),
            workspace: note.workspace,
            message: format_note_message(&note.kind, reader),
            subjects: build_note_subjects(&note.kind, &SubjectContext::new(report, note.workspace)),
        })
        .collect()
}

fn build_action(action: &DoctorAction) -> ActionOutput<'_> {
    let (kind, by, argv, value) = match action {
        DoctorAction::Run { argv } => ("run", READER, Some(argv), None),
        DoctorAction::Ask { member, argv } => ("ask", member.as_str(), Some(argv), None),
        DoctorAction::Verify { value } => ("verify", READER, None, Some(value)),
        DoctorAction::Share { value } => ("share", READER, None, Some(value)),
        DoctorAction::Find { argv } => ("find", READER, Some(argv), None),
    };
    ActionOutput {
        kind,
        by,
        argv: argv.map(Vec::as_slice),
        value: value.map(|value: &DoctorFingerprint| FingerprintOutput {
            member_handle: &value.member_handle,
            fingerprint: &value.fingerprint,
        }),
    }
}

fn withheld_name(reason: ActionWithheld) -> &'static str {
    match reason {
        ActionWithheld::UndisplayableCharacters => "undisplayable_characters",
        ActionWithheld::UndecodableName => "undecodable_name",
    }
}

/// The first single-line reason among the issue's checks. A reason made of
/// entry names is left to those checks' `reason_entries`, since joining the
/// names would lose where one ends.
fn extract_detail<'a>(report: &'a DoctorReport, issue: &DoctorIssue) -> Option<&'a str> {
    issue
        .checks
        .iter()
        .filter_map(|index| report.checks().get(*index)?.reason.as_ref())
        .find_map(|reason| match reason {
            DoctorReason::Message(message) => Some(message.as_str()),
            DoctorReason::Names(_) => None,
        })
}

fn collect_check_ids(report: &DoctorReport, indexes: &[usize]) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = Vec::new();
    for check in indexes
        .iter()
        .filter_map(|index| report.checks().get(*index))
    {
        if !ids.contains(&check.id) {
            ids.push(check.id);
        }
    }
    ids
}
