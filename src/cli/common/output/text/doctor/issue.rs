// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The issue blocks of the doctor text output: Must fix, To do and Next.
//! Each issue is a numbered title, an explanation, and labelled lines for what to run, ask, verify, share or find.

use kapsaro_core::api::doctor::types::{
    ActionWithheld, DoctorAction, DoctorFingerprint, DoctorIssue, DoctorIssueKind, DoctorReason,
    MemberIssue, SecretIssue, Severity,
};

use super::context::TextContext;
use super::shell::format_shell_command;
use super::style::Mark;
use super::wording::{build_issue_wording, find_asked_member, format_store_stem, IssueWording};
use crate::cli::common::output::text::layout::escape_field;

const BODY_INDENT: &str = "     ";
const LABEL_WIDTH: usize = 8;
/// Where a labelled value continues on its next line.
const VALUE_INDENT: &str = "             ";

const GROUPS: [(Severity, &str); 3] = [
    (Severity::MustFix, "Must fix"),
    (Severity::ToDo, "To do"),
    (Severity::Waiting, "Next"),
];

pub(super) fn format_issue_blocks(context: &TextContext<'_>) -> Vec<Vec<String>> {
    GROUPS
        .iter()
        .filter_map(|(severity, heading)| {
            let issues = context.issues().iter();
            let group: Vec<&DoctorIssue> = issues
                .filter(|issue| issue.severity() == *severity)
                .collect();
            (!group.is_empty()).then(|| format_issue_block(context, *severity, heading, &group))
        })
        .collect()
}

fn format_issue_block(
    context: &TextContext<'_>,
    severity: Severity,
    heading: &str,
    issues: &[&DoctorIssue],
) -> Vec<String> {
    let mark = Mark::from_severity(severity);
    let mut lines = vec![format!(
        "  {}",
        context.palette.heading(mark, heading, false)
    )];
    for issue in issues {
        lines.extend(format_issue(context, issue));
    }
    lines
}

fn format_issue(context: &TextContext<'_>, issue: &DoctorIssue) -> Vec<String> {
    let wording = build_issue_wording(context, issue);
    let mut lines = vec![format_title(context, issue, &wording)];
    for line in wording.explanation.iter().flat_map(|text| text.lines()) {
        lines.push(format!("{BODY_INDENT}{line}"));
    }
    if let Some(detail) = format_detail(issue) {
        lines.push(format_labelled(context, "Detail", &detail));
    }
    let mut withheld = issue.withheld;
    for action in &issue.actions {
        match format_action(context, issue, action) {
            Ok(action_lines) => lines.extend(action_lines),
            Err(reason) => withheld = Some(reason),
        }
    }
    if let Some(reason) = withheld {
        lines.push(format_labelled(context, "Detail", format_withheld(reason)));
    }
    lines
}

/// The numbered title, with the workspace it is about when several are shown.
fn format_title(context: &TextContext<'_>, issue: &DoctorIssue, wording: &IssueWording) -> String {
    let palette = context.palette;
    let title = palette.bold(&format!("{:<2} {}", issue.number, wording.title));
    match issue.workspace.filter(|_| context.has_several_workspaces()) {
        Some(workspace) => {
            let tag = palette.dim(&context.format_workspace_name(workspace));
            format!("  {title}   {tag}")
        }
        None => format!("  {title}"),
    }
}

/// The issue's cause on one line. The stores keys still to approve hold up
/// are named the way the area rows name them.
fn format_detail(issue: &DoctorIssue) -> Option<String> {
    let detail = issue.detail.as_ref()?;
    match (&issue.kind, detail) {
        (
            DoctorIssueKind::Members(MemberIssue::ApprovalRequired { .. }),
            DoctorReason::Names(stores),
        ) => {
            let stems: Vec<String> = stores
                .iter()
                .map(|store| format_store_stem(store))
                .collect();
            Some(format!("stores that need it: {}", stems.join(", ")))
        }
        _ => Some(escape_field(&detail.as_line())),
    }
}

/// Why a command is not shown, in place of the command.
pub(super) fn format_withheld(reason: ActionWithheld) -> &'static str {
    match reason {
        ActionWithheld::UndisplayableCharacters => {
            "Command not shown: a name holds characters that can't be displayed"
        }
        ActionWithheld::UndecodableName => "Command not shown: a path in it is not valid UTF-8",
    }
}

fn format_labelled(context: &TextContext<'_>, label: &str, value: &str) -> String {
    let label = context.palette.dim(&format!("{label:<LABEL_WIDTH$}"));
    format!("{BODY_INDENT}{label}{value}")
}

/// The lines of one action, or why its command cannot be shown.
fn format_action(
    context: &TextContext<'_>,
    issue: &DoctorIssue,
    action: &DoctorAction,
) -> Result<Vec<String>, ActionWithheld> {
    let palette = context.palette;
    let home = context.options.home_dir.as_deref();
    let command =
        |argv: &[String]| format_shell_command(argv, home).map(|line| palette.command(&line));
    let lines = match action {
        DoctorAction::Run { argv } => vec![format_labelled(context, "Run", &command(argv)?)],
        DoctorAction::Ask { member, argv } => {
            let request = format!("{} to run {}", escape_field(member), command(argv)?);
            vec![format_labelled(context, "Ask", &request)]
        }
        DoctorAction::Verify { value } => {
            let member = escape_field(&value.member_handle);
            let prompt = format!("{member}'s SSH fingerprint, in person or by call:");
            format_fingerprint(context, "Verify", &prompt, value)
        }
        DoctorAction::Share { value } => {
            let asked = find_asked_member(&issue.actions);
            let asked = asked.unwrap_or_else(|| "an active member".to_string());
            let prompt = format!("your SSH fingerprint so {asked} can verify it:");
            format_fingerprint(context, "Share", &prompt, value)
        }
        DoctorAction::Find { argv } => {
            let find = format_labelled(context, "Find", &command(argv)?);
            [find]
                .into_iter()
                .chain(format_find_followup(issue))
                .collect()
        }
    };
    Ok(lines)
}

/// What to do with what a Find command turns up, when the command alone does
/// not say.
fn format_find_followup(issue: &DoctorIssue) -> Option<String> {
    let damaged = matches!(
        issue.kind,
        DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. })
    );
    damaged.then(|| format!("{VALUE_INDENT}then restore the last version you trust"))
}

fn format_fingerprint(
    context: &TextContext<'_>,
    label: &str,
    prompt: &str,
    value: &DoctorFingerprint,
) -> Vec<String> {
    vec![
        format_labelled(context, label, prompt),
        format!("{VALUE_INDENT}{}", escape_field(&value.fingerprint)),
    ]
}
