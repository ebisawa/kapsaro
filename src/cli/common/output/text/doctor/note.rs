// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The notes of the doctor text output: things worth knowing that ask nothing of the reader.
//! Each note is a short label and one or two lines; a note every workspace shares is said once.

use kapsaro_core::api::doctor::types::{CheckOutcome, DoctorNote, DoctorNoteKind};

use super::context::TextContext;
use super::style::Mark;
use super::wording::{build_bare_wording, format_name_list};
use crate::cli::common::output::text::layout::escape_field;

const LABEL_WIDTH: usize = 6;
/// Where a note's text continues on its next line.
const TEXT_INDENT: &str = "            ";
const STRICT_OFF: &str = "KAPSARO_STRICT_KEY_CHECKING=no lets this key read stores\n\
                          that name keys this runner hasn't approved.";
const TRUST_UNPROVEN: &str = "doctor can't tell whether this runner is trusted.\n\
                              Expose the key only to protected branches.";

struct NoteText {
    label: &'static str,
    text: String,
    workspace: Option<usize>,
}

/// The report's notes, then every check that could not run: a result nobody
/// confirmed is worth knowing, and is never shown as a pass.
pub(super) fn format_note_block(context: &TextContext<'_>) -> Option<Vec<String>> {
    let reported = context
        .view
        .notes
        .iter()
        .map(|note| build_note_text(context, note));
    let mut notes: Vec<NoteText> = Vec::new();
    for text in reported.chain(collect_unchecked_notes(context)) {
        match notes
            .iter_mut()
            .find(|seen| seen.label == text.label && seen.text == text.text)
        {
            // Said for another workspace already: it holds for both.
            Some(seen) if seen.workspace != text.workspace => seen.workspace = None,
            Some(_) => {}
            None => notes.push(text),
        }
    }
    let lines: Vec<String> = notes
        .iter()
        .flat_map(|note| format_note(context, note))
        .collect();
    (!lines.is_empty()).then_some(lines)
}

fn format_note(context: &TextContext<'_>, note: &NoteText) -> Vec<String> {
    let palette = context.palette;
    let label = palette.dim(&format!("{:<LABEL_WIDTH$}", note.label));
    let mut lines = note.text.lines();
    let first = lines.next().unwrap_or_default();
    let mut head = format!("  {} {label}  {first}", palette.mark(Mark::Note));
    if let Some(workspace) = note.workspace.filter(|_| context.has_several_workspaces()) {
        let tag = palette.dim(&context.format_workspace_name(workspace));
        head.push_str(&format!("   {tag}"));
    }
    let rest = lines.map(|line| format!("{TEXT_INDENT}{line}"));
    [head].into_iter().chain(rest).collect()
}

fn collect_unchecked_notes<'a>(
    context: &'a TextContext<'a>,
) -> impl Iterator<Item = NoteText> + 'a {
    let local = context.local_target();
    let checks = context.view.checks.iter();
    let unchecked = checks.filter(|check| check.outcome == CheckOutcome::NotChecked);
    unchecked.map(move |check| {
        let mut text = escape_field(&check.message);
        if let Some(reason) = check.reason_line() {
            text.push('\n');
            text.push_str(&escape_field(&reason));
        }
        NoteText {
            label: "Check",
            text,
            workspace: check.target.filter(|target| Some(*target) != local),
        }
    })
}

fn build_note_text(context: &TextContext<'_>, note: &DoctorNote) -> NoteText {
    let (label, text) = match &note.kind {
        DoctorNoteKind::GithubUnbound { members } => {
            ("GitHub", format_github_note(context, note, members))
        }
        DoctorNoteKind::GitlessWorkspace { path } => (
            "Git",
            format!(
                "{} is not in a Git repository.",
                context.paths.format_text(path, true)
            ),
        ),
        DoctorNoteKind::AncestorOwner { path, owner } => (
            "Owner",
            format!(
                "{} belongs to another account (uid {owner}).",
                context.paths.format_text(path, false)
            ),
        ),
        DoctorNoteKind::StrictKeyCheckingOff => ("Strict", STRICT_OFF.to_string()),
        DoctorNoteKind::CiTrustUnproven => ("Trust", TRUST_UNPROVEN.to_string()),
        DoctorNoteKind::ForOtherMembers { issue } => {
            let title = build_bare_wording(context, issue, note.workspace).title;
            (
                "Others",
                format!("{title}.\nA member has to fix this; this key can't."),
            )
        }
    };
    NoteText {
        label,
        text,
        workspace: note.workspace,
    }
}

/// Unbound keys, named only when some of the members do have a binding.
fn format_github_note(context: &TextContext<'_>, note: &DoctorNote, members: &[String]) -> String {
    let roster = note
        .workspace
        .and_then(|workspace| context.summary(workspace))
        .map(|summary| &summary.members);
    let everyone = roster.is_none_or(|roster| {
        (roster.active.iter().chain(&roster.incoming))
            .all(|member| members.contains(&member.key.member_handle))
    });
    if everyone {
        return "Keys are not bound to GitHub accounts. Compare SSH\n\
                fingerprints in person before you approve a new member."
            .to_string();
    }
    let names: Vec<String> = members.iter().map(|member| escape_field(member)).collect();
    format!(
        "Keys of {} are not bound to GitHub accounts.\n\
         Compare SSH fingerprints in person before you approve them.",
        format_name_list(&names)
    )
}
