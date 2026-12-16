// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The English the doctor text output says about each issue kind.
//! The report carries kinds and values only; every title, explanation and row phrase is worded here.

mod key;
mod local;
mod member;
mod secret;

use kapsaro_core::api::doctor::types::{
    DoctorAction, DoctorIssue, DoctorIssueKind, DoctorMemberKey, ReaderRole,
};

use super::context::TextContext;
use crate::cli::common::output::text::layout::escape_field;

/// What the output says about one issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IssueWording {
    pub(super) title: String,
    /// One or two lines on what the issue keeps from working.
    pub(super) explanation: Option<String>,
    /// What the area row says about the issue; none when the row's own
    /// summary already says it.
    pub(super) phrase: Option<String>,
    /// Whether the reason the checks recorded adds to the title.
    pub(super) shows_reason: bool,
}

impl IssueWording {
    fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            explanation: None,
            phrase: None,
            shows_reason: false,
        }
    }

    fn explain(mut self, explanation: impl Into<String>) -> Self {
        self.explanation = Some(explanation.into());
        self
    }

    fn phrase(mut self, phrase: impl Into<String>) -> Self {
        self.phrase = Some(phrase.into());
        self
    }

    fn with_reason(mut self) -> Self {
        self.shows_reason = true;
        self
    }
}

/// Wording that names no value from the report, kept as data in the tables
/// of each area.
#[derive(Debug, Clone, Copy)]
struct FixedWording {
    title: &'static str,
    explanation: Option<&'static str>,
    phrase: Option<&'static str>,
    shows_reason: bool,
}

impl FixedWording {
    const fn new(title: &'static str) -> Self {
        Self {
            title,
            explanation: None,
            phrase: None,
            shows_reason: false,
        }
    }

    const fn explain(self, explanation: &'static str) -> Self {
        Self {
            explanation: Some(explanation),
            ..self
        }
    }

    const fn phrase(self, phrase: &'static str) -> Self {
        Self {
            phrase: Some(phrase),
            ..self
        }
    }

    const fn with_reason(self) -> Self {
        Self {
            shows_reason: true,
            ..self
        }
    }

    fn build(self) -> IssueWording {
        IssueWording {
            title: self.title.to_string(),
            explanation: self.explanation.map(ToString::to_string),
            phrase: self.phrase.map(ToString::to_string),
            shows_reason: self.shows_reason,
        }
    }
}

/// What the wording of one issue depends on besides its kind.
struct WordingContext<'a> {
    text: &'a TextContext<'a>,
    /// The workspace the issue is about; none for local state.
    workspace: Option<usize>,
    actions: &'a [DoctorAction],
}

impl WordingContext<'_> {
    /// A name someone else chose, safe to put in front of a terminal.
    fn name(&self, value: &str) -> String {
        escape_field(value)
    }

    /// A store as the reader finds it in the workspace.
    fn store(&self, store: &str) -> String {
        format!("secrets/{}", self.name(store))
    }

    /// A store as an area row names it, without the extension kv stores share.
    fn store_stem(&self, store: &str) -> String {
        let stem = store.strip_suffix(".kvenc").filter(|stem| !stem.is_empty());
        self.name(stem.unwrap_or(store))
    }

    /// A path the report holds as text, shortened for the place it lies in.
    fn path(&self, path: &str) -> String {
        let in_workspace = self
            .workspace
            .is_some_and(|workspace| !self.text.is_global(workspace));
        self.text.paths.format_text(path, in_workspace)
    }

    fn role(&self) -> Option<ReaderRole> {
        self.text.role(self.workspace)
    }

    /// Whether a member key is the one the reader reads with.
    fn is_reader(&self, member: &DoctorMemberKey) -> bool {
        self.text.reader_kid() == Some(member.kid.as_str())
    }

    /// Whether the reader is a CI runner, for whom "you" is the key itself.
    fn reads_with_env_key(&self) -> bool {
        self.role() == Some(ReaderRole::Ci)
    }

    fn asked_member(&self) -> Option<String> {
        find_asked_member(self.actions)
    }

    fn offers_run(&self) -> bool {
        (self.actions.iter()).any(|action| matches!(action, DoctorAction::Run { .. }))
    }
}

/// What the output says about one issue, worded for the reader's standing in
/// its workspace and for the actions it offers.
pub(super) fn build_issue_wording(context: &TextContext<'_>, issue: &DoctorIssue) -> IssueWording {
    let words = WordingContext {
        text: context,
        workspace: issue.workspace,
        actions: &issue.actions,
    };
    build_kind_wording(&issue.kind, &words)
}

/// What the output says about an issue kind no action comes with, such as one
/// only other members can act on.
pub(super) fn build_bare_wording(
    context: &TextContext<'_>,
    kind: &DoctorIssueKind,
    workspace: Option<usize>,
) -> IssueWording {
    let words = WordingContext {
        text: context,
        workspace,
        actions: &[],
    };
    build_kind_wording(kind, &words)
}

fn build_kind_wording(kind: &DoctorIssueKind, context: &WordingContext<'_>) -> IssueWording {
    match kind {
        DoctorIssueKind::Key(issue) => key::build_key_wording(issue, context),
        DoctorIssueKind::Members(issue) => member::build_member_wording(issue, context),
        DoctorIssueKind::Secrets(issue) => secret::build_secret_wording(issue, context),
        DoctorIssueKind::Device(issue) => local::build_device_wording(issue, context),
        DoctorIssueKind::Workspace(issue) => local::build_workspace_wording(issue, context),
    }
}

/// The member an issue asks to act, when it asks one.
pub(super) fn find_asked_member(actions: &[DoctorAction]) -> Option<String> {
    actions.iter().find_map(|action| match action {
        DoctorAction::Ask { member, .. } => Some(escape_field(member)),
        _ => None,
    })
}

/// Names joined for a sentence: "a", "a and b", "a, b and c".
pub(super) fn format_name_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Members as a title names them: by name while there are one or two, by
/// count beyond that, to keep the title on one line.
pub(super) fn format_member_group(names: &[String]) -> String {
    match names {
        [_] | [_, _] => format_name_list(names),
        _ => format_count(names.len(), "member", "members"),
    }
}

/// A count with its noun in the right number.
pub(super) fn format_count(count: usize, singular: &str, plural: &str) -> String {
    match count {
        1 => format!("1 {singular}"),
        count => format!("{count} {plural}"),
    }
}

/// The date part of an RFC 3339 timestamp.
pub(super) fn format_date(timestamp: &str) -> String {
    escape_field(timestamp.split('T').next().unwrap_or(timestamp))
}

pub(super) fn format_days(days: i64) -> String {
    match days {
        1 => "1 day".to_string(),
        days => format!("{days} days"),
    }
}
