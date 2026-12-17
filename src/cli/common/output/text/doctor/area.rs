// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The area list of the doctor text output: one row per area, with its symbol and summary.
//! Rows point by number at their issues and at those that blocked their checks; -v lists each check.

use kapsaro_core::api::doctor::types::{
    CheckId, DoctorArea, DoctorCheck, DoctorIssue, DoctorKeyExpiry, DoctorWorkspaceSummary,
    MemberRoster, ReaderRole, Severity,
};

use super::context::TextContext;
use super::style::Mark;
use super::verbose::format_check_line;
use super::wording::{build_issue_wording, format_count, format_date, format_days};
use crate::cli::common::output::text::layout::escape_field;

const NAME_WIDTH: usize = 12;
/// Where a summary starts: two spaces, the symbol and a space, then the padded name.
const SUMMARY_COLUMN: usize = 4 + NAME_WIDTH + 2;
/// The issue references line up here unless a summary runs past it.
const REFERENCE_COLUMN: usize = 58;
const SEPARATOR: &str = " \u{b7} ";
/// The most the Members row of a newcomer spends on naming the active members.
const NAMES_WIDTH: usize = 16;
/// What a row says when it only points at issues other areas found.
const UNCHECKED: &str = "can't be checked";

struct AreaRow<'a> {
    mark: Mark,
    name: &'static str,
    summary: String,
    /// The issues the row points at, its own and those that kept its checks
    /// from running; waits are the status itself and are not pointed at.
    numbers: Vec<usize>,
    /// The checks listed under the row with -v.
    checks: Vec<&'a DoctorCheck>,
}

impl<'a> AreaRow<'a> {
    /// A row marked by how urgent its area is, as the report decides it.
    fn new(
        name: &'static str,
        summary: String,
        issues: &[&DoctorIssue],
        severity: Option<Severity>,
    ) -> Self {
        let numbers = (issues.iter())
            .filter(|issue| issue.severity() != Severity::Waiting)
            .map(|issue| issue.number);
        Self {
            mark: severity.map_or(Mark::Ok, Mark::from_severity),
            name,
            summary,
            numbers: numbers.collect(),
            checks: Vec::new(),
        }
    }

    fn with_checks(mut self, checks: Vec<&'a DoctorCheck>) -> Self {
        self.checks = checks;
        self
    }
}

/// The local state rows, then each shown workspace's rows: one block when a
/// single workspace is shown, a block per workspace under its path otherwise.
pub(super) fn format_area_blocks(context: &TextContext<'_>) -> Vec<Vec<String>> {
    let key = build_key_row(context);
    let device = build_device_row(context);
    let sections: Vec<(usize, Vec<AreaRow<'_>>)> = (context.shown.iter())
        .map(|workspace| (*workspace, build_workspace_rows(context, *workspace)))
        .collect();
    let all_rows = (sections.iter().flat_map(|(_, rows)| rows))
        .chain([&key])
        .chain(device.as_ref());
    let column = find_reference_column(all_rows);
    let format = |rows: &[&AreaRow<'_>]| -> Vec<String> {
        let lines = rows.iter().flat_map(|row| format_row(context, row, column));
        lines.collect()
    };
    if !context.has_several_workspaces() {
        let section = sections
            .first()
            .map_or(&[][..], |(_, rows)| rows.as_slice());
        let rows: Vec<&AreaRow<'_>> = [&key].into_iter().chain(section).chain(&device).collect();
        return vec![format(&rows)];
    }
    let local: Vec<&AreaRow<'_>> = [&key].into_iter().chain(&device).collect();
    let mut blocks = vec![format(&local)];
    for (workspace, rows) in &sections {
        let mut block = vec![format_workspace_heading(context, *workspace)];
        block.extend(format(&rows.iter().collect::<Vec<_>>()));
        blocks.push(block);
    }
    blocks
}

fn find_reference_column<'r>(rows: impl Iterator<Item = &'r AreaRow<'r>>) -> usize {
    let ends = (rows.filter(|row| !row.numbers.is_empty()))
        .map(|row| SUMMARY_COLUMN + row.summary.chars().count() + 3);
    ends.fold(REFERENCE_COLUMN, usize::max)
}

fn format_row(context: &TextContext<'_>, row: &AreaRow<'_>, column: usize) -> Vec<String> {
    let palette = context.palette;
    let mut line = format!("  {} {}", palette.mark(row.mark), row.name);
    if !row.summary.is_empty() {
        let summary = match row.mark {
            Mark::Ok => palette.dim(&row.summary),
            _ => row.summary.clone(),
        };
        let padding = " ".repeat(NAME_WIDTH - row.name.chars().count() + 2);
        line.push_str(&format!("{padding}{summary}"));
    }
    if !row.numbers.is_empty() {
        let used = SUMMARY_COLUMN + row.summary.chars().count();
        let numbers: Vec<String> = row.numbers.iter().map(ToString::to_string).collect();
        let reference = palette.dim(&format!("\u{2192} {}", numbers.join(", ")));
        line.push_str(&format!("{}{reference}", " ".repeat(column - used)));
    }
    let mut lines = vec![line];
    if context.options.verbose {
        lines.extend(
            row.checks
                .iter()
                .map(|check| format_check_line(context, check)),
        );
    }
    lines
}

fn format_workspace_heading(context: &TextContext<'_>, workspace: usize) -> String {
    let tag = match (context.is_global(workspace), context.is_detected(workspace)) {
        (true, _) => "global",
        (false, true) => "this repository",
        (false, false) => "project",
    };
    let name = context.format_workspace_name(workspace);
    let palette = context.palette;
    format!("  {}   {}", palette.bold(&name), palette.dim(tag))
}

/// What a row adds to its summary about the issues it points at.
enum RowPhrase {
    /// What the first of the row's own issues with something to add says.
    Own(String),
    /// The row points only at issues another area found, which kept its
    /// checks from running.
    Unchecked,
    /// Nothing; the summary says it.
    None,
}

impl RowPhrase {
    fn find(context: &TextContext<'_>, area: DoctorArea, issues: &[&DoctorIssue]) -> Self {
        let mut own = issues
            .iter()
            .filter(|issue| issue.area() == area)
            .peekable();
        if own.peek().is_none() {
            return match issues.is_empty() {
                true => Self::None,
                false => Self::Unchecked,
            };
        }
        let mut phrases = own.filter_map(|issue| build_issue_wording(context, issue).phrase);
        phrases.next().map_or(Self::None, Self::Own)
    }

    fn own(&self) -> Option<&str> {
        match self {
            Self::Own(phrase) => Some(phrase),
            Self::Unchecked | Self::None => None,
        }
    }

    /// The summary of a row that says one thing: its own phrase, that the
    /// area could not be checked, or the `default` the area sums up to.
    fn summarize(self, default: impl FnOnce() -> String) -> String {
        match self {
            Self::Own(phrase) => phrase,
            Self::Unchecked => UNCHECKED.to_string(),
            Self::None => default(),
        }
    }

    /// The parts of a row whose summary may be missing: the summary when
    /// there is one, else that the area could not be checked.
    fn complete(&self, mut parts: Vec<String>) -> Vec<String> {
        if parts.is_empty() && matches!(self, Self::Unchecked) {
            parts.push(UNCHECKED.to_string());
        }
        parts
    }
}

fn select_local_checks<'a>(
    context: &TextContext<'a>,
    in_row: impl Fn(DoctorArea) -> bool,
) -> Vec<&'a DoctorCheck> {
    let local = context.local_target();
    let checks = context.checks().iter();
    let selected = checks.filter(|check| check.target == local && in_row(check.area()));
    selected.collect()
}

fn select_workspace_checks<'a>(
    context: &TextContext<'a>,
    workspace: usize,
    in_row: impl Fn(DoctorArea) -> bool,
) -> Vec<&'a DoctorCheck> {
    let checks = context.checks().iter();
    let selected = checks.filter(|check| check.target == Some(workspace) && in_row(check.area()));
    selected.collect()
}

fn build_key_row<'a>(context: &TextContext<'a>) -> AreaRow<'a> {
    let key = context.view.key;
    let issues = context.area_issues(DoctorArea::Key, None);
    let mut parts: Vec<String> = key
        .member_handle
        .iter()
        .map(|handle| escape_field(handle))
        .collect();
    if context.is_ci() {
        parts.push("from KAPSARO_PRIVATE_KEY".to_string());
    }
    match RowPhrase::find(context, DoctorArea::Key, &issues) {
        RowPhrase::Own(phrase) => parts.push(phrase),
        RowPhrase::Unchecked => parts.push(format_unchecked_key(context)),
        RowPhrase::None => parts.extend(
            key.expiry
                .as_ref()
                .map(|expiry| format_expiry(expiry, context.is_ci())),
        ),
    }
    if parts.is_empty() {
        parts.push("no key".to_string());
    }
    let name = if context.is_ci() {
        "CI key"
    } else {
        "Your key"
    };
    let checks = select_local_checks(context, |area| area == DoctorArea::Key);
    let severity = context.area_severity(DoctorArea::Key, None);
    AreaRow::new(name, parts.join(SEPARATOR), &issues, severity).with_checks(checks)
}

/// Why the key row points at another area's issue: once the active key is
/// known, a finding about its files keeps the key from loading; an issue
/// earlier in the chain keeps the key from being read at all.
fn format_unchecked_key(context: &TextContext<'_>) -> String {
    let stopped = |id: CheckId| {
        (context.checks().iter()).any(|check| check.id == id && check.points_at_issue())
    };
    match stopped(CheckId::KeyPair) && !stopped(CheckId::KeyMember) {
        true => "private key can't be used".to_string(),
        false => UNCHECKED.to_string(),
    }
}

/// When the key expires; a runner's key line leaves out the days to keep the
/// line short.
fn format_expiry(expiry: &DoctorKeyExpiry, ci: bool) -> String {
    let date = format_date(&expiry.expires_at);
    match expiry.days_remaining {
        days if days < 0 => format!("expired on {date}"),
        _ if ci => format!("expires {date}"),
        days => format!("expires {date}, in {}", format_days(days)),
    }
}

/// A runner has no device of its own to look after, so the row is left out
/// there unless something on it needs fixing or -v lists every check.
fn build_device_row<'a>(context: &TextContext<'a>) -> Option<AreaRow<'a>> {
    let issues = context.area_issues(DoctorArea::Device, None);
    if context.is_ci() && issues.is_empty() && !context.options.verbose {
        return None;
    }
    let summary = RowPhrase::find(context, DoctorArea::Device, &issues)
        .summarize(|| format_device_summary(context));
    let checks = select_local_checks(context, |area| area != DoctorArea::Key);
    let severity = context.area_severity(DoctorArea::Device, None);
    Some(AreaRow::new("This device", summary, &issues, severity).with_checks(checks))
}

fn format_device_summary(context: &TextContext<'_>) -> String {
    let device = context.view.device;
    let Some(home) = device.home.as_deref() else {
        return "local state not found".to_string();
    };
    let access = match device.owner_only {
        Some(true) => "owner-only access",
        Some(false) => "other users can reach it",
        None => "access not checked",
    };
    format!("{}{SEPARATOR}{access}", context.paths.format_home(home))
}

fn build_workspace_rows<'a>(context: &TextContext<'a>, workspace: usize) -> Vec<AreaRow<'a>> {
    let summary = context.summary(workspace);
    let rows = [
        build_layout_row(context, workspace),
        build_members_row(context, workspace, summary),
        build_secrets_row(context, workspace, summary),
    ];
    rows.into_iter().flatten().collect()
}

/// The workspace itself gets a row only when something is wrong with it, or
/// with -v, which lists its checks.
fn build_layout_row<'a>(context: &TextContext<'a>, workspace: usize) -> Option<AreaRow<'a>> {
    let issues = context.area_issues(DoctorArea::Workspace, Some(workspace));
    if issues.is_empty() && !context.options.verbose {
        return None;
    }
    let summary = RowPhrase::find(context, DoctorArea::Workspace, &issues)
        .summarize(|| context.format_workspace_name(workspace));
    let checks = select_workspace_checks(context, workspace, |area| {
        !matches!(area, DoctorArea::Members | DoctorArea::Secrets)
    });
    let severity = context.area_severity(DoctorArea::Workspace, Some(workspace));
    Some(AreaRow::new("Workspace", summary, &issues, severity).with_checks(checks))
}

fn build_members_row<'a>(
    context: &TextContext<'a>,
    workspace: usize,
    summary: Option<&DoctorWorkspaceSummary>,
) -> Option<AreaRow<'a>> {
    let issues = context.area_issues(DoctorArea::Members, Some(workspace));
    let checks = select_workspace_checks(context, workspace, |area| area == DoctorArea::Members);
    if summary.is_none() && issues.is_empty() && !lists_checks(context, &checks) {
        return None;
    }
    let phrase = RowPhrase::find(context, DoctorArea::Members, &issues);
    let with_details = phrase.own().is_none();
    let mut parts = summary.map_or_else(Vec::new, |summary| {
        format_roster(context, summary, with_details)
    });
    parts.extend(phrase.own().map(ToString::to_string));
    let summary = phrase.complete(parts).join(SEPARATOR);
    let severity = context.area_severity(DoctorArea::Members, Some(workspace));
    Some(AreaRow::new("Members", summary, &issues, severity).with_checks(checks))
}

/// Whether -v needs a row for these checks even though nothing else fills it.
fn lists_checks(context: &TextContext<'_>, checks: &[&DoctorCheck]) -> bool {
    context.options.verbose && !checks.is_empty()
}

/// The members as the reader stands among them. Unless the row has more to
/// say, a newcomer sees the active members by name, and a runner whether its
/// key is one of them.
fn format_roster(
    context: &TextContext<'_>,
    summary: &DoctorWorkspaceSummary,
    with_details: bool,
) -> Vec<String> {
    let roster = &summary.members;
    let active = format!("{} active", roster.active.len());
    match summary.role {
        ReaderRole::Active if roster.incoming.is_empty() => vec![active],
        ReaderRole::Active => {
            let waiting = format!("{} waiting to join", roster.incoming.len());
            vec![active, waiting]
        }
        ReaderRole::Incoming if with_details => {
            vec!["waiting to join".to_string(), format_active_names(roster)]
        }
        ReaderRole::Incoming => vec!["waiting to join".to_string(), active],
        // Without a key the reader's standing is unknown; the key row says why.
        ReaderRole::NonMember if context.reader_kid().is_none() => vec![active],
        ReaderRole::NonMember => vec!["not a member".to_string(), active],
        ReaderRole::Ci if !with_details => vec![active],
        ReaderRole::Ci => {
            let reader = context.reader_kid();
            let listed =
                (roster.active.iter()).any(|member| Some(member.key.kid.as_str()) == reader);
            let standing = match (context.reader_handle(), listed) {
                (Some(handle), true) => Some(format!("{} is one of them", escape_field(handle))),
                (Some(handle), false) => {
                    Some(format!("{} is not one of them", escape_field(handle)))
                }
                (None, _) => None,
            };
            [Some(active), standing].into_iter().flatten().collect()
        }
    }
}

/// The active members a newcomer asks, by name while the names stay short.
fn format_active_names(roster: &MemberRoster) -> String {
    let count = roster.active.len();
    let names: Vec<String> = (roster.active.iter())
        .map(|member| escape_field(&member.key.member_handle))
        .collect();
    let names = names.join(", ");
    match names.chars().count() {
        1..=NAMES_WIDTH => format!("{count} active ({names})"),
        _ => format!("{count} active"),
    }
}

fn build_secrets_row<'a>(
    context: &TextContext<'a>,
    workspace: usize,
    summary: Option<&DoctorWorkspaceSummary>,
) -> Option<AreaRow<'a>> {
    let issues = context.area_issues(DoctorArea::Secrets, Some(workspace));
    let checks = select_workspace_checks(context, workspace, |area| area == DoctorArea::Secrets);
    if summary.is_none() && issues.is_empty() && !lists_checks(context, &checks) {
        return None;
    }
    let phrase = RowPhrase::find(context, DoctorArea::Secrets, &issues);
    let keyless = context.reader_kid().is_none();
    let with_reach = phrase.own().is_none() && !keyless;
    let mut parts = summary.map_or_else(Vec::new, |summary| format_stores(summary, with_reach));
    parts.extend(phrase.own().map(ToString::to_string));
    let parts = phrase.complete(parts);
    let severity = context.area_severity(DoctorArea::Secrets, Some(workspace));
    Some(AreaRow::new("Secrets", parts.join(SEPARATOR), &issues, severity).with_checks(checks))
}

/// How many stores there are and, unless an issue says more, who can read them.
fn format_stores(summary: &DoctorWorkspaceSummary, with_reach: bool) -> Vec<String> {
    let secrets = &summary.secrets;
    let stores = secrets.stores;
    if stores == 0 {
        return vec!["no stores yet".to_string()];
    }
    let count = format_count(stores, "store", "stores");
    if !with_reach {
        return vec![count];
    }
    let reach = match (summary.role, secrets.readable) {
        (ReaderRole::Ci, readable) => Some(format_key_reach(readable, stores, "this key")),
        (ReaderRole::Incoming, 0) => Some("not shared with you yet".to_string()),
        (ReaderRole::NonMember, 0) => Some("not shared with you".to_string()),
        // A reader outside the members whom older stores still list reads
        // those, whatever their standing.
        (ReaderRole::Incoming | ReaderRole::NonMember, readable) => {
            Some(format_key_reach(readable, stores, "your key"))
        }
        (ReaderRole::Active, _) if secrets.unreadable.is_empty() => Some(match stores {
            1 => "every member can read it".to_string(),
            _ => "every member can read them".to_string(),
        }),
        (ReaderRole::Active, _) => None,
    };
    [Some(count), reach].into_iter().flatten().collect()
}

fn format_key_reach(readable: usize, stores: usize, key: &str) -> String {
    match readable {
        _ if readable == stores && stores == 1 => format!("readable with {key}"),
        _ if readable == stores => format!("all readable with {key}"),
        0 => format!("none readable with {key}"),
        readable => format!("{readable} readable with {key}"),
    }
}
