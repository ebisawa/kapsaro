// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The Start block the doctor text output shows where there is no workspace.
//! Lists the ways in, repeating the --home and -m the caller gave so each command acts on the same local state.

use std::path::Path;

use kapsaro_core::api::doctor::types::ActionWithheld;

use super::context::TextContext;
use super::issue::format_withheld;
use super::shell::format_shell_command;
use super::style::Mark;

const LINE_WIDTH: usize = 80;

const ENTRIES: [(&[&str], &[&str], &str); 3] = [
    (&["init"], &[], "create a workspace in this repository"),
    (&["join"], &[], "join a teammate's workspace"),
    (
        &["init"],
        &["--global"],
        "keep personal secrets in ~/.kapsaro",
    ),
];

pub(super) fn format_start_block(context: &TextContext<'_>) -> Vec<String> {
    let heading = context.palette.heading(Mark::Waiting, "Start", false);
    let commands: Result<Vec<String>, ActionWithheld> = ENTRIES
        .iter()
        .map(|(words, scope, _)| format_start_command(context, words, scope))
        .collect();
    let rows = match commands {
        Ok(commands) => format_start_rows(context, &commands),
        Err(reason) => vec![format!("  {}", format_withheld(reason))],
    };
    [format!("  {heading}")].into_iter().chain(rows).collect()
}

/// Each command with what it does beside it, or under it when the pairs
/// would not fit in 80 columns.
fn format_start_rows(context: &TextContext<'_>, commands: &[String]) -> Vec<String> {
    let width = (commands.iter().map(|command| command.chars().count()))
        .max()
        .unwrap_or(0)
        + 4;
    let purposes = (ENTRIES
        .iter()
        .map(|(_, _, purpose)| purpose.chars().count()))
    .max()
    .unwrap_or(0);
    let beside = 2 + width + purposes <= LINE_WIDTH;
    let rows = commands
        .iter()
        .zip(ENTRIES)
        .flat_map(|(command, (_, _, purpose))| {
            let styled = context.palette.command(command);
            match beside {
                true => {
                    let padding = " ".repeat(width - command.chars().count());
                    vec![format!("  {styled}{padding}{purpose}")]
                }
                false => vec![format!("  {styled}"), format!("      {purpose}")],
            }
        });
    rows.collect()
}

fn format_start_command(
    context: &TextContext<'_>,
    words: &[&str],
    scope: &[&str],
) -> Result<String, ActionWithheld> {
    let selection = &context.options.selection;
    let mut argv: Vec<String> = ["kapsaro"]
        .iter()
        .chain(words)
        .map(ToString::to_string)
        .collect();
    if let Some(home) = selection.home.as_deref() {
        argv.push("--home".to_string());
        argv.push(derive_path_word(context, home)?);
    }
    if let Some(member) = selection.member_handle.as_deref() {
        argv.push("-m".to_string());
        argv.push(member.to_string());
    }
    argv.extend(scope.iter().map(ToString::to_string));
    format_shell_command(&argv, context.options.home_dir.as_deref())
}

/// A path the caller gave, relative to the working directory when it lies below it.
fn derive_path_word(context: &TextContext<'_>, path: &Path) -> Result<String, ActionWithheld> {
    let cwd = context.options.current_dir.as_deref();
    let relative = cwd
        .and_then(|cwd| path.strip_prefix(cwd).ok())
        .filter(|relative| !relative.as_os_str().is_empty());
    (relative.unwrap_or(path).to_str())
        .map(ToString::to_string)
        .ok_or(ActionWithheld::UndecodableName)
}
