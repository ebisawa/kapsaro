// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The Start block the doctor text output shows where there is no workspace.
//! Lists the ways in, repeating the --home and -m the caller gave so each command acts on the same local state.

use std::path::Path;

use kapsaro_core::api::doctor::types::ActionWithheld;

use super::context::TextContext;
use super::shell::format_shell_command;
use super::style::Mark;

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
    let palette = context.palette;
    let mut lines = vec![format!(
        "  {}",
        palette.heading(Mark::Waiting, "Start", false)
    )];
    let commands: Result<Vec<String>, ActionWithheld> = ENTRIES
        .iter()
        .map(|(words, scope, _)| format_start_command(context, words, scope))
        .collect();
    let commands = match commands {
        Ok(commands) => commands,
        Err(ActionWithheld::ControlCharacters) => {
            lines.push(
                "  Commands not shown: a name in them contains control characters".to_string(),
            );
            return lines;
        }
        Err(ActionWithheld::UndecodableName) => {
            lines.push("  Commands not shown: a path in them is not valid UTF-8".to_string());
            return lines;
        }
    };
    let width = commands
        .iter()
        .map(|command| command.chars().count())
        .max()
        .unwrap_or(0)
        + 4;
    for (command, (_, _, purpose)) in commands.iter().zip(ENTRIES) {
        let padding = " ".repeat(width - command.chars().count());
        lines.push(format!("  {}{padding}{purpose}", palette.command(command)));
    }
    lines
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
