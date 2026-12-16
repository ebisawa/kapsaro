// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Spells an argv as a command line a POSIX shell reads back as the same words.
//! Store names, member handles and paths come from whoever can write them, so every word is quoted unless it is plainly safe.

use std::path::Path;

use kapsaro_core::api::display::is_undisplayable;
use kapsaro_core::api::doctor::types::ActionWithheld;

/// The command line for `argv`, or why it is not shown.
///
/// A control or format character in a word would let the copied line do, or
/// look like, something other than what the reader saw, so such a command is
/// not spelled at all.
pub(super) fn format_shell_command(
    argv: &[String],
    home: Option<&Path>,
) -> Result<String, ActionWithheld> {
    if argv.iter().any(|word| word.chars().any(is_undisplayable)) {
        return Err(ActionWithheld::UndisplayableCharacters);
    }
    let home = home
        .and_then(Path::to_str)
        .map(|home| home.trim_end_matches('/'));
    let words: Vec<String> = argv
        .iter()
        .map(|word| format_shell_word(word, home))
        .collect();
    Ok(words.join(" "))
}

/// One word, written from `~` when it is a path under the home directory and
/// the rest of it needs no quoting, since a quoted `~` is not expanded.
fn format_shell_word(word: &str, home: Option<&str>) -> String {
    if let Some(home) = home.filter(|home| !home.is_empty()) {
        if word == home {
            return "~".to_string();
        }
        let rest = word
            .strip_prefix(home)
            .and_then(|rest| rest.strip_prefix('/'));
        if let Some(rest) = rest.filter(|rest| rest.is_empty() || is_safe_word(rest)) {
            return format!("~/{rest}");
        }
    }
    if is_safe_word(word) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// Whether a word means itself to the shell as written.
///
/// A leading `=` is quoted too: zsh replaces `=name` with the path of the
/// command `name`.
fn is_safe_word(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('=')
        && word.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(
                    ch,
                    '_' | '-' | '.' | '/' | ':' | '@' | '%' | '+' | '=' | ','
                )
        })
}
