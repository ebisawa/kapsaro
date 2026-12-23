// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! CLI-local path formatting and terminal capability helpers.
//! Keeps presentation policy that depends on the invocation out of the core API.

use crate::cli::common::output::text::layout::escape_field;
use std::path::{Path, PathBuf};

/// A path in text a person reads on a terminal. An entry name is chosen by
/// whoever can write the directory, so its control characters are spelled out.
pub(crate) fn format_path_for_text(path: &Path) -> String {
    escape_field(&format_path_relative_to_cwd(path))
}

/// Like [`format_path_for_text`], but not shortened against the working
/// directory, for a message that names where a workspace is.
pub(crate) fn format_full_path_for_text(path: &Path) -> String {
    escape_field(&path.display().to_string())
}

/// A path as a value, for JSON output and logs.
pub(crate) fn format_path_relative_to_cwd(path: &Path) -> String {
    DisplayBase::resolve().relative(path)
}

struct DisplayBase {
    cwd: Option<PathBuf>,
}

impl DisplayBase {
    fn resolve() -> Self {
        Self {
            cwd: std::env::current_dir().ok(),
        }
    }

    fn relative(&self, path: &Path) -> String {
        if let Some(cwd) = &self.cwd {
            if let Ok(relative) = path.strip_prefix(cwd) {
                return non_empty_display(relative);
            }
        }
        path.display().to_string()
    }
}

fn non_empty_display(path: &Path) -> String {
    if path.as_os_str().is_empty() {
        ".".to_string()
    } else {
        path.display().to_string()
    }
}

pub(crate) mod tty {
    use std::io::IsTerminal;

    #[cfg(test)]
    use std::cell::Cell;

    #[cfg(test)]
    thread_local! {
        static INTERACTIVE_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    }

    /// Report whether an operator can answer a prompt on this invocation.
    ///
    /// A terminal on stdin is the one signal every prompt in the CLI reads;
    /// no environment variable can widen or narrow it.
    pub(crate) fn is_interactive() -> bool {
        #[cfg(test)]
        if let Some(value) = INTERACTIVE_OVERRIDE.with(Cell::get) {
            return value;
        }
        std::io::stdin().is_terminal()
    }

    #[cfg(test)]
    pub(crate) fn set_interactive_override(value: Option<bool>) {
        INTERACTIVE_OVERRIDE.with(|cell| cell.set(value));
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/cli_common_presentation_test.rs"]
mod cli_common_presentation_test;
