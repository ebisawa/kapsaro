// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Builds the advice that points at the content key rotation command for one artifact.
//! Used by the suite notice that recommends running `kapsaro rewrap --rotate-key`.

use std::path::Path;

use crate::support::shell::format_option_command;

/// The advice `lead` followed by the command that rotates the content key of the file at `path`.
///
/// The command names the absolute path as one quoted shell word. When no safe
/// command exists the advice says so instead of showing one.
pub(super) fn format_rotation_advice(lead: &str, path: &Path) -> String {
    match format_option_command("kapsaro rewrap --rotate-key", "--target", path) {
        Some(command) => format!("{lead}run: {command}"),
        None => format!(
            "{lead}run kapsaro rewrap --rotate-key with --target naming this file (no command is shown because the path holds bytes that are not valid UTF-8 or contains characters that cannot be displayed safely)"
        ),
    }
}
