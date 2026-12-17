// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Short spellings of the paths the doctor text output names.
//! Workspaces read from the working directory, local state and the global workspace from `~`.

use std::path::Path;

use crate::cli::common::output::text::layout::escape_field;

/// The directories paths are shortened against.
#[derive(Debug, Clone, Copy)]
pub(super) struct PathDisplay<'a> {
    pub(super) current_dir: Option<&'a Path>,
    pub(super) home_dir: Option<&'a Path>,
}

impl PathDisplay<'_> {
    /// A path in a regular workspace: from `./` when it lies below the
    /// working directory, otherwise as a path under the home directory.
    pub(super) fn format_workspace(&self, path: &Path) -> String {
        match (self.current_dir).and_then(|cwd| path.strip_prefix(cwd).ok()) {
            Some(rest) if rest.as_os_str().is_empty() => ".".to_string(),
            Some(rest) => format!("./{}", escape_field(&rest.to_string_lossy())),
            None => self.format_home(path),
        }
    }

    /// A path written from `~` when it lies below the home directory.
    pub(super) fn format_home(&self, path: &Path) -> String {
        match (self.home_dir).and_then(|home| path.strip_prefix(home).ok()) {
            Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
            Some(rest) => format!("~/{}", escape_field(&rest.to_string_lossy())),
            None => escape_field(&path.to_string_lossy()),
        }
    }

    /// A path the report holds as text. A relative one is already short; an
    /// absolute one is shortened like a workspace path or a local state path.
    pub(super) fn format_text(&self, path: &str, in_workspace: bool) -> String {
        let path = Path::new(path);
        match (path.is_absolute(), in_workspace) {
            (false, _) => escape_field(&path.to_string_lossy()),
            (true, true) => self.format_workspace(path),
            (true, false) => self.format_home(path),
        }
    }
}
