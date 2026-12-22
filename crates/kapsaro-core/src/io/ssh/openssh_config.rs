// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! OpenSSH config file parser (minimal subset for IdentityAgent)
//!
//! This module provides a minimal parser for `~/.ssh/config` to extract
//! `IdentityAgent` directives. It supports:
//! - Case-insensitive key matching
//! - Quoted values (single and double quotes)
//! - Tilde expansion (~)
//! - `Host *` block matching (for global settings)
//! - Comments and empty lines

use crate::support::fs::load_text_with_limit;
use crate::support::limits::MAX_SSH_CONFIG_FILE_SIZE;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Agent named by an `IdentityAgent` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityAgentSelection {
    /// `none`: no agent may be used, not even the one in the environment.
    Disabled,
    /// `SSH_AUTH_SOCK`: the agent the environment variable of that name points to.
    Environment,
    /// Socket path, with `~` and variables expanded.
    Socket(PathBuf),
}

/// Parse the explicit home directory's SSH config and extract `IdentityAgent`.
/// Path expansion uses only the caller-supplied home and variable values.
///
/// # Priority
///
/// The first value in the file wins, as in OpenSSH, whether it stands outside
/// every block or inside a `Host *` block.
///
/// A block naming particular hosts is skipped: the agent it names is chosen for
/// connections to those hosts and says nothing about signing here.
///
/// # Returns
///
/// - `Ok(Some(selection))` if `IdentityAgent` is found
/// - `Ok(None)` if not found or file doesn't exist
/// - `Err` if file exists but parsing fails
///
/// # Examples
///
/// ```text
/// Host *
///     IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
/// ```
pub fn find_identity_agent(
    home: &Path,
    expansion_values: &BTreeMap<String, String>,
) -> Result<Option<IdentityAgentSelection>> {
    let config_path = home.join(".ssh").join("config");
    if !config_path.exists() {
        return Ok(None);
    }

    let content = load_text_with_limit(&config_path, MAX_SSH_CONFIG_FILE_SIZE, "SSH config file")
        .map_err(|e| {
        Error::build_io_error(format!(
            "Failed to read SSH config file {}: {}",
            format_path_relative_to_cwd(&config_path),
            e
        ))
    })?;

    parse_identity_agent(&content, home, expansion_values)
}

/// Return the first IdentityAgent value that applies to every host.
///
/// A directive applies to the hosts of the block it stands in, so an agent named
/// in a block for particular hosts says nothing about the hosts kapsaro signs
/// for. A `Match` block is read as such a block, since its conditions are not
/// evaluated here.
fn find_identity_agent_value(content: &str) -> Option<String> {
    let mut applies_to_every_host = true;

    for line in content.lines() {
        let line = extract_config_line_before_comment(line).trim();
        let (keyword, value) = split_config_keyword(line);
        if keyword.eq_ignore_ascii_case("host") {
            applies_to_every_host = value.split_whitespace().any(|pattern| pattern == "*");
        } else if keyword.eq_ignore_ascii_case("match") {
            applies_to_every_host = false;
        } else if applies_to_every_host && keyword.eq_ignore_ascii_case("identityagent") {
            return Some(parse_quoted_value(value));
        }
    }
    None
}

/// Split a config line into its keyword and the rest of the line.
///
/// The keyword ends at the first whitespace or `=`, which is what separates it
/// from its value in an OpenSSH config. Matching a bare prefix instead would
/// read `HostName` and `HostKeyAlias` as the start of a `Host` block and end
/// the block they actually stand in.
fn split_config_keyword(line: &str) -> (&str, &str) {
    let keyword_end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (keyword, rest) = line.split_at(keyword_end);
    let rest = rest.trim_start();
    (keyword, rest.strip_prefix('=').unwrap_or(rest).trim())
}

/// Tell the two words OpenSSH reserves in IdentityAgent apart from a socket path.
fn resolve_identity_agent_selection(
    val: &str,
    home: &Path,
    expansion_values: &BTreeMap<String, String>,
) -> Result<IdentityAgentSelection> {
    match val {
        "none" => Ok(IdentityAgentSelection::Disabled),
        "SSH_AUTH_SOCK" => Ok(IdentityAgentSelection::Environment),
        path => expand_identity_agent_path(path, home, expansion_values)
            .map(IdentityAgentSelection::Socket),
    }
}

/// Expand an IdentityAgent path using only caller-supplied expansion inputs.
fn expand_identity_agent_path(
    val: &str,
    home: &Path,
    expansion_values: &BTreeMap<String, String>,
) -> Result<PathBuf> {
    let home = home.to_str().ok_or_else(|| {
        Error::build_config_error("IdentityAgent home path contains invalid UTF-8")
    })?;
    let expanded = shellexpand::full_with_context(
        val,
        || Some(home),
        |name| match expansion_values.get(name) {
            Some(value) => Ok(Some(value.as_str())),
            None => Err(format!(
                "environment variable {name} is not available in fixed inputs"
            )),
        },
    )
    .map_err(|e| {
        Error::build_config_error(format!(
            "Failed to expand IdentityAgent path '{}': {}",
            val, e
        ))
    })?;
    Ok(PathBuf::from(expanded.as_ref()))
}

/// Parse SSH config content and extract `IdentityAgent`
pub fn parse_identity_agent(
    content: &str,
    home: &Path,
    expansion_values: &BTreeMap<String, String>,
) -> Result<Option<IdentityAgentSelection>> {
    find_identity_agent_value(content)
        .map(|val| resolve_identity_agent_selection(&val, home, expansion_values))
        .transpose()
}

/// Remove comment from line (everything after #, but not inside quotes)
pub fn extract_config_line_before_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;

    for (i, ch) in line.char_indices() {
        match ch {
            '#' if !in_single && !in_double => {
                return &line[..i];
            }
            '\'' if !in_double => {
                in_single = !in_single;
            }
            '"' if !in_single => {
                in_double = !in_double;
            }
            _ => {}
        }
    }
    line
}

/// Remove surrounding quotes from value
pub fn parse_quoted_value(value: &str) -> String {
    let trimmed = value.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        if trimmed.len() >= 2 {
            trimmed[1..trimmed.len() - 1].to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/io_ssh_openssh_config_integration_test.rs"]
mod io_ssh_openssh_config_integration_test;

#[cfg(test)]
#[path = "../../../tests/unit/internal/io_ssh_openssh_config_test.rs"]
mod io_ssh_openssh_config_test;
