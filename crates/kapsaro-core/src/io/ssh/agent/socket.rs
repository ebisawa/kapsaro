// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! SSH agent socket path resolution

use crate::io::ssh::openssh_config::{find_identity_agent, IdentityAgentSelection};
use crate::Result;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Resolve ssh-agent socket path from caller-fixed SSH config inputs.
///
/// # Priority (config_first)
///
/// 1. `~/.ssh/config` `IdentityAgent`, where "none" selects no agent at all and
///    "SSH_AUTH_SOCK" defers to the next input
/// 2. Caller-fixed `SSH_AUTH_SOCK` value
///
/// # Returns
///
/// Socket path, or `None` if the config disables the agent or no input selects one.
pub fn resolve_agent_socket_path(
    home: Option<&Path>,
    ssh_auth_sock: Option<PathBuf>,
    expansion_values: &BTreeMap<String, String>,
) -> Result<Option<PathBuf>> {
    let selection = match home {
        Some(home) => find_identity_agent(home, expansion_values)?,
        None => None,
    };
    Ok(match selection {
        Some(IdentityAgentSelection::Disabled) => None,
        Some(IdentityAgentSelection::Socket(path)) => Some(path),
        Some(IdentityAgentSelection::Environment) | None => ssh_auth_sock,
    })
}

/// Explanation for an operation that needs an agent when no input selected one.
pub const MISSING_AGENT_SOCKET_MESSAGE: &str = "No SSH agent is available.\n\
Reason: SSH_AUTH_SOCK is not set, or IdentityAgent in ~/.ssh/config is \"none\".\n\
Alternative: Set config 'ssh_signing_method: ssh-keygen'";

#[cfg(test)]
#[path = "../../../../tests/unit/internal/io_ssh_agent_socket_test.rs"]
mod io_ssh_agent_socket_test;
