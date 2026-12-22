// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for SSH OpenSSH config parsing
//!
//! These tests require file system operations and environment variable manipulation

use crate::io::ssh::openssh_config::{find_identity_agent, IdentityAgentSelection};
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_find_identity_agent_with_config_file() {
    let temp_dir = TempDir::new().unwrap();
    let home = temp_dir.path();

    // Create .ssh directory and config file
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let config_path = ssh_dir.join("config");
    fs::write(
        &config_path,
        r#"Host *
    IdentityAgent "~/test/agent.sock"
"#,
    )
    .unwrap();

    let selection = find_identity_agent(home, &BTreeMap::new()).unwrap();

    assert_eq!(
        selection,
        Some(IdentityAgentSelection::Socket(home.join("test/agent.sock")))
    );
}

#[test]
fn test_find_identity_agent_no_config_file() {
    let temp_dir = TempDir::new().unwrap();
    let home = temp_dir.path();

    // Don't create .ssh/config

    let result = find_identity_agent(home, &BTreeMap::new()).unwrap();
    assert!(result.is_none());
}

#[test]
fn test_find_identity_agent_tilde_expansion() {
    let temp_dir = TempDir::new().unwrap();
    let home = temp_dir.path();

    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let config_path = ssh_dir.join("config");
    let expected_path = home
        .join("Library")
        .join("Group Containers")
        .join("test.sock");
    fs::create_dir_all(expected_path.parent().unwrap()).unwrap();

    fs::write(
        &config_path,
        r#"Host *
    IdentityAgent "~/Library/Group Containers/test.sock"
"#,
    )
    .unwrap();

    let selection = find_identity_agent(home, &BTreeMap::new()).unwrap();

    assert_eq!(
        selection,
        Some(IdentityAgentSelection::Socket(expected_path))
    );
}

#[cfg(unix)]
#[test]
fn test_find_identity_agent_reads_symlinked_config_file() {
    use std::os::unix::fs::symlink;

    let temp_dir = TempDir::new().unwrap();
    let home = temp_dir.path();

    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let real_config = home.join("real_config");
    fs::write(
        &real_config,
        r#"Host *
    IdentityAgent "~/test/agent.sock"
"#,
    )
    .unwrap();
    symlink(&real_config, ssh_dir.join("config")).unwrap();

    let selection = find_identity_agent(home, &BTreeMap::new()).unwrap();

    assert_eq!(
        selection,
        Some(IdentityAgentSelection::Socket(home.join("test/agent.sock")))
    );
}

#[test]
fn test_find_identity_agent_rejects_oversized_config_file() {
    let temp_dir = TempDir::new().unwrap();
    let home = temp_dir.path();

    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let config_path = ssh_dir.join("config");
    fs::write(
        &config_path,
        format!(
            "Host *\n    IdentityAgent \"~/test/agent.sock\"\n#{}\n",
            "a".repeat(2 * 1024 * 1024)
        ),
    )
    .unwrap();

    let result = find_identity_agent(home, &BTreeMap::new());
    assert!(result.is_err());
    let message = result.unwrap_err().to_string();
    assert!(
        message.contains("maximum size limit"),
        "unexpected error: {message}"
    );
}

#[test]
fn test_find_identity_agent_uses_only_explicit_expansion_values() {
    let _guard = crate::test_utils::EnvGuard::new(&["KAPSARO_AGENT_DIR"]);
    let temp_dir = TempDir::new().unwrap();
    let home = temp_dir.path();
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::write(
        ssh_dir.join("config"),
        "Host *\n    IdentityAgent \"$KAPSARO_AGENT_DIR/agent.sock\"\n",
    )
    .unwrap();
    let values = BTreeMap::from([(
        "KAPSARO_AGENT_DIR".to_string(),
        "/tmp/fixed-agent-dir".to_string(),
    )]);
    std::env::set_var("KAPSARO_AGENT_DIR", "/tmp/ambient-agent-dir");

    let selection = find_identity_agent(home, &values).unwrap();

    assert_eq!(
        selection,
        Some(IdentityAgentSelection::Socket(
            "/tmp/fixed-agent-dir/agent.sock".into()
        ))
    );
}
