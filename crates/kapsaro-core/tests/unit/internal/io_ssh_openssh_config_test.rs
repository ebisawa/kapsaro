// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for SSH OpenSSH config parsing
//!
//! Tests for parsing logic (parse_identity_agent, parse_quoted_value, extract_config_line_before_comment)

use crate::io::ssh::openssh_config::{
    extract_config_line_before_comment, parse_identity_agent, parse_quoted_value,
    IdentityAgentSelection,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn parse_selection(content: &str) -> Option<IdentityAgentSelection> {
    parse_identity_agent(content, Path::new("/home/test"), &BTreeMap::new()).unwrap()
}

/// Return the socket path the config names.
fn parse_socket(content: &str) -> PathBuf {
    match parse_selection(content) {
        Some(IdentityAgentSelection::Socket(path)) => path,
        other => panic!("the config names a socket path, got {other:?}"),
    }
}

#[test]
fn test_parse_quoted_value_double() {
    assert_eq!(parse_quoted_value(r#""hello world""#), "hello world");
    assert_eq!(parse_quoted_value(r#""~/path/to/sock""#), "~/path/to/sock");
}

#[test]
fn test_parse_quoted_value_single() {
    assert_eq!(parse_quoted_value("'hello world'"), "hello world");
    assert_eq!(parse_quoted_value("'~/path/to/sock'"), "~/path/to/sock");
}

#[test]
fn test_parse_quoted_value_no_quotes() {
    assert_eq!(parse_quoted_value("hello world"), "hello world");
    assert_eq!(parse_quoted_value("~/path/to/sock"), "~/path/to/sock");
}

#[test]
fn test_extract_config_line_before_comment() {
    assert_eq!(
        extract_config_line_before_comment("key value # comment"),
        "key value "
    );
    assert_eq!(extract_config_line_before_comment("key value"), "key value");
    assert_eq!(
        extract_config_line_before_comment(r#"key "value # not comment""#),
        r#"key "value # not comment""#
    );
}

#[test]
fn test_parse_identity_agent_host_star() {
    let config = r#"
Host *
    IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
"#;
    let path = parse_socket(config);
    assert!(path.to_string_lossy().contains("1password"));
}

#[test]
fn test_parse_identity_agent_global() {
    let config = r#"
IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
"#;
    assert_eq!(
        parse_socket(config),
        PathBuf::from("/home/test/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock")
    );
}

#[test]
fn test_parse_identity_agent_none_disables_the_agent() {
    for value in ["none", "\"none\""] {
        let selection = parse_selection(&format!("Host *\n    IdentityAgent {value}\n"));

        assert_eq!(selection, Some(IdentityAgentSelection::Disabled));
    }
}

#[test]
fn test_parse_identity_agent_ssh_auth_sock_names_the_environment() {
    for value in ["SSH_AUTH_SOCK", "\"SSH_AUTH_SOCK\""] {
        let selection = parse_selection(&format!("Host *\n    IdentityAgent {value}\n"));

        assert_eq!(selection, Some(IdentityAgentSelection::Environment));
    }
}

/// OpenSSH matches the reserved words exactly, so any other spelling is a path.
#[test]
fn test_parse_identity_agent_other_spelling_of_a_reserved_word_is_a_path() {
    for value in ["NONE", "ssh_auth_sock"] {
        let path = parse_socket(&format!("Host *\n    IdentityAgent {value}\n"));

        assert_eq!(path, PathBuf::from(value));
    }
}

#[test]
fn test_parse_identity_agent_case_insensitive() {
    let config = r#"
host *
    identityagent "~/test.sock"
"#;
    assert_eq!(parse_socket(config), PathBuf::from("/home/test/test.sock"));
}

/// OpenSSH keeps the first value it reads, whichever scope the value stands in.
#[test]
fn test_parse_identity_agent_uses_the_first_value_in_the_file() {
    for config in [
        "IdentityAgent /first/sock\nHost *\n    IdentityAgent /second/sock\n",
        "Host *\n    IdentityAgent /first/sock\n    IdentityAgent /second/sock\n",
        "Host *\n    IdentityAgent /first/sock\nHost *\n    IdentityAgent none\n",
        "Host work\n    IdentityAgent /work/sock\nHost *\n    IdentityAgent /first/sock\n",
    ] {
        assert_eq!(
            parse_socket(config),
            PathBuf::from("/first/sock"),
            "{config}"
        );
    }
}

#[test]
fn test_parse_identity_agent_first_none_disables_a_later_socket() {
    let selection = parse_selection("IdentityAgent none\nHost *\n    IdentityAgent /later/sock\n");

    assert_eq!(selection, Some(IdentityAgentSelection::Disabled));
}

#[test]
fn test_parse_identity_agent_with_comments() {
    let config = r#"
# This is a comment
Host *
    # Another comment
    IdentityAgent "~/test.sock"  # Inline comment
"#;
    assert_eq!(parse_socket(config), PathBuf::from("/home/test/test.sock"));
}

#[test]
fn test_parse_identity_agent_single_quotes() {
    let config = r#"
Host *
    IdentityAgent '~/test.sock'
"#;
    assert_eq!(parse_socket(config), PathBuf::from("/home/test/test.sock"));
}

#[test]
fn test_parse_identity_agent_no_quotes() {
    let config = r#"
Host *
    IdentityAgent ~/test.sock
"#;
    assert_eq!(parse_socket(config), PathBuf::from("/home/test/test.sock"));
}

#[test]
fn test_parse_identity_agent_multiple_host_blocks() {
    let config = r#"
Host example.com
    IdentityAgent /other/sock

Host *
    IdentityAgent "~/host_star/sock"
"#;
    let path = parse_socket(config);
    assert!(path.to_string_lossy().contains("host_star"));
}

/// An agent named inside a block for one host says nothing about the hosts
/// kapsaro signs for, so nothing is resolved from it.
#[test]
fn test_parse_identity_agent_ignores_a_specific_host_block() {
    let config = r#"
Host work-server
    IdentityAgent /work/sock
"#;
    assert_eq!(parse_selection(config), None);
}

/// `HostName` opens no block. Reading it as one would end the `Host *` block it
/// stands in and lose that block's agent.
#[test]
fn test_parse_identity_agent_reads_host_star_past_a_hostname_line() {
    let config = r#"
Host github.com
    IdentityAgent /other/sock
Host *
    HostName example.com
    IdentityAgent "~/host_star/sock"
"#;
    let path = parse_socket(config);
    assert!(path.to_string_lossy().contains("host_star"));
}

/// Keywords are matched without regard to case, so a lower-case `host *` ends the
/// block before it and its agent is read.
#[test]
fn test_parse_identity_agent_reads_a_lowercase_host_star_block() {
    let config = r#"
Host github.com
    IdentityAgent /other/sock
host *
    IdentityAgent "~/host_star/sock"
"#;
    let path = parse_socket(config);
    assert!(path.to_string_lossy().contains("host_star"));
}

#[test]
fn test_parse_identity_agent_not_found() {
    let config = r#"
Host example.com
    User alice
"#;
    assert_eq!(parse_selection(config), None);
}
