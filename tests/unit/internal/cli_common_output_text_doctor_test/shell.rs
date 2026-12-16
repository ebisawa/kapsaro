// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use crate::cli::common::output::text::doctor::shell::format_shell_command;
use kapsaro_core::api::doctor::types::ActionWithheld;

const HOME: &str = "/home/alice";

/// Words a shell would split, expand, glob or substitute, and words under the
/// home directory with and without such characters.
fn hostile_words() -> Vec<String> {
    [
        "kapsaro",
        "--home",
        "",
        "two words",
        "it's",
        "$HOME",
        "`id`",
        "$(id)",
        "*.kvenc",
        "a;b",
        "a|b",
        "a&b",
        "~",
        "~alice",
        "=ls",
        "a=b",
        "\"quoted\"",
        "back\\slash",
        "{a,b}",
        "x#y",
        "#comment",
        "!event",
        "caf\u{e9}",
        "/home/alice",
        "/home/alice/.config/kapsaro/keys",
        "/home/alice/it's here",
        "/home/alicex/other",
    ]
    .iter()
    .map(ToString::to_string)
    .collect()
}

/// The words /bin/sh reads back from a command line, one per line.
#[cfg(unix)]
fn split_with_sh(line: &str) -> Vec<String> {
    let script = format!("set -- {line}\nfor word in \"$@\"; do printf '%s\\0' \"$word\"; done");
    let output = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .env("HOME", HOME)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let words = String::from_utf8(output.stdout).unwrap();
    let mut words: Vec<String> = words.split('\0').map(ToString::to_string).collect();
    words.pop();
    words
}

#[cfg(unix)]
#[test]
fn test_doctor_shell_command_reads_back_as_the_same_words() {
    let argv = hostile_words();

    let line = format_shell_command(&argv, Some(Path::new(HOME))).unwrap();

    assert_eq!(split_with_sh(&line), argv, "{line}");
}

#[test]
fn test_doctor_shell_command_writes_safe_home_paths_from_tilde() {
    let argv: Vec<String> = ["chmod", "--", "go-rwx", "/home/alice/.config/kapsaro/keys"]
        .iter()
        .map(ToString::to_string)
        .collect();

    let line = format_shell_command(&argv, Some(Path::new("/home/alice/"))).unwrap();

    assert_eq!(line, "chmod -- go-rwx ~/.config/kapsaro/keys");
}

/// A word holding a control character, or a format character that reorders
/// or hides text, would be shown as something other than what runs.
#[test]
fn test_doctor_shell_command_refuses_words_with_undisplayable_characters() {
    for word in ["a\nb", "a\u{202e}b", "a\u{2066}b", "a\u{200b}b"] {
        let argv = vec!["rm".to_string(), word.to_string()];

        assert_eq!(
            format_shell_command(&argv, None),
            Err(ActionWithheld::UndisplayableCharacters),
            "{word:?}"
        );
    }
}
