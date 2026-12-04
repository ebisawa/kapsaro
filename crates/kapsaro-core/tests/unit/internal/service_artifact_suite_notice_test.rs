// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the texts a suite notice produces for an artifact path.

use crate::feature::envelope::suite::{MixedSuiteWarning, SuiteNotice};
use std::path::Path;

const PATH: &str = "/nonexistent/app.kvenc";

fn notice(mixed: Option<MixedSuiteWarning>, rotation_advised: bool) -> SuiteNotice {
    SuiteNotice {
        mixed,
        history_exposure: false,
        rotation_advised,
    }
}

fn mixed(handles: &[&str]) -> MixedSuiteWarning {
    MixedSuiteWarning {
        x25519_recipients: handles.iter().map(|handle| handle.to_string()).collect(),
    }
}

fn exposed_notice(mixed: Option<MixedSuiteWarning>) -> SuiteNotice {
    SuiteNotice {
        history_exposure: true,
        ..notice(mixed, false)
    }
}

#[test]
fn test_no_mixed_warning_produces_no_text() {
    assert!(notice(None, false).warnings(Path::new(PATH)).is_empty());
}

#[test]
fn test_mixed_warning_names_every_x25519_recipient() {
    let warnings = notice(
        Some(mixed(&["bob@example.com", "carol@example.com"])),
        false,
    )
    .warnings(Path::new(PATH));
    assert_eq!(
        warnings,
        vec![
            "/nonexistent/app.kvenc is not protected against future quantum attacks because these recipients still use X25519 keys: bob@example.com, carol@example.com"
        ]
    );
}

#[test]
fn test_history_exposure_adds_the_second_sentence() {
    let warnings = exposed_notice(Some(mixed(&["bob@example.com"]))).warnings(Path::new(PATH));
    assert_eq!(warnings.len(), 2);
    assert_eq!(
        warnings[1],
        "Adding X25519 wraps to /nonexistent/app.kvenc keeps its current content key, so earlier versions of it become decryptable through the new X25519 wraps."
    );
}

#[test]
fn test_history_exposure_without_a_mixed_warning_produces_only_the_history_line() {
    let warnings = exposed_notice(None).warnings(Path::new(PATH));
    assert_eq!(
        warnings,
        vec!["Adding X25519 wraps to /nonexistent/app.kvenc keeps its current content key, so earlier versions of it become decryptable through the new X25519 wraps."]
    );
}

#[test]
fn test_warning_paths_spell_out_control_characters() {
    let hostile = Path::new("/nonexistent/a\nWarning: forged\u{1b}[2J.kvenc");
    let warnings = exposed_notice(Some(mixed(&["bob@example.com"]))).warnings(hostile);
    for warning in &warnings {
        assert!(!warning.contains('\n') && !warning.contains('\u{1b}'));
        assert!(warning.contains("/nonexistent/a\\nWarning: forged?[2J.kvenc"));
    }
}

#[test]
fn test_rotation_note_names_the_absolute_path_in_a_quoted_target() {
    let note = notice(None, true).rotation_note(Path::new(PATH)).unwrap();
    assert_eq!(
        note,
        "Note: All recipients of /nonexistent/app.kvenc now use hybrid post-quantum (X-Wing) encryption keys. Earlier versions in Git history still hold this content key under X25519 wraps; to replace it, run: kapsaro rewrap --rotate-key --target='/nonexistent/app.kvenc'"
    );
    assert_eq!(notice(None, false).rotation_note(Path::new(PATH)), None);
}

/// The text after `--target=` of a command, read back as one POSIX word.
fn target_word(note: &str) -> String {
    let command = note.split("run: ").nth(1).expect("note carries a command");
    let value = command
        .strip_prefix("kapsaro rewrap --rotate-key --target=")
        .expect("command ends with the target option");
    unquote_single_word(value)
}

/// Undo single-quote quoting; panics when the value is more than one word.
fn unquote_single_word(value: &str) -> String {
    let mut word = String::new();
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => loop {
                match chars.next().expect("quote is closed") {
                    '\'' => break,
                    inner => word.push(inner),
                }
            },
            '\\' => word.push(chars.next().expect("escape has a target")),
            other => panic!("character {other:?} sits outside the quotes in {value}"),
        }
    }
    word
}

#[test]
fn test_rotation_note_keeps_a_hostile_path_inside_one_shell_word() {
    for name in [
        "a; touch pwned; b.kvenc",
        "a$(touch pwned).kvenc",
        "it's.kvenc",
        "a b  c.kvenc",
        "-rf.kvenc",
        "a`id`.kvenc",
    ] {
        let path = std::path::absolute(Path::new("/nonexistent").join(name)).unwrap();
        let note = notice(None, true).rotation_note(&path).unwrap();
        assert_eq!(target_word(&note), path.to_str().unwrap(), "{name}: {note}");
    }
}

#[test]
fn test_rotation_note_shows_no_command_for_a_path_that_cannot_be_shown_safely() {
    for name in ["a\nb.kvenc", "a\u{1b}[2J.kvenc", "a\u{202e}b.kvenc"] {
        let note = notice(None, true)
            .rotation_note(&Path::new("/nonexistent").join(name))
            .unwrap();
        assert!(!note.contains('\n') && !note.contains('\u{1b}'), "{note}");
        assert!(!note.contains("--target="), "{note}");
        assert!(
            note.ends_with("run kapsaro rewrap --rotate-key with --target naming this file (no command is shown because the path holds bytes that are not valid UTF-8 or contains characters that cannot be displayed safely)"),
            "{note}"
        );
    }
}
