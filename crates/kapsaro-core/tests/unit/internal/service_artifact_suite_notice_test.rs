// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the texts a suite notice produces for an artifact path.

use crate::feature::envelope::suite::{MixedSuiteWarning, SuiteNotice};
use std::path::Path;

const PATH: &str = "/nonexistent/app.kvenc";

fn notice(mixed: Option<MixedSuiteWarning>, rotation_advised: bool) -> SuiteNotice {
    SuiteNotice {
        mixed,
        rotation_advised,
    }
}

fn mixed(handles: &[&str], history_exposure: bool) -> MixedSuiteWarning {
    MixedSuiteWarning {
        x25519_recipients: handles.iter().map(|handle| handle.to_string()).collect(),
        history_exposure,
    }
}

#[test]
fn test_no_mixed_warning_produces_no_text() {
    assert!(notice(None, false).warnings(Path::new(PATH)).is_empty());
}

#[test]
fn test_mixed_warning_names_every_x25519_recipient() {
    let warnings = notice(
        Some(mixed(&["bob@example.com", "carol@example.com"], false)),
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
    let warnings = notice(Some(mixed(&["bob@example.com"], true)), false).warnings(Path::new(PATH));
    assert_eq!(warnings.len(), 2);
    assert_eq!(
        warnings[1],
        "Adding X25519 recipients keeps the current content key, so earlier versions of /nonexistent/app.kvenc become decryptable through the new X25519 wraps."
    );
}

#[test]
fn test_warning_paths_spell_out_control_characters() {
    let hostile = Path::new("/nonexistent/a\nWarning: forged\u{1b}[2J.kvenc");
    let warnings = notice(Some(mixed(&["bob@example.com"], true)), false).warnings(hostile);
    for warning in &warnings {
        assert!(!warning.contains('\n') && !warning.contains('\u{1b}'));
        assert!(warning.contains("/nonexistent/a\\nWarning: forged?[2J.kvenc"));
    }
}

#[test]
fn test_rotation_note_names_the_path_to_pass_to_target() {
    let note = notice(None, true).rotation_note(Path::new(PATH)).unwrap();
    assert_eq!(
        note,
        "Note: All recipients of /nonexistent/app.kvenc now use hybrid post-quantum keys. Earlier versions in Git history still hold this content key under X25519 wraps; run 'kapsaro rewrap --rotate-key --target /nonexistent/app.kvenc' to replace it."
    );
    assert_eq!(notice(None, false).rotation_note(Path::new(PATH)), None);
}

#[test]
fn test_rotation_note_spells_out_control_characters_in_the_path() {
    let note = notice(None, true)
        .rotation_note(Path::new("/nonexistent/a\nb\u{1b}.kvenc"))
        .unwrap();
    assert!(!note.contains('\n') && !note.contains('\u{1b}'));
    assert!(note.contains("--target /nonexistent/a\\nb?.kvenc'"));
}
