// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the advice text a key replacement notice produces for an artifact path.

use super::KeyReplacementNotice;
use std::path::Path;

fn notice(handles: &[&str]) -> KeyReplacementNotice {
    KeyReplacementNotice {
        replaced_recipients: handles.iter().map(|handle| handle.to_string()).collect(),
    }
}

#[test]
fn test_note_names_recipients_history_exposure_and_the_rotation_command() {
    let note = notice(&["alice", "bob"]).note(Path::new("/nonexistent/app.kvenc"));

    assert!(note.starts_with("Note: "), "{note}");
    assert!(
        note.contains("keeps its content key (MK) although the keys of these recipients were replaced: alice, bob."),
        "{note}"
    );
    assert!(
        note.contains("earlier version of this file from Git history"),
        "{note}"
    );
    assert!(
        note.ends_with("run: kapsaro rewrap --rotate-key --target='/nonexistent/app.kvenc'"),
        "{note}"
    );
}
