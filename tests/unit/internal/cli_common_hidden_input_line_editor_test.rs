// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests for the hidden-input line editor state machine.

use super::{EditorStep, LineEditor};

enum Outcome {
    Done(String),
    Cancelled,
    Unfinished,
}

fn parse_editor_input(bytes: &[u8]) -> Outcome {
    let mut editor = LineEditor::new();
    for &byte in bytes {
        match editor.push(byte).expect("valid input must not fail") {
            EditorStep::Continue => {}
            EditorStep::Done(value) => return Outcome::Done(value.expose_secret().to_string()),
            EditorStep::Cancelled => return Outcome::Cancelled,
        }
    }
    Outcome::Unfinished
}

fn assert_done(bytes: &[u8], expected: &str) {
    match parse_editor_input(bytes) {
        Outcome::Done(value) => assert_eq!(value, expected),
        _ => panic!("line must finish with a value"),
    }
}

#[test]
fn test_enter_finishes_line_with_cr_or_lf() {
    assert_done(b"secret\r", "secret");
    assert_done(b"secret\n", "secret");
}

#[test]
fn test_enter_on_empty_buffer_yields_empty_value() {
    assert_done(b"\r", "");
}

#[test]
fn test_backspace_removes_one_ascii_char() {
    assert_done(b"abc\x7fd\r", "abd");
    assert_done(b"abc\x08d\r", "abd");
}

#[test]
fn test_backspace_removes_a_whole_multibyte_char() {
    let mut input = "a日".as_bytes().to_vec();
    input.extend_from_slice(b"\x7fb\r");
    assert_done(&input, "ab");
}

#[test]
fn test_backspace_on_empty_buffer_is_ignored() {
    assert_done(b"\x7f\x7fa\r", "a");
}

#[test]
fn test_ctrl_c_cancels_even_with_buffered_input() {
    assert!(matches!(parse_editor_input(b"abc\x03"), Outcome::Cancelled));
}

#[test]
fn test_ctrl_d_cancels_only_on_empty_buffer() {
    assert!(matches!(parse_editor_input(b"\x04"), Outcome::Cancelled));
    assert_done(b"ab\x04c\r", "ab\x04c");
}

#[test]
fn test_other_control_bytes_are_kept_in_the_value() {
    assert_done(b"a\x01\x1b\x09b\r", "a\x01\x1b\tb");
    assert_done(b"a\x15b\x17c\r", "a\x15b\x17c");
}

#[test]
fn test_incomplete_line_stays_unfinished() {
    assert!(matches!(parse_editor_input(b"abc"), Outcome::Unfinished));
}

#[test]
fn test_editor_invalid_utf8_on_enter_error() {
    let mut editor = LineEditor::new();
    editor.push(0xff).unwrap();
    assert!(editor.push(b'\r').is_err());
}
