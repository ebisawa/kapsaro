// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::{confirm_member_remove_with_reader, format_affected_artifact_line};
use std::io::Cursor;
use std::path::Path;

#[test]
fn test_format_affected_artifact_line_keeps_any_file_name_on_one_line() {
    let line = format_affected_artifact_line(Path::new("secrets/x\u{1b}[2K\ny.kvenc"));

    assert_eq!(line, "  secrets/x?[2K\\ny.kvenc");
}

#[test]
fn test_confirm_member_remove_with_reader_accepts_force() {
    let result = confirm_member_remove_with_reader(
        true,
        "alice@example.com",
        false,
        Cursor::new(Vec::<u8>::new()),
    );

    assert!(result.is_ok());
}

#[test]
fn test_confirm_member_remove_with_reader_rejects_non_interactive_without_force() {
    let error = confirm_member_remove_with_reader(
        false,
        "alice@example.com",
        false,
        Cursor::new(Vec::<u8>::new()),
    )
    .unwrap_err();

    let message = error.format_user_message();
    assert!(message.contains("Member removal requires --force."));
    assert!(message.contains("Reason: non-interactive mode."));
}

#[test]
fn test_confirm_member_remove_with_reader_rejects_interactive_default_no() {
    let error = confirm_member_remove_with_reader(
        false,
        "alice@example.com",
        true,
        Cursor::new(b"\n".to_vec()),
    )
    .unwrap_err();

    assert!(error
        .format_user_message()
        .contains("Member removal cancelled"));
}
