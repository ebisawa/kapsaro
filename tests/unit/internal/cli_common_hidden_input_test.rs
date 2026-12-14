// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests for the confirmed hidden value prompt, driven by an in-memory byte source.

use super::{prompt_confirmed_value, HiddenPrompts};
use kapsaro_core::ErrorKind;

fn prompt_value_from_bytes(input: &[u8]) -> (kapsaro_core::Result<String>, String) {
    let mut reader = input;
    let mut output = Vec::new();
    let prompts = HiddenPrompts {
        entry: "Value: ",
        confirmation: "Confirm value: ",
    };
    let result = prompt_confirmed_value(&mut reader, &mut output, &prompts)
        .map(|v| v.expose_secret().to_string());
    (result, String::from_utf8(output).unwrap())
}

#[test]
fn test_prompt_matching_entries_returns_value_after_two_prompts() {
    let (result, output) = prompt_value_from_bytes(b"s3cret\rs3cret\r");

    assert_eq!(result.unwrap(), "s3cret");
    assert_eq!(output, "Value: \nConfirm value: \n");
}

#[test]
fn test_prompt_mismatching_entries_error() {
    let (result, _) = prompt_value_from_bytes(b"one\rtwo\r");

    assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidArgument);
}

#[test]
fn test_prompt_empty_value_before_confirmation_error() {
    let (result, output) = prompt_value_from_bytes(b"\r");

    assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidArgument);
    assert_eq!(output, "Value: \n");
}

#[test]
fn test_prompt_cancelled_input_error() {
    let cases: [(&[u8], &str); 3] = [
        (b"abc\x03", "Ctrl-C at the first prompt"),
        (b"abc\rab\x03", "Ctrl-C at the confirmation"),
        (b"abc", "end of input"),
    ];
    for (input, scenario) in cases {
        let (result, _) = prompt_value_from_bytes(input);

        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::InvalidOperation,
            "{scenario}: input {input:?}"
        );
    }
}

#[test]
fn test_prompt_editing_applies_before_comparison() {
    let (result, _) = prompt_value_from_bytes(b"abx\x7fc\rabc\r");

    assert_eq!(result.unwrap(), "abc");
}
