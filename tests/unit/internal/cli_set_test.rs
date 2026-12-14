// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests for the value source decision and for keeping a set value available
//! for every write attempt, including the retry a trust store reset runs.

use super::{copy_set_value, SetValueSource};
use kapsaro_core::api::secret::SecretString;
use kapsaro_core::ErrorKind;

/// A trust store reset runs the write a second time, so the value the command
/// resolved has to still produce the same secret when the retry builds its
/// entry.
#[test]
fn test_set_value_is_copied_again_for_a_retried_write() {
    let value = SecretString::new("s3cret".to_string());

    let first_attempt = copy_set_value(&value);
    let second_attempt = copy_set_value(&value);

    assert_eq!(first_attempt.expose_secret(), "s3cret");
    assert_eq!(second_attempt.expose_secret(), "s3cret");
}

#[test]
fn test_value_source_argument_wins_regardless_of_terminal() {
    for interactive in [true, false] {
        let source = SetValueSource::select(Some("v".to_string()), false, interactive).unwrap();
        assert!(matches!(source, SetValueSource::Argument(v) if v.expose_secret() == "v"));
    }
}

#[test]
fn test_value_source_stdin_flag_selects_stdin_on_terminal() {
    let source = SetValueSource::select(None, true, true).unwrap();

    assert!(matches!(source, SetValueSource::Stdin));
}

#[test]
fn test_value_source_missing_value_on_terminal_selects_prompt() {
    let source = SetValueSource::select(None, false, true).unwrap();

    assert!(matches!(source, SetValueSource::Prompt));
}

#[test]
fn test_value_source_missing_value_without_terminal_error() {
    let error = SetValueSource::select(None, false, false).err().unwrap();

    assert_eq!(error.kind(), ErrorKind::InvalidOperation);
    assert!(error.to_string().contains("non-interactive mode"));
    assert!(error.to_string().contains("--stdin"));
}
