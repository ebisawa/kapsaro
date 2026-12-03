// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests that an output past the limits readers enforce is refused before it replaces a stored artifact.

use super::{ensure_readable_output, ensure_size_within};
use crate::service::artifact::verified::EncArtifactKind;

#[test]
fn test_size_within_the_limit_is_accepted_and_one_byte_past_it_is_refused() {
    assert!(ensure_size_within(100, 100, "kv-enc artifact").is_ok());
    let error = ensure_size_within(101, 100, "kv-enc artifact").unwrap_err();
    let message = error.to_string();
    assert!(message.contains("101 bytes > 100 bytes"), "{message}");
    assert!(
        message.contains("existing file is left unchanged"),
        "{message}"
    );
}

#[test]
fn test_output_of_the_wrong_format_is_refused() {
    assert!(ensure_readable_output(EncArtifactKind::File, ":KAPSARO_KV 1\n").is_err());
    assert!(ensure_readable_output(EncArtifactKind::Kv, "{}").is_err());
}
