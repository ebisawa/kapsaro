// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Backward compatibility checks against artifacts recorded by kapsaro 0.99.
//! The shared checks live in the golden fixture helper.

use crate::test_utils::golden_fixture;

const FIXTURE: &str = "v0.99";

#[test]
fn test_golden_file_enc_verifies_and_decrypts() {
    golden_fixture::check_file_enc_verifies_and_decrypts(FIXTURE);
}

#[test]
fn test_golden_kv_enc_verifies_and_decrypts() {
    golden_fixture::check_kv_enc_verifies_and_decrypts(FIXTURE);
}

#[test]
fn test_golden_key_context_resolves_the_recorded_kid() {
    golden_fixture::check_key_context_resolves_the_recorded_kid(FIXTURE);
}
