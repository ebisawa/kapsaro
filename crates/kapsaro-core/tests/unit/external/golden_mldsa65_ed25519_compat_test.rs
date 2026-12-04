// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Backward compatibility checks against artifacts recorded by the first build
//! that writes composite signing keys. The shared checks live in the golden fixture helper.

use crate::test_utils::golden_fixture;

const FIXTURE: &str = "mldsa65_ed25519";

#[test]
fn test_golden_mldsa65_ed25519_file_enc_verifies_and_decrypts() {
    golden_fixture::check_file_enc_verifies_and_decrypts(FIXTURE);
}

#[test]
fn test_golden_mldsa65_ed25519_kv_enc_verifies_and_decrypts() {
    golden_fixture::check_kv_enc_verifies_and_decrypts(FIXTURE);
}

#[test]
fn test_golden_mldsa65_ed25519_key_context_resolves_the_recorded_kid() {
    golden_fixture::check_key_context_resolves_the_recorded_kid(FIXTURE);
}
