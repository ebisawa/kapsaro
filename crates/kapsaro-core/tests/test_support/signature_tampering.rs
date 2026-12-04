// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Helpers that alter an encoded signature or its algorithm identifier.
//! Shared by the crate-private tests that exercise signature verification failures.

use crate::crypto::sign::{SigKeyKind, COMPOSITE_SIGNATURE_SIZE, ED25519_SIGNATURE_SIZE};
use crate::format::codec::base64_public::{decode_base64url_nopad, encode_base64url_nopad};
use crate::model::wire::algorithm::{SIGNATURE_ED25519, SIGNATURE_MLDSA65_ED25519_SHA512};

/// Flip one bit of the byte at `index` in an encoded signature and re-encode it.
pub(crate) fn flip_signature_byte(encoded: &str, index: usize) -> String {
    let mut bytes = decode_base64url_nopad(encoded, "sig").unwrap();
    bytes[index] ^= 0x01;
    encode_base64url_nopad(&bytes)
}

/// The algorithm identifier of the scheme other than `kind`, with a signature
/// string that has exactly the length of that other scheme.
pub(crate) fn other_alg_with_signature_of_its_length(kind: SigKeyKind) -> (&'static str, String) {
    match kind {
        SigKeyKind::Ed25519 => (
            SIGNATURE_MLDSA65_ED25519_SHA512,
            encode_base64url_nopad(&[0u8; COMPOSITE_SIGNATURE_SIZE]),
        ),
        SigKeyKind::MlDsa65Ed25519 => (
            SIGNATURE_ED25519,
            encode_base64url_nopad(&[0u8; ED25519_SIGNATURE_SIZE]),
        ),
    }
}
