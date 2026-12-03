// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! PrivateKey verification helpers.
//!
//! PrivateKey is authenticated via AEAD with AAD derived from `protected`.
//! This module also checks the local keystore PublicKey/PrivateKey pairing.

use crate::format::kem_key::{decode_kem_private_key, decode_kem_public_key};
use crate::model::private_key::{PrivateKey, PrivateKeyPlaintext};
use crate::model::public_key::PublicKey;
use crate::support::kid::format_kid_display_lossy;
use crate::{Error, Result};
use subtle::ConstantTimeEq;

/// Verify that a PrivateKey document matches its corresponding PublicKey document.
///
/// This is intended for local keystore invariant checks (pairing correctness).
pub fn verify_private_key_matches_public_key(
    private_key: &PrivateKey,
    public_key: &PublicKey,
) -> Result<()> {
    if private_key.protected.subject_handle != public_key.protected.subject_handle {
        return Err(Error::build_verification_error(
            "V-PRIVATEKEY-PUBKEY-MISMATCH",
            format!(
                "PrivateKey subject does not match PublicKey subject.\n\
                 Private subject: {}\n\
                 Public subject: {}",
                private_key.protected.subject_handle, public_key.protected.subject_handle
            ),
        ));
    }

    if private_key.protected.kid != public_key.protected.kid {
        return Err(Error::build_verification_error(
            "V-PRIVATEKEY-PUBKEY-MISMATCH",
            format!(
                "kid mismatch: private.protected.kid '{}' != public.protected.kid '{}'",
                format_kid_display_lossy(&private_key.protected.kid),
                format_kid_display_lossy(&public_key.protected.kid)
            ),
        ));
    }

    // Note: timestamps like created_at/expires_at are intentionally not checked here.
    // They are authenticated within each document, but different generation/encryption steps
    // may legitimately set slightly different timestamps across PublicKey and PrivateKey.

    Ok(())
}

/// Verify that the KEM public key stored in a decrypted PrivateKey is the one its PublicKey publishes.
///
/// The suite is compared first and the key bytes in constant time, so a pair
/// whose halves belong to different keys is refused before it is used.
pub(crate) fn verify_private_kem_matches_public_key(
    plaintext: &PrivateKeyPlaintext,
    public_key: &PublicKey,
) -> Result<()> {
    let (_, stored) = decode_kem_private_key(&plaintext.keys.kem)?;
    let published = decode_kem_public_key(&public_key.protected.keys.kem)?;
    let same_key = stored.kind() == published.kind()
        && bool::from(stored.as_slice().ct_eq(published.as_slice()));
    if same_key {
        return Ok(());
    }
    Err(Error::build_verification_error(
        "V-PRIVATEKEY-PUBKEY-MISMATCH",
        "PrivateKey KEM public key does not match the KEM public key of its PublicKey",
    ))
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_verify_private_key_test.rs"]
mod feature_verify_private_key_test;
