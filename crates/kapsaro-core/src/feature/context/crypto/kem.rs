// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! KEM key material extraction for verified private-key contexts.
//! Keeps wire decoding near CryptoContext instead of the crypto primitive layer.

use crate::crypto::kem::KemSecretKey;
use crate::format::kem_key::decode_kem_private_key;
use crate::model::verified::VerifiedPrivateKey;
use crate::Result;

/// Decode KEM secret key from a verified private-key document.
pub fn decode_kem_secret_key(private_key: &VerifiedPrivateKey) -> Result<KemSecretKey> {
    let (secret_key, _stored_public_key) =
        decode_kem_private_key(&private_key.document().keys.kem)?;
    Ok(secret_key)
}
