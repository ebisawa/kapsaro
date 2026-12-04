// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Trust Store document signing.

use crate::crypto::sign::{sign_detached_bytes, SigningKey};
use crate::format::signature::{encode_signature, SigAlg};
use crate::format::trust_store::build_trust_store_signature_bytes;
use crate::model::trust_store::{TrustStoreDocument, TrustStoreProtected, TrustStoreSignature};
use crate::Result;

/// Sign trust-store bytes and build the wire signature DTO.
pub fn sign_trust_store_bytes(
    canonical_bytes: &[u8],
    signing_key: &SigningKey,
    signer_kid: &str,
) -> Result<TrustStoreSignature> {
    let sig = encode_signature(&sign_detached_bytes(canonical_bytes, signing_key)?);
    Ok(TrustStoreSignature {
        alg: SigAlg::from_kind(signing_key.kind()).as_str().to_string(),
        kid: signer_kid.to_string(),
        sig,
    })
}

/// Sign a Trust Store protected section and produce a complete document.
pub fn sign_trust_store(
    protected: &TrustStoreProtected,
    signing_key: &SigningKey,
    signer_kid: &str,
) -> Result<TrustStoreDocument> {
    let canonical = build_trust_store_signature_bytes(protected)?;
    let signature = sign_trust_store_bytes(&canonical, signing_key, signer_kid)?;
    Ok(TrustStoreDocument {
        protected: protected.clone(),
        signature,
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_trust_signature_test.rs"]
mod feature_trust_signature_test;
