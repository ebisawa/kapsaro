// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Verifying key construction for signature verification.

use crate::crypto::sign::SigPublicKey;
use crate::format::signature::enforce_signature_alg_for_signer;
use crate::model::public_key::PublicKey;
use crate::model::signature::ArtifactSignature;
use crate::model::verification::VerifyingKeySource;
use crate::support::kid::format_kid_display_lossy;
use crate::{Error, Result};

use super::public_key::{
    decode_verified_sig_public_key, verify_public_key_for_verification_context,
    EMBEDDED_SIGNER_PUB_CONTEXT,
};

/// Result of building a verifying key from a signature
#[derive(Debug)]
pub struct SignatureVerificationKey {
    pub sig_public_key: SigPublicKey,
    pub member_handle: String,
    pub source: VerifyingKeySource,
    pub warnings: Vec<String>,
    pub public_key: PublicKey,
}

/// Build a verifying key from a signature's embedded signer_pub.
///
/// Expired keys are allowed for verification but generate a warning.
///
/// The signature algorithm is held against the kind of the signer's key first,
/// outside the wrap that the document verification errors get, so a mismatch
/// reaches the caller with its own rule and before anything of the signer's
/// statement is verified.
pub fn build_verifying_key_from_signature(
    signature: &ArtifactSignature,
) -> Result<SignatureVerificationKey> {
    enforce_signature_alg_for_signer(&signature.alg, &signature.signer_pub)?;
    build_verifying_key(
        &signature.signer_pub,
        &signature.kid,
        VerifyingKeySource::SignerPubEmbedded,
        "signer_pub embedded",
    )
}

fn build_verifying_key(
    public_key: &PublicKey,
    expected_kid: &str,
    source: VerifyingKeySource,
    source_label: &str,
) -> Result<SignatureVerificationKey> {
    let verified =
        verify_public_key_for_verification_context(public_key, EMBEDDED_SIGNER_PUB_CONTEXT)
            .map_err(|e| {
                Error::build_crypto_error_with_source(
                    format!("PublicKey document verification failed ({})", source_label),
                    e,
                )
            })?;

    let doc = verified.verified_public_key.document();
    if expected_kid != doc.protected.kid {
        return Err(Error::build_crypto_error(format!(
            "kid mismatch: signature.kid '{}' != signer_pub.protected.kid '{}'",
            format_kid_display_lossy(expected_kid),
            format_kid_display_lossy(&doc.protected.kid)
        )));
    }

    Ok(SignatureVerificationKey {
        sig_public_key: decode_verified_sig_public_key(&verified.verified_public_key)?,
        member_handle: doc.protected.subject_handle.clone(),
        source,
        warnings: verified.warnings,
        public_key: public_key.clone(),
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_verify_verifying_key_internal_test.rs"]
mod feature_verify_verifying_key_internal_test;

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_verify_verifying_key_test.rs"]
mod feature_verify_verifying_key_test;
