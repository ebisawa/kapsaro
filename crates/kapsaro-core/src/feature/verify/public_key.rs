// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Public key verification.

use crate::crypto::sign::{verify_detached_signature, SigPublicKey};
use crate::error::codes::KID_INVALID_RULE;
use crate::feature::context::expiry::{
    check_key_expiry, enforce_recipient_key_not_expired, KeyExpiryStatus,
};
use crate::format::jcs;
use crate::format::kem_key::decode_kem_public_key;
use crate::format::kid::derive_public_key_kid;
use crate::format::public_key::AttestationBodyInput;
use crate::format::sig_key::decode_sig_public_key;
use crate::format::signature::SigAlg;
use crate::io::ssh::verify::verify_attestation;
use crate::model::public_key::{
    AttestationProof, AttestedKeyStatement, PublicKey, VerifiedPublicKeyAttested,
    VerifiedRecipientKey, VerifiedSigningPublicKey,
};
use crate::model::verification::ExpiryProof;
use crate::model::verification::SelfSignatureProof;
use crate::support::display::sanitize_display_field;
use crate::support::kid::{format_kid_display_lossy, format_kid_half_display_lossy};
use crate::{Error, Result};
use time::OffsetDateTime;
use tracing::debug;

#[derive(Debug, Clone)]
pub struct VerifiedPublicKeyForVerification {
    pub verified_public_key: VerifiedSigningPublicKey,
    pub warnings: Vec<String>,
}

pub(crate) const KEYSTORE_SIBLING_PUBLIC_KEY_CONTEXT: &str = "keystore sibling public.json";
pub(crate) const EMBEDDED_SIGNER_PUB_CONTEXT: &str = "embedded signer_pub";
pub(crate) const WORKSPACE_ACTIVE_MEMBER_RECIPIENT_CONTEXT: &str =
    "workspace active member recipient validation";
pub(crate) const WORKSPACE_ACTIVE_MEMBER_READ_TRUST_CONTEXT: &str = "active member/read trust";
pub(crate) const WORKSPACE_INCOMING_MEMBER_CONTEXT: &str = "workspace incoming member";
pub(crate) const WORKSPACE_MEMBER_FILE_CONTEXT: &str = "workspace member file";
pub(crate) const MEMBER_VERIFICATION_INPUT_CONTEXT: &str = "member verification input public key";
pub(crate) const TRUST_STORE_KEYSTORE_PUBLIC_KEY_CONTEXT: &str = "trust store keystore public key";

fn verify_public_key_self_signature_context(
    public_key: &PublicKey,
    context: &str,
) -> Result<SelfSignatureProof> {
    verify_derived_kid(public_key)?;
    decode_kem_public_key(&public_key.protected.keys.kem)?;
    log_public_key_verification(public_key, context, "self-signature");

    let protected_jcs = jcs::normalize(&public_key.protected).map_err(|e| {
        Error::build_crypto_error_with_source("Failed to normalize PublicKey protected", e)
    })?;
    let sig_public_key = decode_sig_public_key(&public_key.protected.keys.sig)?;
    let signature = SigAlg::from_kind(sig_public_key.kind())
        .decode_sig(&public_key.signature)
        .map_err(|e| {
            Error::build_crypto_error_with_source("Failed to decode PublicKey signature", e)
        })?;

    verify_detached_signature(&protected_jcs, &sig_public_key, &signature).map_err(|e| {
        Error::build_crypto_error_with_source("PublicKey self-signature verification failed", e)
    })?;

    Ok(SelfSignatureProof::new())
}

pub fn verify_public_key_with_attestation_context(
    public_key: &PublicKey,
    context: &str,
) -> Result<VerifiedPublicKeyAttested> {
    Ok(verify_signing_public_key_context(public_key, context)?
        .attested()
        .clone())
}

fn verify_signing_public_key_context(
    public_key: &PublicKey,
    context: &str,
) -> Result<VerifiedSigningPublicKey> {
    let self_signature_proof = verify_public_key_self_signature_context(public_key, context)?;

    // Verify attestation
    log_public_key_verification(public_key, context, "attestation");
    verify_attestation(
        &AttestationBodyInput {
            subject_handle: &public_key.protected.subject_handle,
            keys: &public_key.protected.keys,
            binding_claims: public_key.protected.binding_claims.as_ref(),
            created_at: public_key.protected.created_at.as_deref(),
            expires_at: &public_key.protected.expires_at,
        },
        &public_key.protected.attestation.method,
        &public_key.protected.attestation.pub_,
        &public_key.protected.attestation.sig,
    )?;

    let attested_statement =
        AttestedKeyStatement::new(public_key.protected.keys.clone(), AttestationProof::new());

    let attested = VerifiedPublicKeyAttested::new(
        public_key.clone(),
        self_signature_proof,
        attested_statement,
    );

    Ok(VerifiedSigningPublicKey::new(attested))
}

/// Decode the signing public key of a verified key for signature verification.
pub(crate) fn decode_verified_sig_public_key(
    verified: &VerifiedSigningPublicKey,
) -> Result<SigPublicKey> {
    decode_sig_public_key(&verified.document().protected.keys.sig)
}

pub fn verify_public_key_for_verification_context(
    public_key: &PublicKey,
    context: &str,
) -> Result<VerifiedPublicKeyForVerification> {
    let verified_public_key = verify_signing_public_key_context(public_key, context)?;
    let mut warnings = Vec::new();
    if let Some(warning) = build_public_key_expiry_warning(verified_public_key.attested())? {
        warnings.push(warning);
    }
    Ok(VerifiedPublicKeyForVerification {
        verified_public_key,
        warnings,
    })
}

/// Verify multiple recipient public keys for wrap (encryption) operations.
///
/// Enforces that none of the recipient keys are expired.
/// Returns `VerifiedRecipientKey` which is the only type accepted by wrap functions,
/// providing a compile-time guarantee that expiry has been checked.
pub fn verify_recipient_public_keys(keys: &[PublicKey]) -> Result<Vec<VerifiedRecipientKey>> {
    keys.iter()
        .map(|key| {
            let attested = verify_public_key_with_attestation_context(
                key,
                WORKSPACE_ACTIVE_MEMBER_RECIPIENT_CONTEXT,
            )?;
            enforce_recipient_key_not_expired(&attested)?;
            Ok(VerifiedRecipientKey::new(attested, ExpiryProof::new()))
        })
        .collect()
}

fn log_public_key_verification(public_key: &PublicKey, context: &str, verification_target: &str) {
    debug!(
        "[VERIFY] PublicKey: verify {} ({}, {})",
        verification_target,
        context,
        format_kid_half_display_lossy(&public_key.protected.kid)
    );
}

fn verify_derived_kid(public_key: &PublicKey) -> Result<()> {
    let mut protected_without_kid = serde_json::to_value(&public_key.protected)?;
    let object = protected_without_kid.as_object_mut().ok_or_else(|| {
        Error::build_verification_error(
            KID_INVALID_RULE,
            "PublicKey protected must be a JSON object",
        )
    })?;
    object.remove("kid");

    let derived_kid = derive_public_key_kid(&protected_without_kid)?;
    if public_key.protected.kid != derived_kid {
        return Err(Error::build_verification_error(
            KID_INVALID_RULE,
            format!(
                "PublicKey protected.kid '{}' does not match derived kid '{}'",
                format_kid_display_lossy(&public_key.protected.kid),
                format_kid_display_lossy(&derived_kid)
            ),
        ));
    }

    Ok(())
}

pub(crate) fn build_public_key_expiry_warning(
    doc: &VerifiedPublicKeyAttested,
) -> Result<Option<String>> {
    let doc = doc.document();
    if doc.protected.expires_at.is_empty() {
        return Ok(None);
    }
    match check_key_expiry(&doc.protected.expires_at, OffsetDateTime::now_utc())? {
        KeyExpiryStatus::Valid => Ok(None),
        KeyExpiryStatus::ExpiringSoon {
            expires_at,
            days_remaining,
        } => Ok(Some(format!(
            "PublicKey for '{}' expires in {} days (expires_at: {})",
            sanitize_display_field(&doc.protected.subject_handle),
            days_remaining,
            sanitize_display_field(&expires_at)
        ))),
        KeyExpiryStatus::Expired { expires_at } => Ok(Some(format!(
            "PublicKey for '{}' has expired (expires_at: {})",
            sanitize_display_field(&doc.protected.subject_handle),
            sanitize_display_field(&expires_at)
        ))),
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_verify_public_key_test.rs"]
mod feature_verify_public_key_test;
