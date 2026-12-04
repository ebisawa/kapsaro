// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Trust Store document verification.

use crate::crypto::sign::{verify_detached_signature, SigPublicKey};
use crate::error::codes::TRUST_SIGNER_KEY_MISSING_RECOVERY;
use crate::error::codes::{
    RECIPIENT_SET_DUPLICATE_SID_RULE, TRUST_DUPLICATE_KID_RULE, TRUST_FORMAT_MISMATCH_RULE,
    TRUST_KID_MISMATCH_RULE, TRUST_OWNER_MISMATCH_RULE, TRUST_TIMESTAMP_INVALID_RULE,
    TRUST_TIMESTAMP_NOT_UTC_RULE,
};
use crate::feature::trust::recipient_sets::validate_recipient_set_record;
use crate::feature::trust::signer_keys::{build_signer_key_recovery_hint, SignerKeySnapshot};
use crate::feature::verify::public_key::{
    decode_verified_sig_public_key, verify_public_key_for_verification_context,
    TRUST_STORE_KEYSTORE_PUBLIC_KEY_CONTEXT,
};
use crate::format::schema::validator::load_embedded_trust_validator;
use crate::format::signature::{enforce_signature_alg_for_signer, SigAlg};
use crate::format::trust_store::build_trust_store_signature_bytes;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::public_key::{PublicKey, VerifiedSigningPublicKey};
use crate::model::trust_store::{TrustStoreDocument, TrustStoreSignature};
use crate::model::trust_store_verified::{TrustStoreVerificationProof, VerifiedTrustStore};
use crate::model::wire::format::LOCAL_TRUST_V1;
use crate::{Error, Result};
use std::collections::HashSet;
use std::path::Path;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Verify a Trust Store document and return a verified wrapper.
///
/// Checks the trust store signature, signer key, owner, and known key integrity.
/// The signer key comes from a snapshot taken beforehand rather than from the
/// keystore, so verification holds no lock of its own.
/// 1. JSON Schema validity
/// 2. signer public key is taken from the snapshot by owner_handle + kid
/// 3. format == LOCAL_TRUST_V1
/// 4. signer public key is a valid PublicKey
/// 5. Cryptographic signature verification
/// 6. signature.kid == signer_public_key.protected.kid
/// 7. signer_public_key.protected.subject_handle == protected.owner_handle
/// 8. known_keys[] kid uniqueness
/// 9. recipient_sets[] integrity
/// 10. Timestamp format validation (RFC 3339 UTC 'Z')
pub(crate) fn verify_trust_store(
    doc: &TrustStoreDocument,
    signer_keys: &SignerKeySnapshot,
) -> Result<VerifiedTrustStore> {
    validate_schema(doc)?;
    validate_format(doc)?;
    let signer_public_key = resolve_signer_public_key(doc, signer_keys)?;
    // Outside the wraps below so the rule reaches the caller, and before any
    // signature is verified.
    enforce_signature_alg_for_signer(&doc.signature.alg, &signer_public_key)?;
    let verified_signer_public_key = verify_signer_public_key(&signer_public_key)?;
    let sig_public_key = decode_verified_sig_public_key(&verified_signer_public_key)?;
    verify_trust_store_signature(doc, &sig_public_key)?;
    validate_kid_match(doc, &signer_public_key)?;
    validate_owner_match(doc, &signer_public_key)?;
    validate_signer_independent_content(doc)?;

    let proof = TrustStoreVerificationProof::new(doc.protected.owner_handle.clone());
    Ok(VerifiedTrustStore::new(doc.clone(), proof))
}

/// Validate the parts of a Trust Store document that do not depend on the signer
/// key: known key uniqueness, recipient sets and timestamps.
fn validate_signer_independent_content(doc: &TrustStoreDocument) -> Result<()> {
    validate_known_keys_uniqueness(doc)?;
    validate_recipient_sets(doc)?;
    validate_timestamps(doc)
}

fn validate_schema(doc: &TrustStoreDocument) -> Result<()> {
    let validator = load_embedded_trust_validator()?;
    let value = serde_json::to_value(doc).map_err(|e| {
        Error::build_parse_error_with_source(
            format!(
                "Failed to serialize trust store for schema validation: {}",
                e
            ),
            e,
        )
    })?;
    validator.validate_trust_store(&value)
}

fn validate_format(doc: &TrustStoreDocument) -> Result<()> {
    if doc.protected.format != LOCAL_TRUST_V1 {
        return Err(Error::build_verification_error(
            TRUST_FORMAT_MISMATCH_RULE.to_string(),
            format!(
                "Expected format '{}', got '{}'",
                LOCAL_TRUST_V1, doc.protected.format
            ),
        ));
    }
    Ok(())
}

/// Take the signer's public half out of the snapshot the caller read beforehand.
///
/// The snapshot holds one member's key, so a document naming another owner is
/// rejected here rather than silently verified against a key that never
/// belonged to it.
fn resolve_signer_public_key(
    doc: &TrustStoreDocument,
    signer_keys: &SignerKeySnapshot,
) -> Result<PublicKey> {
    let owner = MemberHandle::try_from(doc.protected.owner_handle.clone())?;
    if &owner != signer_keys.owner() {
        return Err(build_snapshot_owner_mismatch_error(
            &owner,
            signer_keys.owner(),
        ));
    }
    let kid = Kid::from_canonical(doc.signature.kid.clone())?;
    signer_keys
        .find(&kid)
        .cloned()
        .ok_or_else(|| build_missing_signer_key_error(signer_keys.keystore_root(), &owner, &kid))
}

fn build_snapshot_owner_mismatch_error(owner: &MemberHandle, expected: &MemberHandle) -> Error {
    Error::build_verification_error(
        TRUST_OWNER_MISMATCH_RULE.to_string(),
        format!(
            "protected.owner_handle '{}' != signer key owner '{}'",
            owner, expected
        ),
    )
}

/// Report a signer key the keystore no longer holds, recovery first.
///
/// Nothing about the stored document was refused here: the key it names is
/// simply not in the keystore, which is the same shape of condition as a
/// keystore that is not there at all and is reported the same way. Verification
/// only needs the signer's public half, so restoring the exported public key is
/// enough to get the stored approvals back; the operator is shown that route
/// before anything proposes discarding them.
fn build_missing_signer_key_error(keystore_root: &Path, owner: &MemberHandle, kid: &Kid) -> Error {
    Error::build_invalid_operation_error(format!(
        "Trust store signer key '{}' for member '{}' is unavailable, so the stored approvals \
         cannot be verified. {}",
        kid,
        owner,
        build_signer_key_recovery_hint(keystore_root, owner, kid)
    ))
    .with_recovery(TRUST_SIGNER_KEY_MISSING_RECOVERY)
}

fn verify_signer_public_key(signer_public_key: &PublicKey) -> Result<VerifiedSigningPublicKey> {
    verify_public_key_for_verification_context(
        signer_public_key,
        TRUST_STORE_KEYSTORE_PUBLIC_KEY_CONTEXT,
    )
    .map_err(|e| {
        Error::build_crypto_error_with_source(
            "Trust store keystore public key verification failed",
            e,
        )
    })
    .map(|verified| verified.verified_public_key)
}

fn verify_trust_store_signature(doc: &TrustStoreDocument, public_key: &SigPublicKey) -> Result<()> {
    let canonical = build_trust_store_signature_bytes(&doc.protected)?;
    verify_trust_store_bytes(&canonical, public_key, &doc.signature).map_err(|e| {
        Error::build_crypto_error_with_source("Trust store signature verification failed", e)
    })
}

/// Verify trust-store bytes against the wire signature DTO.
pub fn verify_trust_store_bytes(
    canonical_bytes: &[u8],
    public_key: &SigPublicKey,
    signature: &TrustStoreSignature,
) -> Result<()> {
    let alg = SigAlg::parse(&signature.alg)?.enforce_key_kind(public_key.kind(), &signature.kid)?;
    let signature_bytes = alg.decode_sig(&signature.sig)?;
    verify_detached_signature(canonical_bytes, public_key, &signature_bytes)
}

fn validate_kid_match(doc: &TrustStoreDocument, signer_public_key: &PublicKey) -> Result<()> {
    if doc.signature.kid != signer_public_key.protected.kid {
        return Err(Error::build_verification_error(
            TRUST_KID_MISMATCH_RULE.to_string(),
            format!(
                "signature.kid '{}' != keystore public key kid '{}'",
                doc.signature.kid, signer_public_key.protected.kid
            ),
        ));
    }
    Ok(())
}

fn validate_owner_match(doc: &TrustStoreDocument, signer_public_key: &PublicKey) -> Result<()> {
    if signer_public_key.protected.subject_handle != doc.protected.owner_handle {
        return Err(Error::build_verification_error(
            TRUST_OWNER_MISMATCH_RULE.to_string(),
            format!(
                "keystore public key member_handle '{}' != protected.owner_handle '{}'",
                signer_public_key.protected.subject_handle, doc.protected.owner_handle
            ),
        ));
    }
    Ok(())
}

fn validate_known_keys_uniqueness(doc: &TrustStoreDocument) -> Result<()> {
    let mut seen_kids = HashSet::new();
    for key in &doc.protected.known_keys {
        if !seen_kids.insert(&key.kid) {
            return Err(Error::build_verification_error(
                TRUST_DUPLICATE_KID_RULE.to_string(),
                format!("Duplicate kid '{}' in known_keys", key.kid),
            ));
        }
    }
    Ok(())
}

fn validate_recipient_sets(doc: &TrustStoreDocument) -> Result<()> {
    let mut seen_sids = HashSet::new();
    for record in &doc.protected.recipient_sets {
        if !seen_sids.insert(&record.sid) {
            return Err(Error::build_verification_error(
                RECIPIENT_SET_DUPLICATE_SID_RULE.to_string(),
                format!("Duplicate sid '{}' in recipient_sets", record.sid),
            ));
        }
        validate_recipient_set_record(record)?;
    }
    Ok(())
}

fn validate_timestamps(doc: &TrustStoreDocument) -> Result<()> {
    validate_utc_timestamp(&doc.protected.created_at, "created_at")?;
    validate_utc_timestamp(&doc.protected.updated_at, "updated_at")?;
    for key in &doc.protected.known_keys {
        validate_utc_timestamp(&key.approved_at, "known_keys[].approved_at")?;
    }
    for record in &doc.protected.recipient_sets {
        validate_utc_timestamp(&record.approved_at, "recipient_sets[].approved_at")?;
    }
    Ok(())
}

fn validate_utc_timestamp(ts: &str, field: &str) -> Result<()> {
    if !ts.ends_with('Z') {
        return Err(Error::build_verification_error(
            TRUST_TIMESTAMP_NOT_UTC_RULE.to_string(),
            format!("{} must end with 'Z' (UTC): '{}'", field, ts),
        ));
    }
    OffsetDateTime::parse(ts, &Rfc3339).map_err(|e| {
        Error::build_verification_error(
            TRUST_TIMESTAMP_INVALID_RULE.to_string(),
            format!(
                "{} must be a valid RFC 3339 UTC timestamp: '{}' ({})",
                field, ts, e
            ),
        )
    })?;
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_trust_verification_test.rs"]
mod feature_trust_verification_test;
