// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! File-enc signature verification.

use super::{append_operational_signer_expiry_warning, SignatureVerificationReport};
use crate::error::codes::SCHEMA_INVALID_RULE;
use crate::feature::envelope::signature::verify_file_signature;
use crate::format::content::FileEncContent;
use crate::format::wrap::validate_wrap_items;
use crate::model::file_enc::FileEncDocument;
use crate::model::file_enc::FileEncDocumentProtected;
use crate::model::file_enc::VerifiedFileEncDocument;
use crate::model::signature::ArtifactSignature;
use crate::{Error, Result};

use super::report::build_signature_verification_report;
use super::signature::verify_signature_with_loaded_key;
use super::verifying_key::{build_verifying_key_from_signature, SignatureVerificationKey};

/// Parse and verify file-enc content.
pub fn verify_file_content(content: &FileEncContent) -> Result<VerifiedFileEncDocument> {
    let doc = content.parse()?;
    verify_file_document(&doc)
}

/// Parse and verify file-enc content with operational expired-key policy.
pub fn verify_file_content_for_operation(
    content: &FileEncContent,
    allow_expired_key: bool,
) -> Result<VerifiedFileEncDocument> {
    let mut verified = verify_file_content(content)?;
    append_operational_signer_expiry_warning(verified.proof_mut(), allow_expired_key)?;
    Ok(verified)
}

/// Verify signature of FileEncDocument and return report for display.
pub fn verify_file_document_report(doc: &FileEncDocument) -> SignatureVerificationReport {
    let signature = &doc.signature;
    let protected = doc.extract_protected_for_signing();
    build_signature_verification_report(build_verifying_key_from_signature(signature), |loaded| {
        verify_loaded_file_signature(protected, signature, loaded)
    })
}

/// Verify signature of FileEncDocument and return VerifiedFileEncDocument wrapper.
///
/// Returns `Ok(VerifiedFileEncDocument)` if the signature is valid and the outer sid
/// equals the payload sid, error otherwise.
pub fn verify_file_document(doc: &FileEncDocument) -> Result<VerifiedFileEncDocument> {
    validate_wrap_items(&doc.protected.wrap, "Document")?;
    let signature = &doc.signature;
    let protected = doc.extract_protected_for_signing();
    let proof = verify_signature_with_loaded_key(signature, |loaded| {
        verify_loaded_file_signature(protected, signature, loaded)
    })?;
    validate_sid_consistency(doc)?;

    Ok(VerifiedFileEncDocument::new(doc.clone(), proof))
}

/// Reject a document whose outer and payload session ids disagree.
fn validate_sid_consistency(doc: &FileEncDocument) -> Result<()> {
    let outer = doc.protected.sid;
    let payload = doc.protected.payload.protected.sid;
    if outer == payload {
        return Ok(());
    }
    Err(Error::build_verification_error(
        SCHEMA_INVALID_RULE.to_string(),
        format!("SID mismatch: payload.protected.sid ({payload}) != protected.sid ({outer})"),
    ))
}

fn verify_loaded_file_signature(
    protected: &FileEncDocumentProtected,
    signature: &ArtifactSignature,
    loaded: &SignatureVerificationKey,
) -> Result<()> {
    verify_file_signature(protected, &loaded.sig_public_key, signature)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_verify_file_operation_test.rs"]
mod feature_verify_file_operation_test;

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_verify_file_limits_test.rs"]
mod feature_verify_file_limits_test;

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_verify_file_sid_test.rs"]
mod feature_verify_file_sid_test;
