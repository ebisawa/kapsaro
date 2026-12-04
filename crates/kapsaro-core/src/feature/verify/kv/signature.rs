// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Verifies a kv-enc document's signature and wrap items, producing a verified document.
//! Loads the signing key from the signature itself and reports failures without raising for report-style callers.

use crate::feature::envelope::signature::verify_kv_signature;
use crate::feature::verify::append_operational_signer_expiry_warning;
use crate::feature::verify::report::{build_error_report, build_signature_verification_report};
use crate::feature::verify::signature::verify_signature_with_loaded_key;
use crate::feature::verify::verifying_key::{
    build_verifying_key_from_signature, SignatureVerificationKey,
};
use crate::feature::verify::SignatureVerificationReport;
use crate::format::content::KvEncContent;
use crate::format::kv::document::parse_kv_document;
use crate::format::wrap::validate_wrap_items;
use crate::model::kv_enc::document::KvEncDocument;
use crate::model::kv_enc::verified::VerifiedKvEncDocument;
use crate::model::signature::ArtifactSignature;
use crate::Result;

pub fn verify_kv_content(content: &KvEncContent) -> Result<VerifiedKvEncDocument> {
    let doc = content.parse()?;
    verify_kv_document(&doc)
}

pub fn verify_kv_content_for_operation(
    content: &KvEncContent,
    allow_expired_key: bool,
) -> Result<VerifiedKvEncDocument> {
    let mut verified = verify_kv_content(content)?;
    append_operational_signer_expiry_warning(verified.proof_mut(), allow_expired_key)?;
    Ok(verified)
}

pub fn verify_kv_document_report(content: &str) -> SignatureVerificationReport {
    match parse_kv_document(content) {
        Ok(doc) => {
            let signature = doc.signature();
            build_signature_verification_report(
                build_verifying_key_from_signature(signature),
                |loaded| verify_loaded_kv_signature(&doc, signature, loaded),
            )
        }
        Err(e) => build_error_report(e.format_user_message().to_string()),
    }
}

pub fn verify_kv_document(doc: &KvEncDocument) -> Result<VerifiedKvEncDocument> {
    validate_wrap_items(&doc.wrap.wrap, "Document")?;
    let signature = doc.signature();
    let proof = verify_signature_with_loaded_key(signature, |loaded| {
        verify_loaded_kv_signature(doc, signature, loaded)
    })?;

    Ok(VerifiedKvEncDocument::new(doc.clone(), proof))
}

fn verify_loaded_kv_signature(
    doc: &KvEncDocument,
    signature: &ArtifactSignature,
    loaded: &SignatureVerificationKey,
) -> Result<()> {
    verify_kv_signature(doc, &loaded.sig_public_key, signature)
}

#[cfg(test)]
#[path = "../../../../tests/unit/internal/feature_verify_kv_signature_test.rs"]
mod feature_verify_kv_signature_test;
