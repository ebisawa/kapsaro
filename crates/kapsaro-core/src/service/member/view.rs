// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Builds member view types from a verified public key document.
//! Any verification warning marks the document as expired for display purposes.

use crate::io::ssh::protocol::build_sha256_fingerprint;
use crate::model::public_key::PublicKey;
use crate::service::errors::serialize_to_json_value;
use crate::Result;

use super::types::{
    MemberDocumentStatus, MemberDocumentView, MemberGithubClaim, MemberListEntry,
    MemberVerificationResult,
};

pub fn build_member_list_entry(public_key: PublicKey) -> Result<MemberListEntry> {
    Ok(MemberListEntry {
        member_handle: public_key.protected.subject_handle.clone(),
        kid: public_key.protected.kid.clone(),
        document: serialize_to_json_value(&public_key)?,
    })
}

pub fn build_member_document_view(
    public_key: PublicKey,
    verification_warnings: Vec<String>,
) -> Result<MemberDocumentView> {
    let ssh_attestation_fingerprint =
        build_sha256_fingerprint(&public_key.protected.attestation.pub_)?;

    Ok(MemberDocumentView {
        member_handle: public_key.protected.subject_handle.clone(),
        kid: public_key.protected.kid.clone(),
        expires_at: public_key.protected.expires_at.clone(),
        created_at: public_key.protected.created_at.clone(),
        kem_algorithm: public_key.protected.keys.kem.suite_name().to_string(),
        sig_algorithm: public_key.protected.keys.sig.scheme_name().to_string(),
        ssh_attestation_fingerprint,
        github_claim: build_member_github_claim(&public_key),
        verification_status: build_member_document_status(&verification_warnings),
        verification_warnings,
        document: serialize_to_json_value(&public_key)?,
    })
}

fn build_member_document_status(verification_warnings: &[String]) -> MemberDocumentStatus {
    if verification_warnings.is_empty() {
        MemberDocumentStatus::Valid
    } else {
        MemberDocumentStatus::Expired
    }
}

fn build_member_github_claim(public_key: &PublicKey) -> Option<MemberGithubClaim> {
    public_key
        .protected
        .binding_claims
        .as_ref()
        .and_then(|claims| claims.github_account.as_ref())
        .map(|account| MemberGithubClaim {
            id: account.id,
            login: account.login.clone(),
        })
}

pub fn build_member_verification_result(
    result: crate::io::verify_online::VerificationResult,
) -> MemberVerificationResult {
    let verified = result.is_verified();
    MemberVerificationResult {
        member_handle: result.member_handle,
        verified,
        message: result.message,
        fingerprint: result.fingerprint,
        matched_key_id: result.matched_key_id,
    }
}
