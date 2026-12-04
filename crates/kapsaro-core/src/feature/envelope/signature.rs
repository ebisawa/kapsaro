// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Envelope artifact signature orchestration.

use crate::crypto::sign::{
    sign_detached_bytes, verify_detached_signature, SigPublicKey, SigningKey,
};
use crate::crypto::types::keys::MacKey;
use crate::feature::context::crypto::SigningContext;
use crate::feature::envelope::key_possession::{
    build_file_key_possession_proof, build_kv_key_possession_proof,
};
use crate::format::signature::{
    build_artifact_signature_input, build_file_artifact_body_bytes, build_kv_artifact_body_bytes,
    build_kv_artifact_body_bytes_from_unsigned, encode_signature, ArtifactBodyBytes, SigAlg,
};
use crate::format::token::TokenCodec;
use crate::model::file_enc::FileEncDocumentProtected;
use crate::model::kv_enc::document::KvEncDocument;
use crate::model::public_key::PublicKey;
use crate::model::signature::ArtifactSignature;
use crate::support::kid::format_kid_half_display_lossy;
use crate::Result;
use tracing::debug;

pub fn sign_file_document(
    protected: &FileEncDocumentProtected,
    mac_key: &MacKey,
    signing_key: &SigningKey,
    signer_kid: &str,
    signer_pub: PublicKey,
) -> Result<ArtifactSignature> {
    let alg = SigAlg::from_kind(signing_key.kind());
    debug!(
        "[CRYPTO] {}: sign_artifact_bytes (kid: {})",
        alg.kind().wire_name(),
        format_kid_half_display_lossy(signer_kid)
    );
    let body_bytes = build_file_artifact_body_bytes(protected)?;
    let mac = build_file_key_possession_proof(&body_bytes, mac_key, signer_kid)?;
    let sig_input =
        build_artifact_signature_input(alg.as_str(), signer_kid, &body_bytes, mac.as_str())?;
    build_artifact_signature(&sig_input, alg, signing_key, signer_kid, signer_pub, mac)
}

pub fn verify_file_signature(
    protected: &FileEncDocumentProtected,
    public_key: &SigPublicKey,
    signature: &ArtifactSignature,
) -> Result<()> {
    let alg = parse_signature_alg_for_key(signature, public_key)?;
    debug!(
        "[VERIFY] {}: verify_artifact_bytes (kid: {})",
        alg.kind().wire_name(),
        format_kid_half_display_lossy(&signature.kid)
    );
    let body_bytes = build_file_artifact_body_bytes(protected)?;
    verify_artifact_signature_bytes(&body_bytes, alg, public_key, signature)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_envelope_signature_test.rs"]
mod feature_envelope_signature_test;

pub(crate) fn sign_kv_document(
    unsigned: &str,
    mac_key: &MacKey,
    signing: &SigningContext<'_>,
    token_codec: TokenCodec,
) -> Result<String> {
    append_kv_signature(unsigned, mac_key, signing, token_codec)
}

fn append_kv_signature(
    unsigned: &str,
    mac_key: &MacKey,
    signing: &SigningContext<'_>,
    token_codec: TokenCodec,
) -> Result<String> {
    let alg = SigAlg::from_kind(signing.signing_key.kind());
    debug!(
        "[CRYPTO] {}: sign_artifact_bytes (kid: {})",
        alg.kind().wire_name(),
        format_kid_half_display_lossy(signing.signer_kid)
    );
    let body_bytes = build_kv_artifact_body_bytes_from_unsigned(unsigned);
    let mac = build_kv_key_possession_proof(&body_bytes, mac_key, signing.signer_kid)?;
    let sig_input = build_artifact_signature_input(
        alg.as_str(),
        signing.signer_kid,
        &body_bytes,
        mac.as_str(),
    )?;
    let signature = build_artifact_signature(
        &sig_input,
        alg,
        signing.signing_key,
        signing.signer_kid,
        signing.signer_pub.clone(),
        mac,
    )?;
    let sig_token = TokenCodec::encode(token_codec, &signature)?;
    Ok(format!("{}:SIG {}\n", unsigned, sig_token))
}

pub fn verify_kv_signature(
    document: &KvEncDocument,
    public_key: &SigPublicKey,
    signature: &ArtifactSignature,
) -> Result<()> {
    let alg = parse_signature_alg_for_key(signature, public_key)?;
    debug!(
        "[VERIFY] {}: verify_artifact_bytes (kid: {})",
        alg.kind().wire_name(),
        format_kid_half_display_lossy(&signature.kid)
    );
    let body_bytes = build_kv_artifact_body_bytes(document);
    verify_artifact_signature_bytes(&body_bytes, alg, public_key, signature)
}

/// Parse `signature.alg` and require it to match the kind of the verifying key.
fn parse_signature_alg_for_key(
    signature: &ArtifactSignature,
    public_key: &SigPublicKey,
) -> Result<SigAlg> {
    SigAlg::parse(&signature.alg)?.enforce_key_kind(public_key.kind(), &signature.kid)
}

fn verify_artifact_signature_bytes(
    body_bytes: &ArtifactBodyBytes,
    alg: SigAlg,
    public_key: &SigPublicKey,
    signature: &ArtifactSignature,
) -> Result<()> {
    let sig_input = build_artifact_signature_input(
        alg.as_str(),
        signature.kid.as_str(),
        body_bytes,
        signature.mac.as_str(),
    )?;
    let signature_bytes = alg.decode_sig(&signature.sig)?;
    verify_detached_signature(&sig_input, public_key, &signature_bytes)
}

fn build_artifact_signature(
    sig_input: &[u8],
    alg: SigAlg,
    signing_key: &SigningKey,
    signer_kid: &str,
    signer_pub: PublicKey,
    mac: crate::model::signature::KeyPossessionProof,
) -> Result<ArtifactSignature> {
    let sig = encode_signature(&sign_detached_bytes(sig_input, signing_key)?);
    Ok(ArtifactSignature {
        alg: alg.as_str().to_string(),
        kid: signer_kid.to_string(),
        signer_pub,
        mac,
        sig,
    })
}
