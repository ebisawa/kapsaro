// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Public key document builders used during key generation.

use crate::crypto::sign::{sign_detached_bytes, SigningKey};
use crate::feature::key::ssh_binding::SshBindingContext;
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::jcs;
use crate::format::kid::derive_protected_kid;
use crate::format::public_key::{build_attestation_body_bytes, AttestationBodyInput};
use crate::format::signature::encode_signature;
use crate::io::ssh::protocol::constants as ssh;
use crate::io::ssh::SshError;
use crate::model::public_key::{
    Attestation, BindingClaims, GithubAccount, IdentityKeys, PublicKey, PublicKeyParts,
    PublicKeyProtected,
};
use crate::support::kid::format_kid_display;
use crate::Result;

use tracing::debug;

/// Parameters for building a public key.
pub struct PublicKeyDocumentParams<'a> {
    pub member_handle: &'a str,
    pub keys: IdentityKeys,
    pub binding_claims: Option<BindingClaims>,
    pub attestation: Attestation,
    pub created_at: &'a str,
    pub expires_at: &'a str,
    pub sig_sk: &'a SigningKey,
}

pub fn build_binding_claims(github_account: Option<GithubAccount>) -> Option<BindingClaims> {
    github_account.map(|github_account| BindingClaims {
        github_account: Some(github_account),
    })
}

/// Build public key with self-signature.
pub fn build_public_key(params: &PublicKeyDocumentParams<'_>) -> Result<PublicKey> {
    let mut protected = PublicKey::new(PublicKeyParts {
        subject_handle: params.member_handle.to_string(),
        kid: String::new(),
        keys: params.keys.clone(),
        binding_claims: params.binding_claims.clone(),
        attestation: params.attestation.clone(),
        expires_at: params.expires_at.to_string(),
        created_at: Some(params.created_at.to_string()),
        signature: String::new(),
    })
    .protected;
    protected.kid = derive_protected_kid(&protected)?;

    let signature = sign_protected_self_signature(&protected, params.sig_sk)?;

    Ok(PublicKey {
        protected,
        signature,
    })
}

/// Sign the canonical protected part with the key the document publishes.
fn sign_protected_self_signature(
    protected: &PublicKeyProtected,
    sig_sk: &SigningKey,
) -> Result<String> {
    let protected_jcs = jcs::normalize(protected)?;
    if tracing::enabled!(tracing::Level::DEBUG) {
        let kid_display =
            format_kid_display(&protected.kid).unwrap_or_else(|_| protected.kid.clone());
        debug!(
            "[CRYPTO] {}: sign_detached_bytes (kid: {})",
            sig_sk.kind().wire_name(),
            kid_display
        );
    }
    Ok(encode_signature(&sign_detached_bytes(
        &protected_jcs,
        sig_sk,
    )?))
}

/// Build attestation for identity keys.
pub fn build_attestation(
    ssh_binding: &SshBindingContext,
    input: &AttestationBodyInput<'_>,
) -> Result<Attestation> {
    let body = build_attestation_body_bytes(input)?;

    let raw_sig = ssh_binding
        .backend
        .sign_sshsig(ssh::ATTESTATION_NAMESPACE, &ssh_binding.public_key, &body)
        .map_err(|e| {
            crate::Error::from(SshError::build_operation_failed_error_with_source(
                format!("Failed to sign attestation: {}", e),
                e,
            ))
        })?;

    let sig_b64url = encode_base64url_nopad(raw_sig.as_bytes());

    Ok(Attestation {
        method: ssh::ATTESTATION_METHOD_SSH_SIGN.to_string(),
        pub_: ssh_binding.public_key.clone(),
        sig: sig_b64url,
    })
}
