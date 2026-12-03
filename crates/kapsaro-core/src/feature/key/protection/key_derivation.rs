// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! SSH key derivation for PrivateKey protection

use crate::crypto::kdf;
use crate::crypto::types::data::{Ikm, Info};
use crate::crypto::types::keys::XChaChaKey;
use crate::crypto::types::primitives::HkdfSalt;
use crate::io::ssh::backend::SignatureBackend;
use crate::io::ssh::protocol::constants as ssh;
use crate::io::ssh::protocol::types::Ed25519RawSignature;
use crate::io::ssh::verify::verify_sshsig_raw_signature;
use crate::model::wire::context;
use crate::support::kid::format_kid_half_display_lossy;
use crate::Result;
use tracing::debug;

const NON_DETERMINISTIC_SIGNATURE_MESSAGE: &str =
    "Non-deterministic signature detected: same input produced different signatures";

pub(super) struct PrivateKeyUseKey {
    pub(super) enc_key: XChaChaKey,
    pub(super) raw_sig: Ed25519RawSignature,
}

/// Build sign_message for SSH signature.
pub fn build_sign_message(ikm_salt_b64: &str) -> String {
    format!(
        "{}\n{}",
        context::SSHSIG_MESSAGE_PREFIX_PRIVATE_KEY_PROTECTION_V1,
        ikm_salt_b64
    )
}

/// Derive encryption key for a PrivateKey using SSH signature
pub fn derive_key_from_ssh(
    kid: &str,
    ikm_salt_b64: &str,
    hkdf_salt: &HkdfSalt,
    backend: &dyn SignatureBackend,
    ssh_pubkey: &str,
) -> Result<XChaChaKey> {
    let message = build_sign_message(ikm_salt_b64);
    let raw_sig = sign_for_private_key_encryption(kid, backend, ssh_pubkey, message.as_bytes())?;
    derive_key_from_raw_signature(kid, &raw_sig, hkdf_salt)
}

pub(super) fn derive_key_for_private_key_use(
    kid: &str,
    ikm_salt_b64: &str,
    hkdf_salt: &HkdfSalt,
    backend: &dyn SignatureBackend,
    ssh_pubkey: &str,
) -> Result<PrivateKeyUseKey> {
    let message = build_sign_message(ikm_salt_b64);
    let raw_sig = sign_for_private_key_use(kid, backend, ssh_pubkey, message.as_bytes())?;
    let enc_key = derive_key_from_raw_signature(kid, &raw_sig, hkdf_salt)?;
    Ok(PrivateKeyUseKey { enc_key, raw_sig })
}

pub(super) fn enforce_private_key_use_signature_determinism(
    kid: &str,
    ikm_salt_b64: &str,
    backend: &dyn SignatureBackend,
    ssh_pubkey: &str,
    expected_raw_sig: &Ed25519RawSignature,
) -> Result<()> {
    let message = build_sign_message(ikm_salt_b64);
    debug!(
        "[CRYPTO] SSH: sign_sshsig retry diagnosis (kid: {})",
        format_kid_half_display_lossy(kid)
    );
    let retry_sig = backend.sign_sshsig(
        ssh::KEY_PROTECTION_NAMESPACE,
        ssh_pubkey,
        message.as_bytes(),
    )?;
    if retry_sig != *expected_raw_sig {
        return Err(non_deterministic_signature_error());
    }
    Ok(())
}

fn sign_for_private_key_encryption(
    kid: &str,
    backend: &dyn SignatureBackend,
    ssh_pubkey: &str,
    message: &[u8],
) -> Result<Ed25519RawSignature> {
    debug!(
        "[CRYPTO] SSH: sign_sshsig x2 determinism check (kid: {})",
        format_kid_half_display_lossy(kid)
    );
    let raw_sig = backend
        .sign_sshsig_deterministic(ssh::KEY_PROTECTION_NAMESPACE, ssh_pubkey, message)
        .map_err(build_determinism_error)?;
    verify_sshsig_raw_signature(ssh_pubkey, ssh::KEY_PROTECTION_NAMESPACE, message, &raw_sig)
        .map_err(build_invalid_signature_error)?;
    Ok(raw_sig)
}

fn sign_for_private_key_use(
    kid: &str,
    backend: &dyn SignatureBackend,
    ssh_pubkey: &str,
    message: &[u8],
) -> Result<Ed25519RawSignature> {
    debug!(
        "[CRYPTO] SSH: sign_sshsig (kid: {})",
        format_kid_half_display_lossy(kid)
    );
    backend.sign_sshsig(ssh::KEY_PROTECTION_NAMESPACE, ssh_pubkey, message)
}

fn derive_key_from_raw_signature(
    kid: &str,
    raw_sig: &Ed25519RawSignature,
    hkdf_salt: &HkdfSalt,
) -> Result<XChaChaKey> {
    debug!(
        "[CRYPTO] HKDF-SHA256: private key enc key derivation (kid: {})",
        format_kid_half_display_lossy(kid)
    );
    let ikm = Ikm::from(&raw_sig.as_bytes()[..]);
    let info = Info::from_string(&format!(
        "{}:{}",
        context::HKDF_INFO_PRIVATE_KEY_SSHSIG_V1,
        kid
    ));
    Ok(XChaChaKey::from_zeroizing(kdf::derive_hkdf_sha256_array(
        &ikm,
        Some(hkdf_salt),
        &info,
    )?))
}

fn non_deterministic_signature_error() -> crate::Error {
    crate::Error::build_crypto_error("W_SSH_NONDETERMINISTIC: SSH signature is non-deterministic")
}

fn build_invalid_signature_error(error: crate::Error) -> crate::Error {
    crate::Error::build_crypto_error(format!(
        "SSH signature is not a valid signature by the protection key: {}",
        error
    ))
}

fn build_determinism_error(error: crate::Error) -> crate::Error {
    if error
        .to_string()
        .contains(NON_DETERMINISTIC_SIGNATURE_MESSAGE)
    {
        return non_deterministic_signature_error();
    }

    error
}
