// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Key generation helpers for testing with real SSH attestation and encryption.
//! All test keys use proper SSH attestation and real SSH key protection.

use kapsaro_core::test_support::domain::wire::jwk::{CURVE_ED25519, CURVE_X25519, KEY_TYPE_OKP};
use kapsaro_core::test_support::domain::{
    private_key::{PrivateKey, PrivateKeyPlaintext},
    public_key::{
        build_unverified_recipient_key, IdentityKeys, JwkKemPublicKey, JwkOkpPublicKey,
        JwkSigPublicKey, PublicKey, VerifiedRecipientKey,
    },
    signature::KeyPossessionProof,
    ssh::SshDeterminismStatus,
    verified::{DecryptionProof, VerifiedPrivateKey},
};
use kapsaro_core::test_support::helpers::codec::base64_public::encode_base64url_nopad;
use kapsaro_core::test_support::operations::key::material::{
    build_identity_keys, build_private_key_plaintext, generate_keypairs,
};
use kapsaro_core::test_support::operations::key::protection::encryption::{
    encrypt_private_key, PrivateKeyEncryptionParams,
};
use kapsaro_core::test_support::operations::key::public_key_document::{
    build_attestation, build_public_key, PublicKeyDocumentParams,
};
use kapsaro_core::test_support::operations::key::ssh_binding::SshBindingContext;
use kapsaro_core::test_support::primitives::kem::KemKeyKind;
use kapsaro_core::test_support::primitives::sign::{
    derive_signing_key, SigKeyKind, SigningKey, SigningKeySeed,
};
use kapsaro_core::test_support::storage::ssh::backend::ssh_keygen::SshKeygenBackend;
use kapsaro_core::test_support::storage::ssh::backend::SignatureBackend;
use kapsaro_core::test_support::storage::ssh::external::keygen::DefaultSshKeygen;
use kapsaro_core::test_support::storage::ssh::protocol::fingerprint::build_sha256_fingerprint;
use kapsaro_core::test_support::storage::ssh::protocol::key_descriptor::SshKeyDescriptor;
use kapsaro_core::test_support::wire::public_key::AttestationBodyInput;
use kapsaro_core::Result;
use std::path::Path;
use time::OffsetDateTime;
use zeroize::Zeroizing;

// ============================================================================
// SSH context helpers
// ============================================================================

/// Build an SshBindingContext for tests using a real SSH keypair.
fn build_test_ssh_context(ssh_key_path: &Path, ssh_pubkey: &str) -> Result<SshBindingContext> {
    let fingerprint = build_sha256_fingerprint(ssh_pubkey)?;
    let backend: Box<dyn SignatureBackend> = Box::new(SshKeygenBackend::new(
        Box::new(DefaultSshKeygen::new("ssh-keygen", None)),
        SshKeyDescriptor::from_path(ssh_key_path.to_path_buf()),
    ));
    Ok(SshBindingContext {
        public_key: ssh_pubkey.to_string(),
        fingerprint,
        backend,
        determinism: SshDeterminismStatus::Verified,
    })
}

// ============================================================================
// Public API
// ============================================================================

/// Generate a test key pair with real SSH attestation.
///
/// Uses the provided SSH key to create a proper attestation signature.
/// The returned PublicKey passes attestation verification.
pub fn keygen_test(
    member_handle: &str,
    ssh_key_path: &Path,
    ssh_pubkey: &str,
) -> Result<(PrivateKeyPlaintext, PublicKey)> {
    keygen_test_with_kinds(
        KemKeyKind::X25519,
        SigKeyKind::Ed25519,
        member_handle,
        ssh_key_path,
        ssh_pubkey,
    )
}

/// Generate a test key pair whose KEM and signing keys are of the given kinds.
pub fn keygen_test_with_kinds(
    kem_kind: KemKeyKind,
    sig_kind: SigKeyKind,
    member_handle: &str,
    ssh_key_path: &Path,
    ssh_pubkey: &str,
) -> Result<(PrivateKeyPlaintext, PublicKey)> {
    let material = generate_keypairs(kem_kind, sig_kind)?;
    let private_key =
        build_private_key_plaintext(&material.kem_sk, &material.sig_seed, &material.sig_pk)?;
    let keys = build_identity_keys(&material.kem_pk, &material.sig_pk)?;

    let now = OffsetDateTime::now_utc();
    let created_at = kapsaro_core::test_support::helpers::time::format_timestamp_rfc3339(now)?;
    let expires_at = kapsaro_core::test_support::helpers::time::format_timestamp_rfc3339(
        now + time::Duration::days(365),
    )?;

    // Build real SSH attestation
    let ssh_context = build_test_ssh_context(ssh_key_path, ssh_pubkey)?;
    let attestation = build_attestation(
        &ssh_context,
        &AttestationBodyInput {
            subject_handle: member_handle,
            keys: &keys,
            binding_claims: None,
            created_at: Some(&created_at),
            expires_at: &expires_at,
        },
    )?;
    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle,
        keys,
        binding_claims: None,
        attestation,
        created_at: &created_at,
        expires_at: &expires_at,
        sig_sk: &material.sig_sk,
    })?;

    Ok((private_key, public_key))
}

/// Return `plaintext` with its signing key replaced by the one of `other`.
///
/// The KEM key is kept, so the result pairs with a public key that publishes
/// the KEM key of `plaintext` but not its signing key.
fn replace_private_signing_key(
    plaintext: &PrivateKeyPlaintext,
    other: &PrivateKeyPlaintext,
) -> PrivateKeyPlaintext {
    let mut document = serde_json::to_value(plaintext).expect("serialize private key plaintext");
    document["keys"]["sig"] = serde_json::to_value(&other.keys.sig).expect("serialize sig key");
    serde_json::from_value(document).expect("deserialize private key plaintext")
}

/// Build the Ed25519 signing key a fixed seed derives to.
pub fn build_ed25519_signing_key(seed: [u8; 32]) -> SigningKey {
    derive_signing_key(&SigningKeySeed::from_ed25519_zeroizing(Zeroizing::new(
        seed,
    )))
    .expect("an Ed25519 seed always derives")
}

/// Create a test PrivateKey with real SSH key encryption.
///
/// Uses `encrypt_private_key()` with the provided SSH key to produce
/// a properly encrypted PrivateKey document.
pub fn build_test_private_key(
    plaintext: &PrivateKeyPlaintext,
    member_handle: &str,
    kid: &str,
    ssh_key_path: &Path,
    ssh_pubkey: &str,
) -> Result<PrivateKey> {
    let ssh_fpr = build_sha256_fingerprint(ssh_pubkey)?;
    let backend: Box<dyn SignatureBackend> = Box::new(SshKeygenBackend::new(
        Box::new(DefaultSshKeygen::new("ssh-keygen", None)),
        SshKeyDescriptor::from_path(ssh_key_path.to_path_buf()),
    ));

    let now = OffsetDateTime::now_utc();
    let created_at = kapsaro_core::test_support::helpers::time::format_timestamp_rfc3339(now)?;
    let expires_at = kapsaro_core::test_support::helpers::time::format_timestamp_rfc3339(
        now + time::Duration::days(365),
    )?;

    encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext,
        member_handle: member_handle.to_string(),
        kid: kid.to_string(),
        backend: backend.as_ref(),
        ssh_pubkey,
        ssh_fpr,
        created_at,
        expires_at,
    })
}

/// Generate a key of the given kinds, store it as the member's active key under
/// `<home>/keys` and return its key id.
///
/// The SSH key pair of the test home is used for the attestation and for the
/// private key protection.
pub fn install_active_key_of_kinds(
    home: &Path,
    member_handle: &str,
    kem_kind: KemKeyKind,
    sig_kind: SigKeyKind,
) -> String {
    use kapsaro_core::test_support::storage::keystore::active::set_active_kid;

    let (ssh_priv, ssh_pub) = load_test_ssh_key(home);
    let (plaintext, public_key) =
        keygen_test_with_kinds(kem_kind, sig_kind, member_handle, &ssh_priv, &ssh_pub)
            .expect("generate test key");
    let kid = save_protected_key_pair(home, member_handle, &plaintext, &public_key);
    set_active_kid(member_handle, &kid, &home.join("keys")).expect("activate test key");
    kid
}

/// Store a key pair of the given signing kind whose private key holds another
/// signing key than the public key publishes, and return its key id.
///
/// Handle, key id and KEM key agree between the two documents and each document
/// is valid on its own; only the signing keys differ. The key is not activated.
pub fn install_key_with_mismatched_signing_key(
    home: &Path,
    member_handle: &str,
    sig_kind: SigKeyKind,
) -> String {
    let (ssh_priv, ssh_pub) = load_test_ssh_key(home);
    let generate = || {
        keygen_test_with_kinds(
            KemKeyKind::X25519,
            sig_kind,
            member_handle,
            &ssh_priv,
            &ssh_pub,
        )
        .expect("generate test key")
    };
    let (plaintext, public_key) = generate();
    let (other, _) = generate();
    let swapped = replace_private_signing_key(&plaintext, &other);
    save_protected_key_pair(home, member_handle, &swapped, &public_key)
}

/// Read the SSH key pair of the test home: the private key path and the public key line.
fn load_test_ssh_key(home: &Path) -> (std::path::PathBuf, String) {
    let ssh_priv = home.join(".ssh").join("test_ed25519");
    let ssh_pub = std::fs::read_to_string(home.join(".ssh").join("test_ed25519.pub"))
        .expect("test ssh public key")
        .trim()
        .to_string();
    (ssh_priv, ssh_pub)
}

/// Protect the private key with the test SSH key, save the key pair atomically
/// under `<home>/keys` and return its key id.
fn save_protected_key_pair(
    home: &Path,
    member_handle: &str,
    plaintext: &PrivateKeyPlaintext,
    public_key: &PublicKey,
) -> String {
    use kapsaro_core::test_support::storage::keystore::storage::save_key_pair_atomic;

    let (ssh_priv, ssh_pub) = load_test_ssh_key(home);
    let kid = public_key.protected.kid.clone();
    let private_key = build_test_private_key(plaintext, member_handle, &kid, &ssh_priv, &ssh_pub)
        .expect("protect test private key");
    save_key_pair_atomic(
        &home.join("keys"),
        member_handle,
        &kid,
        &private_key,
        public_key,
    )
    .expect("save test key pair");
    kid
}

/// Create a Decrypted wrapper for PrivateKeyPlaintext (for testing only)
///
/// This function wraps a PrivateKeyPlaintext in a VerifiedPrivateKey type without
/// performing full validation. It's intended for test code only.
pub fn build_verified_private_key(
    plaintext: &PrivateKeyPlaintext,
    member_handle: &str,
    kid: &str,
    ssh_fpr: &str,
) -> VerifiedPrivateKey {
    let proof = DecryptionProof::new(
        member_handle.to_string(),
        kid.to_string(),
        Some(ssh_fpr.to_string()),
    );
    VerifiedPrivateKey::new(clone_private_key_plaintext_for_test(plaintext), proof)
}

fn clone_private_key_plaintext_for_test(plaintext: &PrivateKeyPlaintext) -> PrivateKeyPlaintext {
    let value = serde_json::to_value(plaintext).expect("private key plaintext serializes");
    serde_json::from_value(value).expect("private key plaintext deserializes")
}

/// Convert a slice of PublicKeys to VerifiedRecipientKey (for testing only).
///
/// Used by tests that encrypt a KV map for a list of recipient keys.
pub fn build_verified_recipient_keys(members: &[PublicKey]) -> Vec<VerifiedRecipientKey> {
    members
        .iter()
        .map(|pk| build_verified_recipient_key(pk.clone()))
        .collect()
}

/// Build a VerifiedRecipientKey wrapper for PublicKey (for testing only).
///
/// This function wraps a PublicKey in a VerifiedRecipientKey type without
/// performing full verification. It's intended for test code only.
pub fn build_verified_recipient_key(public_key: PublicKey) -> VerifiedRecipientKey {
    build_unverified_recipient_key(public_key)
}

/// Build a dummy PublicKey for tests that only need the structural shape.
///
/// Uses placeholder values for all fields. Not suitable for cryptographic
/// verification — use `keygen_test()` when real key material is needed.
pub fn build_dummy_public_key(kid: &str) -> PublicKey {
    use kapsaro_core::test_support::domain::public_key::{Attestation, PublicKeyProtected};

    PublicKey {
        protected: PublicKeyProtected {
            format: "kapsaro:format:public-key@1".to_string(),
            subject_handle: "signer@test".to_string(),
            kid: kid.to_string(),
            keys: IdentityKeys {
                kem: JwkKemPublicKey::Okp(JwkOkpPublicKey {
                    kty: KEY_TYPE_OKP.to_string(),
                    crv: CURVE_X25519.to_string(),
                    x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                }),
                sig: JwkSigPublicKey::Okp(JwkOkpPublicKey {
                    kty: KEY_TYPE_OKP.to_string(),
                    crv: CURVE_ED25519.to_string(),
                    x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                }),
            },
            binding_claims: None,
            attestation: Attestation {
                method: "ssh-sign".to_string(),
                pub_: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                sig: "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ".to_string(),
            },
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            created_at: Some("2026-01-01T00:00:00Z".to_string()),
        },
        signature: encode_base64url_nopad(&[0u8; 64]),
    }
}

/// Build a placeholder key-possession proof for structural tests.
pub fn build_dummy_key_possession_proof() -> KeyPossessionProof {
    KeyPossessionProof::parse("hmac-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .expect("dummy proof should be valid")
}
