// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::crypto::aead::xchacha;
use crate::crypto::types::data::Plaintext;
use crate::crypto::types::primitives::{HkdfSalt, PrivateKeyIkmSalt};
use crate::feature::key::protection::binding::build_private_key_aad;
use crate::feature::key::protection::encryption::{
    decrypt_private_key, encrypt_private_key, PrivateKeyEncryptionParams,
};
use crate::feature::key::protection::key_derivation::{build_sign_message, derive_key_from_ssh};
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::io::ssh::backend::SignatureBackend;
use crate::io::ssh::protocol::fingerprint::build_sha256_fingerprint;
use crate::io::ssh::protocol::sshsig::build_sshsig_signed_data;
use crate::io::ssh::protocol::types::Ed25519RawSignature;
use crate::model::private_key::{
    IdentityKeysPrivate, JwkOkpPrivateKey, PrivateKey, PrivateKeyAlgorithm, PrivateKeyEncData,
    PrivateKeyPlaintext, PrivateKeyProtected,
};
use crate::model::wire::{
    algorithm, context::SSHSIG_MESSAGE_PREFIX_PRIVATE_KEY_PROTECTION_V1, format,
};
use ed25519_dalek::{Signer, SigningKey};
use std::cell::Cell;
use std::collections::BTreeSet;

const TEST_SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP0XJDhaoMdbZPt4zWAvodmR/ev3axPFjtcC6sg16fYY user@example.com";
const OTHER_SSH_PUBKEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGkB6jid+Y/7wt0S+9jTJGX1UytxIHOO3GXVPZPY1OYT test-key-1";

fn build_test_plaintext() -> PrivateKeyPlaintext {
    let b64 = |data: &[u8]| encode_base64url_nopad(data);
    PrivateKeyPlaintext {
        keys: IdentityKeysPrivate {
            kem: crate::model::private_key::JwkKemPrivateKey::Okp(JwkOkpPrivateKey {
                kty: "OKP".to_string(),
                crv: crate::model::wire::jwk::CURVE_X25519.to_string(),
                x: b64(&[2u8; 32]),
                d: b64(&[1u8; 32]),
            }),
            sig: JwkOkpPrivateKey {
                kty: "OKP".to_string(),
                crv: crate::model::wire::jwk::CURVE_ED25519.to_string(),
                x: b64(&[4u8; 32]),
                d: b64(&[3u8; 32]),
            },
        },
    }
}

/// Signs with a fixed Ed25519 key whose public half is TEST_SSH_PUBKEY.
struct RealSigner {
    key: SigningKey,
    calls: Cell<u32>,
}

impl RealSigner {
    fn new() -> Self {
        Self {
            key: SigningKey::from_bytes(&[9u8; 32]),
            calls: Cell::new(0),
        }
    }
}

impl SignatureBackend for RealSigner {
    fn sign_sshsig(
        &self,
        namespace: &str,
        _pubkey: &str,
        challenge: &[u8],
    ) -> kapsaro_core::Result<Ed25519RawSignature> {
        self.calls.set(self.calls.get() + 1);
        let signed_data = build_sshsig_signed_data(challenge, namespace)?;
        Ok(Ed25519RawSignature::new(
            self.key.sign(&signed_data).to_bytes(),
        ))
    }
}

fn tamper_base64url(input: &str) -> String {
    let mut chars: Vec<char> = input.chars().collect();
    let first = chars.first_mut().expect("base64url must be non-empty");
    *first = if *first == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

fn build_ssh_private_key_with_plaintext_json(plaintext_json: &[u8]) -> PrivateKey {
    let kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE";
    let ikm_salt = PrivateKeyIkmSalt::new([9u8; 32]);
    let hkdf_salt = HkdfSalt::new([10u8; 32]);
    let protected = PrivateKeyProtected {
        format: format::PRIVATE_KEY_V1.to_string(),
        subject_handle: "alice".to_string(),
        kid: kid.to_string(),
        alg: PrivateKeyAlgorithm::SshSig {
            fpr: build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap(),
            ikm_salt: encode_base64url_nopad(ikm_salt.as_bytes()),
            hkdf_salt: encode_base64url_nopad(hkdf_salt.as_bytes()),
            aead: algorithm::AEAD_XCHACHA20_POLY1305.to_string(),
        },
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    };
    let enc_key = derive_key_from_ssh(
        kid,
        &encode_base64url_nopad(ikm_salt.as_bytes()),
        &hkdf_salt,
        &RealSigner::new(),
        TEST_SSH_PUBKEY,
    )
    .unwrap();
    let aad = build_private_key_aad(&protected).unwrap();
    let plaintext = Plaintext::from(plaintext_json.to_vec());
    let (ct, nonce) = xchacha::encrypt_with_nonce(&enc_key, &plaintext, &aad).unwrap();

    PrivateKey {
        protected,
        encrypted: PrivateKeyEncData {
            nonce: encode_base64url_nopad(nonce.as_bytes()),
            ct: encode_base64url_nopad(ct.as_bytes()),
        },
    }
}

#[test]
fn test_build_sign_message() {
    let ikm_salt = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    let message = build_sign_message(ikm_salt);

    assert!(message.starts_with(&format!(
        "{}\n",
        SSHSIG_MESSAGE_PREFIX_PRIVATE_KEY_PROTECTION_V1
    )));
    assert!(message.ends_with(ikm_salt));
}

#[test]
fn test_build_sign_message_format() {
    let ikm_salt = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    let message = build_sign_message(ikm_salt);

    let expected = format!(
        "{}\n{}",
        SSHSIG_MESSAGE_PREFIX_PRIVATE_KEY_PROTECTION_V1, ikm_salt
    );

    assert_eq!(message, expected);
}

#[test]
fn test_ssh_key_derivation_length_determinism_and_kid_binding() {
    let salt = HkdfSalt::new([1; 32]);
    let ikm_salt = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let derive = |kid| {
        derive_key_from_ssh(kid, ikm_salt, &salt, &RealSigner::new(), TEST_SSH_PUBKEY).unwrap()
    };
    let first = derive("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD");
    let repeated = derive("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD");
    let other = derive("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE");
    assert_eq!(first.as_bytes().len(), 32);
    assert_eq!(first.as_bytes(), repeated.as_bytes());
    assert_ne!(first.as_bytes(), other.as_bytes());
}

#[test]
fn test_encrypt_decrypt_private_key_roundtrip_with_deterministic_backend() {
    let plaintext = build_test_plaintext();

    let member_handle = "alice";
    let kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE";
    let ssh_pubkey = TEST_SSH_PUBKEY;
    let ssh_fpr = build_sha256_fingerprint(ssh_pubkey).unwrap();
    let created_at = "2026-01-01T00:00:00Z";
    let expires_at = "2027-01-01T00:00:00Z";

    let backend = RealSigner::new();

    let encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: member_handle.to_string(),
        kid: kid.to_string(),
        backend: &backend,
        ssh_pubkey,
        ssh_fpr: ssh_fpr.to_string(),
        created_at: created_at.to_string(),
        expires_at: expires_at.to_string(),
    })
    .expect("encrypt_private_key should succeed");

    let decrypted = decrypt_private_key(&encrypted, &backend, ssh_pubkey)
        .expect("decrypt_private_key should succeed");

    assert_eq!(decrypted, plaintext);
    assert_eq!(
        backend.calls.get(),
        3,
        "encrypt uses 2 signatures, decrypt uses 1"
    );
}

#[test]
fn test_encrypt_private_key_protected_algorithm_shape() {
    let plaintext = build_test_plaintext();
    let ssh_fpr = build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap();
    let encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend: &RealSigner::new(),
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr: ssh_fpr.clone(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
    .expect("encrypt_private_key should succeed");

    let value = serde_json::to_value(&encrypted.protected.alg).unwrap();
    let object = value.as_object().unwrap();
    let fields = object.keys().map(String::as_str).collect::<BTreeSet<_>>();

    assert_eq!(
        fields,
        BTreeSet::from(["aead", "fpr", "hkdf_salt", "ikm_salt", "kdf"])
    );
    assert_eq!(object["kdf"], "sshsig-ed25519-hkdf-sha256");
    assert_eq!(object["fpr"], ssh_fpr);
    assert_eq!(object["aead"], algorithm::AEAD_XCHACHA20_POLY1305);
}

#[test]
fn test_decrypt_private_key_rejects_fingerprint_mismatch_before_kdf() {
    let plaintext = build_test_plaintext();

    let backend = RealSigner::new();
    let encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend: &backend,
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr: build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
    .unwrap();

    let err = decrypt_private_key(&encrypted, &backend, OTHER_SSH_PUBKEY).unwrap_err();
    let err_msg = err.to_string();
    let expected = build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap();
    let actual = build_sha256_fingerprint(OTHER_SSH_PUBKEY).unwrap();

    assert_eq!(backend.calls.get(), 2, "encrypt path should sign twice");
    assert!(
        err_msg.contains("E_PRIVATE_KEY_DECRYPT_FAILED"),
        "error should use private key decrypt failure code: {err_msg}"
    );
    assert!(
        err_msg.contains(&expected),
        "error should contain expected fingerprint: {err_msg}"
    );
    assert!(
        err_msg.contains(&actual),
        "error should contain actual fingerprint: {err_msg}"
    );
    assert_eq!(
        backend.calls.get(),
        2,
        "decrypt path must not call the backend when fingerprint mismatches"
    );
}

#[test]
fn test_decrypt_private_key_rejects_unsupported_aead_before_kdf() {
    let plaintext = build_test_plaintext();
    let backend = RealSigner::new();
    let mut encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend: &backend,
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr: build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
    .unwrap();
    encrypted.protected.alg = match encrypted.protected.alg {
        PrivateKeyAlgorithm::SshSig {
            fpr,
            ikm_salt,
            hkdf_salt,
            ..
        } => PrivateKeyAlgorithm::SshSig {
            fpr,
            ikm_salt,
            hkdf_salt,
            aead: "aes-256-gcm".to_string(),
        },
        other => other,
    };

    let err = decrypt_private_key(&encrypted, &backend, TEST_SSH_PUBKEY).unwrap_err();
    let err_msg = err.to_string();

    assert!(
        err_msg.contains("aes-256-gcm") && err_msg.contains("xchacha20-poly1305"),
        "error should mention both actual and expected AEAD: {err_msg}"
    );
    assert_eq!(
        backend.calls.get(),
        2,
        "decrypt path must reject unsupported AEAD before signing"
    );
}

#[test]
fn test_decrypt_private_key_accepts_lowercase_fpr_prefix_roundtrip() {
    let plaintext = build_test_plaintext();

    let backend = RealSigner::new();
    let ssh_fpr = build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap().replacen(
        "SHA256:",
        &"SHA256:".to_ascii_lowercase(),
        1,
    );
    let encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend: &backend,
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
    .unwrap();

    let decrypted = decrypt_private_key(&encrypted, &backend, TEST_SSH_PUBKEY).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_decrypt_private_key_retries_signature_only_after_failure() {
    let plaintext = build_test_plaintext();
    let backend = RealSigner::new();
    let mut encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend: &backend,
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr: build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
    .unwrap();
    encrypted.encrypted.ct = tamper_base64url(&encrypted.encrypted.ct);

    let err = decrypt_private_key(&encrypted, &backend, TEST_SSH_PUBKEY).unwrap_err();
    let err_msg = err.to_string();

    assert!(
        err_msg.contains("E_PRIVATE_KEY_DECRYPT_FAILED"),
        "decrypt failure should use private key error code: {err_msg}"
    );
    assert_eq!(
        backend.calls.get(),
        4,
        "encrypt uses 2 signatures and decrypt failure retries once for diagnosis"
    );
}

#[test]
fn test_decrypt_private_key_sanitizes_plaintext_deserialize_error() {
    let backend = RealSigner::new();
    let private_key = build_ssh_private_key_with_plaintext_json(b"{");

    let err = decrypt_private_key(&private_key, &backend, TEST_SSH_PUBKEY)
        .expect_err("invalid plaintext JSON should fail");

    assert_eq!(
        err.format_user_message(),
        "E_PRIVATE_KEY_DECRYPT_FAILED: private key decryption failed"
    );
    assert!(
        !crate::test_utils::error_chain_contains_serde_json(&err),
        "serde_json::Error must not remain in the source chain"
    );
}

#[test]
fn test_decrypt_private_key_reports_non_deterministic_after_failed_retry() {
    struct RetryDiagnosticBackend {
        calls: Cell<u32>,
    }

    impl SignatureBackend for RetryDiagnosticBackend {
        fn sign_sshsig(
            &self,
            _namespace: &str,
            _pubkey: &str,
            _challenge: &[u8],
        ) -> kapsaro_core::Result<Ed25519RawSignature> {
            self.calls.set(self.calls.get() + 1);
            let fill = if self.calls.get() == 1 { 0xAB } else { 0xAC };
            Ok(Ed25519RawSignature::new([fill; 64]))
        }
    }

    let plaintext = build_test_plaintext();
    let mut encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend: &RealSigner::new(),
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr: build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
    .unwrap();
    encrypted.encrypted.ct = tamper_base64url(&encrypted.encrypted.ct);

    let backend = RetryDiagnosticBackend {
        calls: Cell::new(0),
    };
    let err = decrypt_private_key(&encrypted, &backend, TEST_SSH_PUBKEY).unwrap_err();

    assert!(
        err.to_string().contains("W_SSH_NONDETERMINISTIC"),
        "retry diagnosis should report non-deterministic signatures: {err}"
    );
    assert_eq!(
        backend.calls.get(),
        2,
        "decrypt should retry once after failure"
    );
}

#[test]
fn test_decrypt_private_key_preserves_initial_ssh_error_without_retry() {
    struct FailingBackend {
        calls: Cell<u32>,
    }

    impl SignatureBackend for FailingBackend {
        fn sign_sshsig(
            &self,
            _namespace: &str,
            _pubkey: &str,
            _challenge: &[u8],
        ) -> kapsaro_core::Result<Ed25519RawSignature> {
            self.calls.set(self.calls.get() + 1);
            Err(kapsaro_core::Error::build_ssh_error(
                "synthetic decrypt ssh failure".to_string(),
            ))
        }
    }

    let plaintext = build_test_plaintext();
    let encrypted = encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &plaintext,
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend: &RealSigner::new(),
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr: build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
    .unwrap();

    let backend = FailingBackend {
        calls: Cell::new(0),
    };
    let err = decrypt_private_key(&encrypted, &backend, TEST_SSH_PUBKEY).unwrap_err();

    assert!(
        err.to_string().contains("synthetic decrypt ssh failure"),
        "initial ssh signing failure should be preserved: {err}"
    );
    assert_eq!(
        backend.calls.get(),
        1,
        "initial ssh signing failure must not retry"
    );
}

/// Produces the raw signature bytes for a namespace and challenge.
type SignatureForgery = Box<dyn Fn(&str, &[u8]) -> [u8; 64]>;

struct ForgedSignatureBackend(SignatureForgery);

impl SignatureBackend for ForgedSignatureBackend {
    fn sign_sshsig(
        &self,
        namespace: &str,
        _pubkey: &str,
        challenge: &[u8],
    ) -> kapsaro_core::Result<Ed25519RawSignature> {
        Ok(Ed25519RawSignature::new((self.0)(namespace, challenge)))
    }
}

fn encrypt_with_backend(backend: &dyn SignatureBackend) -> kapsaro_core::Result<PrivateKey> {
    encrypt_private_key(&PrivateKeyEncryptionParams {
        plaintext: &build_test_plaintext(),
        member_handle: "alice".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE".to_string(),
        backend,
        ssh_pubkey: TEST_SSH_PUBKEY,
        ssh_fpr: build_sha256_fingerprint(TEST_SSH_PUBKEY).unwrap(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-01T00:00:00Z".to_string(),
    })
}

#[test]
fn test_encrypt_private_key_rejects_deterministic_non_signature() {
    let backend = ForgedSignatureBackend(Box::new(|_, _| [0xAB; 64]));

    let err = encrypt_with_backend(&backend).unwrap_err();

    assert!(
        err.to_string().contains("not a valid signature"),
        "a deterministic value that is not a signature must be rejected: {err}"
    );
}

#[test]
fn test_encrypt_private_key_rejects_signature_by_other_key() {
    let other_key = SigningKey::from_bytes(&[7u8; 32]);
    let backend = ForgedSignatureBackend(Box::new(move |namespace, challenge| {
        let signed_data = build_sshsig_signed_data(challenge, namespace).unwrap();
        other_key.sign(&signed_data).to_bytes()
    }));

    let err = encrypt_with_backend(&backend).unwrap_err();

    assert!(
        err.to_string().contains("not a valid signature"),
        "a signature by a different key must be rejected: {err}"
    );
}

#[test]
fn test_encrypt_private_key_accepts_valid_signature() {
    encrypt_with_backend(&RealSigner::new()).expect("a genuine signature must be accepted");
}
