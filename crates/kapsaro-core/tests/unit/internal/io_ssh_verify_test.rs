// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for PublicKey attestation verification.
//!
//! Covers the signed data construction and rejection of tampered fields.

use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::codec::format_codec_base64_fixtures::encode_base64_standard;
use crate::format::public_key::AttestationBodyInput;
use crate::io::ssh::protocol::constants::ATTESTATION_METHOD_SSH_SIGN;
use crate::io::ssh::protocol::sshsig::build_sshsig_signed_data;
use crate::io::ssh::protocol::types::Ed25519RawSignature;
use crate::io::ssh::protocol::wire::encode_ssh_string;
use crate::io::ssh::verify::{
    build_attestation_signed_data, verify_attestation, verify_sshsig_raw_signature,
};
use crate::model::public_key::{
    BindingClaims, GithubAccount, IdentityKeys, JwkOkpPublicKey, JwkSigPublicKey,
};
use ed25519_dalek::{Signer, SigningKey};

const ATTESTATION_SUBJECT_HANDLE: &str = "alice@example.com";
const ATTESTATION_CREATED_AT: &str = "2026-01-01T00:00:00Z";
const ATTESTATION_EXPIRES_AT: &str = "2027-01-01T00:00:00Z";

fn test_identity_keys() -> IdentityKeys {
    IdentityKeys {
        kem: crate::model::public_key::JwkKemPublicKey::Okp(JwkOkpPublicKey {
            kty: "OKP".to_string(),
            crv: "X25519".to_string(),
            x: encode_base64url_nopad(&[1u8; 32]),
        }),
        sig: JwkSigPublicKey::Okp(JwkOkpPublicKey {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: encode_base64url_nopad(&[2u8; 32]),
        }),
    }
}

fn test_attestation_input(keys: &IdentityKeys) -> AttestationBodyInput<'_> {
    AttestationBodyInput {
        subject_handle: ATTESTATION_SUBJECT_HANDLE,
        keys,
        binding_claims: None,
        created_at: Some(ATTESTATION_CREATED_AT),
        expires_at: ATTESTATION_EXPIRES_AT,
    }
}

fn test_binding_claims() -> BindingClaims {
    BindingClaims {
        github_account: Some(GithubAccount {
            id: 42,
            login: "alice".to_string(),
        }),
    }
}

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn ssh_public_key_text(signing_key: &SigningKey) -> String {
    let verifying_key = signing_key.verifying_key();
    let mut blob = Vec::new();
    blob.extend_from_slice(&encode_ssh_string(b"ssh-ed25519").unwrap());
    blob.extend_from_slice(&encode_ssh_string(verifying_key.as_bytes()).unwrap());
    format!("ssh-ed25519 {} test-key", encode_base64_standard(&blob))
}

fn ssh_public_key_text_with_trailing_data(signing_key: &SigningKey) -> String {
    let verifying_key = signing_key.verifying_key();
    let mut blob = Vec::new();
    blob.extend_from_slice(&encode_ssh_string(b"ssh-ed25519").unwrap());
    blob.extend_from_slice(&encode_ssh_string(verifying_key.as_bytes()).unwrap());
    blob.push(1);
    format!("ssh-ed25519 {} test-key", encode_base64_standard(&blob))
}

fn sign_attestation(input: &AttestationBodyInput<'_>, signing_key: &SigningKey) -> String {
    let signed_data = build_attestation_signed_data(input).unwrap();
    let signature = signing_key.sign(&signed_data);
    encode_base64url_nopad(&signature.to_bytes())
}

#[test]
fn test_verify_attestation_raw_signature() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let sig = sign_attestation(&input, &signing_key);

    verify_attestation(&input, ATTESTATION_METHOD_SSH_SIGN, &ssh_pubkey, &sig).unwrap();
}

#[test]
fn test_verify_attestation_rejects_public_key_blob_trailing_data() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text_with_trailing_data(&signing_key);
    let sig = sign_attestation(&input, &signing_key);

    let error =
        verify_attestation(&input, ATTESTATION_METHOD_SSH_SIGN, &ssh_pubkey, &sig).unwrap_err();

    assert!(error.to_string().contains("unexpected trailing data"));
}

#[test]
fn test_verify_attestation_names_an_unsupported_key_type_on_one_line() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let blob = encode_ssh_string(b"x\nWarning: forged").unwrap();
    let ssh_pubkey = format!("ssh-ed25519 {} test-key", encode_base64_standard(&blob));
    let sig = sign_attestation(&input, &signing_key);

    let error =
        verify_attestation(&input, ATTESTATION_METHOD_SSH_SIGN, &ssh_pubkey, &sig).unwrap_err();

    let message = error.to_string();
    assert!(message.contains(r"got 'x\nWarning: forged'"), "{message}");
}

#[test]
fn test_verify_attestation_rejects_tampered_identity_keys() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let sig = sign_attestation(&input, &signing_key);
    let mut tampered = identity_keys.clone();
    tampered.sig = JwkSigPublicKey::Okp(JwkOkpPublicKey {
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x: encode_base64url_nopad(&[3u8; 32]),
    });
    let tampered_input = test_attestation_input(&tampered);

    let error = verify_attestation(
        &tampered_input,
        ATTESTATION_METHOD_SSH_SIGN,
        &ssh_pubkey,
        &sig,
    )
    .unwrap_err();

    assert!(error.to_string().contains("verification failed"));
}

#[test]
fn test_verify_attestation_rejects_tampered_subject_handle() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let sig = sign_attestation(&input, &signing_key);
    let tampered = AttestationBodyInput {
        subject_handle: "mallory@example.com",
        ..input
    };

    let error =
        verify_attestation(&tampered, ATTESTATION_METHOD_SSH_SIGN, &ssh_pubkey, &sig).unwrap_err();

    assert!(error.to_string().contains("verification failed"));
}

#[test]
fn test_verify_attestation_rejects_tampered_binding_claims() {
    let identity_keys = test_identity_keys();
    let binding_claims = test_binding_claims();
    let input = AttestationBodyInput {
        subject_handle: ATTESTATION_SUBJECT_HANDLE,
        keys: &identity_keys,
        binding_claims: Some(&binding_claims),
        created_at: Some(ATTESTATION_CREATED_AT),
        expires_at: ATTESTATION_EXPIRES_AT,
    };
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let sig = sign_attestation(&input, &signing_key);
    let tampered_binding_claims = BindingClaims {
        github_account: Some(GithubAccount {
            id: 43,
            login: "mallory".to_string(),
        }),
    };
    let tampered = AttestationBodyInput {
        binding_claims: Some(&tampered_binding_claims),
        ..input
    };

    let error =
        verify_attestation(&tampered, ATTESTATION_METHOD_SSH_SIGN, &ssh_pubkey, &sig).unwrap_err();

    assert!(error.to_string().contains("verification failed"));
}

#[test]
fn test_verify_attestation_rejects_tampered_expires_at() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let sig = sign_attestation(&input, &signing_key);
    let tampered = AttestationBodyInput {
        expires_at: "2028-01-01T00:00:00Z",
        ..input
    };

    let error =
        verify_attestation(&tampered, ATTESTATION_METHOD_SSH_SIGN, &ssh_pubkey, &sig).unwrap_err();

    assert!(error.to_string().contains("verification failed"));
}

#[test]
fn test_verify_attestation_rejects_unsupported_method() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let sig = sign_attestation(&input, &signing_key);

    let error = verify_attestation(&input, "ssh", &ssh_pubkey, &sig).unwrap_err();

    assert!(error.to_string().contains("Unsupported attestation method"));
}

#[test]
fn test_verify_attestation_rejects_invalid_base64url_signature() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);

    let error = verify_attestation(
        &input,
        ATTESTATION_METHOD_SSH_SIGN,
        &ssh_pubkey,
        "*not-base64*",
    )
    .unwrap_err();

    assert!(error
        .to_string()
        .contains("Failed to decode attestation signature"));
}

#[test]
fn test_verify_attestation_rejects_invalid_ssh_public_key() {
    let identity_keys = test_identity_keys();
    let input = test_attestation_input(&identity_keys);
    let signing_key = test_signing_key();
    let sig = sign_attestation(&input, &signing_key);

    let error = verify_attestation(
        &input,
        ATTESTATION_METHOD_SSH_SIGN,
        "ssh-ed25519 not-base64",
        &sig,
    )
    .unwrap_err();

    assert!(error.to_string().contains("Failed to decode base64"));
}

const SSHSIG_TEST_NAMESPACE: &str = "kapsaro-test";
const SSHSIG_TEST_MESSAGE: &[u8] = b"sshsig verification message";

fn sign_sshsig_raw(
    signing_key: &SigningKey,
    namespace: &str,
    message: &[u8],
) -> Ed25519RawSignature {
    let signed_data = build_sshsig_signed_data(message, namespace).unwrap();
    Ed25519RawSignature::new(signing_key.sign(&signed_data).to_bytes())
}

#[test]
fn test_verify_sshsig_raw_signature_accepts_genuine_signature() {
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let sig = sign_sshsig_raw(&signing_key, SSHSIG_TEST_NAMESPACE, SSHSIG_TEST_MESSAGE);

    verify_sshsig_raw_signature(
        &ssh_pubkey,
        SSHSIG_TEST_NAMESPACE,
        SSHSIG_TEST_MESSAGE,
        &sig,
    )
    .unwrap();
}

#[test]
fn test_verify_sshsig_raw_signature_rejects_mismatches() {
    let signing_key = test_signing_key();
    let ssh_pubkey = ssh_public_key_text(&signing_key);
    let other_key = SigningKey::from_bytes(&[8u8; 32]);
    let genuine = sign_sshsig_raw(&signing_key, SSHSIG_TEST_NAMESPACE, SSHSIG_TEST_MESSAGE);
    let scenes = [
        (
            "fixed bytes as signature",
            Ed25519RawSignature::new([0xAB; 64]),
            SSHSIG_TEST_NAMESPACE,
            SSHSIG_TEST_MESSAGE,
        ),
        (
            "signature by another key",
            sign_sshsig_raw(&other_key, SSHSIG_TEST_NAMESPACE, SSHSIG_TEST_MESSAGE),
            SSHSIG_TEST_NAMESPACE,
            SSHSIG_TEST_MESSAGE,
        ),
        (
            "another namespace",
            genuine.clone(),
            "other-namespace",
            SSHSIG_TEST_MESSAGE,
        ),
        (
            "another message",
            genuine,
            SSHSIG_TEST_NAMESPACE,
            b"other message".as_slice(),
        ),
    ];
    for (scene, sig, namespace, message) in scenes {
        let error = verify_sshsig_raw_signature(&ssh_pubkey, namespace, message, &sig)
            .expect_err("a mismatching signature must be rejected");

        assert!(
            error.to_string().contains("signature verification failed"),
            "scene: {scene}: must fail signature verification: {error}"
        );
    }
}
