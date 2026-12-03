// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Validation tests for feature::context::crypto module
//!
//! Tests for private key material validation helpers.

use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::feature::key::material::{
    build_private_key_plaintext, generate_keypairs, parse_okp_key, verify_ed25519_consistency,
    verify_kem_consistency, verify_private_key_material,
};
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::model::private_key::{JwkKemPrivateKey, PrivateKeyPlaintext};
use crate::support::secret::SecretArray;
use ed25519_dalek::SigningKey;

// ============================================================================
// parse_okp_key tests
// ============================================================================

#[test]
fn test_validate_okp_key_wrong_kty() {
    let d = encode_base64url_nopad(&[0u8; 32]);
    let x = encode_base64url_nopad(&[1u8; 32]);
    let result = parse_okp_key("RSA", "Ed25519", "Ed25519", &d, &x, "Sig");
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("Invalid Sig key type"), "got: {msg}");
}

#[test]
fn test_validate_okp_key_wrong_crv() {
    let d = encode_base64url_nopad(&[0u8; 32]);
    let x = encode_base64url_nopad(&[1u8; 32]);
    let result = parse_okp_key("OKP", "P-256", "Ed25519", &d, &x, "Sig");
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("Invalid Sig curve"), "got: {msg}");
}

#[test]
fn test_validate_okp_key_wrong_d_length() {
    let d = encode_base64url_nopad(&[0u8; 16]); // 16 bytes instead of 32
    let x = encode_base64url_nopad(&[1u8; 32]);
    let result = parse_okp_key("OKP", "Ed25519", "Ed25519", &d, &x, "Sig");
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("Invalid Sig private key length"), "got: {msg}");
}

#[test]
fn test_validate_okp_key_wrong_x_length() {
    let d = encode_base64url_nopad(&[0u8; 32]);
    let x = encode_base64url_nopad(&[1u8; 16]); // 16 bytes instead of 32
    let result = parse_okp_key("OKP", "Ed25519", "Ed25519", &d, &x, "Sig");
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("Invalid Sig public key length"), "got: {msg}");
}

#[test]
fn test_validate_okp_key() {
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let d = encode_base64url_nopad(signing_key.as_bytes());
    let x = encode_base64url_nopad(verifying_key.as_bytes());

    let result = parse_okp_key("OKP", "Ed25519", "Ed25519", &d, &x, "Sig");
    assert!(result.is_ok());
    let (d_bytes, x_bytes) = result.unwrap();
    assert_eq!(d_bytes.len(), 32);
    assert_eq!(x_bytes.len(), 32);
}

// ============================================================================
// verify_ed25519_consistency tests
// ============================================================================

#[test]
fn test_validate_ed25519_consistency_mismatch() {
    let d_bytes = SecretArray::new([42u8; 32]);
    // Use a different public key that doesn't match the private key
    let wrong_x_bytes = [0u8; 32];
    let result = verify_ed25519_consistency(&d_bytes, &wrong_x_bytes);
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("key pair inconsistency"), "got: {msg}");
}

#[test]
fn test_validate_ed25519_consistency() {
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let d_bytes = SecretArray::new(*signing_key.as_bytes());
    let x_bytes = verifying_key.as_bytes();

    let result = verify_ed25519_consistency(&d_bytes, x_bytes);
    assert!(result.is_ok());
}

#[test]
fn test_verify_kem_consistency_accepts_matching_pair_of_both_kinds() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        let (secret, public) = generate_keypair(kind).unwrap();
        verify_kem_consistency(&secret, &public).unwrap();
    }
}

#[test]
fn test_verify_kem_consistency_rejects_mismatched_pair_of_both_kinds() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        let (secret, _) = generate_keypair(kind).unwrap();
        let (_, other_public) = generate_keypair(kind).unwrap();
        let msg = verify_kem_consistency(&secret, &other_public)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("key pair inconsistency"), "got: {msg}");
    }
}

#[test]
fn test_verify_kem_consistency_rejects_public_key_of_another_kind() {
    let (secret, _) = generate_keypair(KemKeyKind::XWing).unwrap();
    let (_, x25519_public) = generate_keypair(KemKeyKind::X25519).unwrap();
    assert!(verify_kem_consistency(&secret, &x25519_public).is_err());
}

fn build_plaintext(kind: KemKeyKind) -> PrivateKeyPlaintext {
    let keypairs = generate_keypairs(kind).unwrap();
    build_private_key_plaintext(&keypairs.kem_sk, &keypairs.sig_sk, &keypairs.sig_pk).unwrap()
}

#[test]
fn test_verify_private_key_material_accepts_both_kinds() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        verify_private_key_material(&build_plaintext(kind)).unwrap();
    }
}

#[test]
fn test_verify_private_key_material_rejects_akp_seed_that_does_not_match_pub() {
    let mut plaintext = build_plaintext(KemKeyKind::XWing);
    let other = build_plaintext(KemKeyKind::XWing);
    let (JwkKemPrivateKey::Akp(target), JwkKemPrivateKey::Akp(source)) =
        (&mut plaintext.keys.kem, &other.keys.kem)
    else {
        panic!("expected AKP KEM keys");
    };
    target.priv_ = source.priv_.clone();

    let msg = verify_private_key_material(&plaintext)
        .unwrap_err()
        .to_string();
    assert!(msg.contains("key pair inconsistency"), "got: {msg}");
}

#[test]
fn test_verify_private_key_material_rejects_okp_secret_that_does_not_match_x() {
    let mut plaintext = build_plaintext(KemKeyKind::X25519);
    let other = build_plaintext(KemKeyKind::X25519);
    let (JwkKemPrivateKey::Okp(target), JwkKemPrivateKey::Okp(source)) =
        (&mut plaintext.keys.kem, &other.keys.kem)
    else {
        panic!("expected OKP KEM keys");
    };
    target.d = source.d.clone();

    assert!(verify_private_key_material(&plaintext).is_err());
}

#[test]
fn test_verify_private_key_material_rejects_unsupported_akp_algorithm() {
    let mut plaintext = build_plaintext(KemKeyKind::XWing);
    let JwkKemPrivateKey::Akp(akp) = &mut plaintext.keys.kem else {
        panic!("expected an AKP KEM key");
    };
    akp.alg = "MLKEM1024-X448".to_string();

    assert!(verify_private_key_material(&plaintext).is_err());
}
