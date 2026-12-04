// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for file-enc canonicalization

use crate::crypto::types::keys::{MacKey, MasterKey};
use crate::feature::envelope::key_schedule::FileKeySchedule;
use crate::feature::envelope::signature::{sign_file_document, verify_file_signature};
use crate::format::file::build_file_signature_bytes;
use crate::model::common::WrapItem;
use crate::model::file_enc::{
    FileEncAlgorithm, FileEncDocumentProtected, FilePayload, FilePayloadCiphertext,
    FilePayloadHeader,
};
use crate::model::wire::algorithm;
use uuid::Uuid;

use crate::crypto::sign::{derive_signing_key, generate_signing_key_seed, SigKeyKind};
use crate::test_utils::keygen_helpers::{build_dummy_public_key, build_ed25519_signing_key};
use zeroize::Zeroizing;

fn build_test_file_enc_document_protected() -> FileEncDocumentProtected {
    let sid = Uuid::parse_str("01234567-89ab-cdef-0123-456789abcdef").unwrap();
    FileEncDocumentProtected {
        format: crate::model::wire::format::FILE_ENC_V1.to_string(),
        sid,
        wrap: vec![WrapItem {
            recipient_handle: "alice@example.com".to_string(),
            kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
            alg: algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305.to_string(),
            enc: "enc_base64url".to_string(),
            ct: "ct_base64url".to_string(),
        }],
        removed_recipients: None,
        payload: FilePayload {
            protected: FilePayloadHeader {
                format: crate::model::wire::format::FILE_PAYLOAD_V1.to_string(),
                sid,
                alg: FileEncAlgorithm {
                    aead: crate::model::wire::algorithm::AEAD_XCHACHA20_POLY1305.to_string(),
                },
            },
            encrypted: FilePayloadCiphertext {
                nonce: "nonce_base64url".to_string(),
                ct: "ciphertext_base64url".to_string(),
            },
        },
        created_at: "2025-01-01T00:00:00Z".to_string(),
        updated_at: "2025-01-01T00:00:00Z".to_string(),
    }
}

fn derive_mac_key(doc: &FileEncDocumentProtected, master_key: &MasterKey) -> MacKey {
    FileKeySchedule::extract(master_key, &doc.sid)
        .unwrap()
        .derive_mac_key()
        .unwrap()
}

#[test]
fn test_build_canonical_bytes_file_deterministic() {
    let doc = build_test_file_enc_document_protected();

    let bytes1 = build_file_signature_bytes(&doc).unwrap();
    let bytes2 = build_file_signature_bytes(&doc).unwrap();

    // JCS normalization should be deterministic
    assert_eq!(bytes1, bytes2);
}

#[test]
fn test_sign_file_document_returns_valid_structure() {
    let seed = [42u8; 32];
    let sk = build_ed25519_signing_key(seed);
    let content_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));

    let doc = build_test_file_enc_document_protected();
    let mac_key = derive_mac_key(&doc, &content_key);

    let sig = sign_file_document(
        &doc,
        &mac_key,
        &sk,
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
    )
    .unwrap();

    assert_eq!(sig.alg, crate::model::wire::algorithm::SIGNATURE_ED25519);
    assert_eq!(sig.kid, "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD");
    assert_eq!(sig.signer_pub.protected.subject_handle, "signer@test");
    assert_eq!(sig.mac.algorithm().as_wire_prefix(), "hmac-sha256");
    assert!(!sig.sig.is_empty());
}

#[test]
fn test_verify_file_enc_signature_accepts_valid_signature() {
    let seed = [42u8; 32];
    let sk = build_ed25519_signing_key(seed);
    let vk = sk.public_key().clone();
    let content_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));

    let doc = build_test_file_enc_document_protected();
    let mac_key = derive_mac_key(&doc, &content_key);

    let sig = sign_file_document(
        &doc,
        &mac_key,
        &sk,
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
    )
    .unwrap();
    verify_file_signature(&doc, &vk, &sig).unwrap();
}

#[test]
fn test_verify_file_enc_signature_rejects_tampered_document() {
    let seed = [42u8; 32];
    let sk = build_ed25519_signing_key(seed);
    let vk = sk.public_key().clone();
    let content_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));

    let doc = build_test_file_enc_document_protected();
    let mac_key = derive_mac_key(&doc, &content_key);

    let sig = sign_file_document(
        &doc,
        &mac_key,
        &sk,
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
    )
    .unwrap();

    // Tamper document
    let mut tampered = doc.clone();
    tampered.updated_at = "2025-01-01T00:00:01Z".to_string();

    let result = verify_file_signature(&tampered, &vk, &sig);
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("Signature verification failed"));
}

#[test]
fn test_verify_file_enc_signature_rejects_tampered_signature_kid() {
    let seed = [42u8; 32];
    let sk = build_ed25519_signing_key(seed);
    let vk = sk.public_key().clone();
    let content_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));

    let doc = build_test_file_enc_document_protected();
    let mac_key = derive_mac_key(&doc, &content_key);

    let mut sig = sign_file_document(
        &doc,
        &mac_key,
        &sk,
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
    )
    .unwrap();
    sig.kid = "4Z8N6K1W3Q7RT5YH9M2PC4XV8D1B6FJA".to_string();

    let result = verify_file_signature(&doc, &vk, &sig);

    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("Signature verification failed"));
}

#[test]
fn test_sign_file_document_deterministic() {
    let seed = [42u8; 32];
    let sk = build_ed25519_signing_key(seed);
    let content_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));

    let doc = build_test_file_enc_document_protected();
    let mac_key = derive_mac_key(&doc, &content_key);

    let sig1 = sign_file_document(
        &doc,
        &mac_key,
        &sk,
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
    )
    .unwrap();
    let sig2 = sign_file_document(
        &doc,
        &mac_key,
        &sk,
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
    )
    .unwrap();

    // Ed25519 signatures are deterministic per RFC 8032
    assert_eq!(sig1.sig, sig2.sig);
}

#[test]
fn test_file_signature_round_trips_for_both_kinds_with_the_alg_of_the_key() {
    for (kind, alg) in [
        (SigKeyKind::Ed25519, algorithm::SIGNATURE_ED25519),
        (
            SigKeyKind::MlDsa65Ed25519,
            algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
        ),
    ] {
        let sk = derive_signing_key(&generate_signing_key_seed(kind).unwrap()).unwrap();
        let content_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));
        let doc = build_test_file_enc_document_protected();
        let mac_key = derive_mac_key(&doc, &content_key);
        let kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";

        let sig =
            sign_file_document(&doc, &mac_key, &sk, kid, build_dummy_public_key(kid)).unwrap();

        assert_eq!(sig.alg, alg);
        verify_file_signature(&doc, sk.public_key(), &sig).unwrap();
    }
}

#[test]
fn test_file_signature_with_the_algorithm_of_the_other_kind_is_rejected_with_the_rule() {
    for kind in [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519] {
        let sk = derive_signing_key(&generate_signing_key_seed(kind).unwrap()).unwrap();
        let content_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));
        let doc = build_test_file_enc_document_protected();
        let mac_key = derive_mac_key(&doc, &content_key);
        let kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";
        let mut sig =
            sign_file_document(&doc, &mac_key, &sk, kid, build_dummy_public_key(kid)).unwrap();
        sig.alg = match kind {
            SigKeyKind::Ed25519 => algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
            SigKeyKind::MlDsa65Ed25519 => algorithm::SIGNATURE_ED25519,
        }
        .to_string();

        let error = verify_file_signature(&doc, sk.public_key(), &sig).unwrap_err();

        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    }
}
