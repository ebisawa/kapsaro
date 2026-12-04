// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for feature/encrypt module
//!
//! Tests for encryption use cases.

use crate::crypto::kem::KemKeyKind;
use crate::crypto::sign::SigKeyKind;
use crate::feature::context::crypto::SigningContext;
use crate::feature::decrypt::file::decrypt_file_document_with_context;
use crate::feature::encrypt::encrypt_file_content;
use crate::feature::kv::decrypt::decrypt_kv_document_with_context;
use crate::feature::verify::file::verify_file_document;
use crate::feature::verify::kv::signature::verify_kv_document;
use crate::format::kv::document::parse_kv_document;
use crate::model::file_enc::FileEncDocument;
use crate::model::wire::format::FILE_ENC_V1;
use crate::test_support::storage::keystore::storage::{list_kids, load_public_key};
use crate::test_utils::keygen_helpers::{
    build_verified_recipient_key, install_active_key_of_kinds,
};
use crate::test_utils::ALICE_MEMBER_HANDLE;
use crate::test_utils::{setup_member_key_context, setup_test_keystore_from_fixtures};

#[test]
fn test_encrypt_file_document() {
    // Use keys from fixture keystore
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    // Load CryptoContext to get signing key
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);

    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, kid).unwrap();

    let signing_key = key_ctx.signing_key();

    // Input content
    let content = b"Hello, World!";
    let attested_members = vec![build_verified_recipient_key(public_key.clone())];

    // Encrypt
    let signing = SigningContext {
        signing_key,
        signer_kid: kid,
        signer_pub: public_key,
    };
    let encrypted_json = encrypt_file_content(content, &attested_members, &signing).unwrap();

    // Verify it's valid JSON
    let file_enc_doc: FileEncDocument = serde_json::from_str(&encrypted_json).unwrap();

    // Verify structure
    assert_eq!(file_enc_doc.protected.format, FILE_ENC_V1);
    assert_eq!(
        file_enc_doc.signature.signer_pub.protected.subject_handle,
        ALICE_MEMBER_HANDLE
    );

    // Decrypt and verify
    let doc: FileEncDocument = serde_json::from_str(&encrypted_json).unwrap();
    let verified_doc = verify_file_document(&doc).unwrap();
    let decrypted =
        decrypt_file_document_with_context(&verified_doc, ALICE_MEMBER_HANDLE, &key_ctx).unwrap();
    // Compare Zeroizing<Vec<u8>> with &[u8] using as_ref()
    assert_eq!(decrypted.value.as_ref() as &[u8], content);
}

#[test]
fn test_encrypt_kv_document_via_inner_api() {
    use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
    use crate::format::token::TokenCodec;
    use std::collections::HashMap;

    // Use keys from fixture keystore
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);

    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, kid).unwrap();
    let signing_key = key_ctx.signing_key();

    let mut kv_map = HashMap::new();
    kv_map.insert(
        "DATABASE_URL".to_string(),
        "postgres://localhost".to_string(),
    );
    kv_map.insert("API_KEY".to_string(), "secret123".to_string());

    let attested_members = vec![build_verified_recipient_key(public_key.clone())];

    let signing = SigningContext {
        signing_key,
        signer_kid: kid,
        signer_pub: public_key,
    };
    let encrypted = encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &attested_members,
        &signing,
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap();

    // Verify structure
    assert!(encrypted.starts_with(":KAPSARO_KV 1\n"));
    assert!(encrypted.contains(":HEAD "));
    assert!(encrypted.contains(":WRAP "));
    assert!(encrypted.contains("DATABASE_URL "));
    assert!(encrypted.contains("API_KEY "));

    // Verify signer_pub is always embedded in output signature
    let doc = parse_kv_document(&encrypted).unwrap();
    assert_eq!(
        doc.signature().signer_pub.protected.subject_handle,
        ALICE_MEMBER_HANDLE
    );

    // Decrypt and verify
    let verified_doc = verify_kv_document(&doc).unwrap();
    let decrypted_map_zeroizing =
        decrypt_kv_document_with_context(&verified_doc, ALICE_MEMBER_HANDLE, &key_ctx).unwrap();
    let decrypted_map: HashMap<String, String> = decrypted_map_zeroizing
        .value
        .into_iter()
        .map(|(k, v)| (k, String::from_utf8(v.to_vec()).unwrap()))
        .collect();
    assert_eq!(
        decrypted_map.get("DATABASE_URL").map(String::as_str),
        Some("postgres://localhost")
    );
    assert_eq!(
        decrypted_map.get("API_KEY").map(String::as_str),
        Some("secret123")
    );
}

const ALL_KIND_COMBINATIONS: [(KemKeyKind, SigKeyKind); 4] = [
    (KemKeyKind::X25519, SigKeyKind::Ed25519),
    (KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519),
    (KemKeyKind::XWing, SigKeyKind::Ed25519),
    (KemKeyKind::XWing, SigKeyKind::MlDsa65Ed25519),
];

#[test]
fn test_file_enc_round_trips_for_every_kem_and_signing_key_combination() {
    for (kem_kind, sig_kind) in ALL_KIND_COMBINATIONS {
        let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
        let kid =
            install_active_key_of_kinds(temp_dir.path(), ALICE_MEMBER_HANDLE, kem_kind, sig_kind);
        let keystore_root = temp_dir.path().join("keys");
        let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
        let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
        assert_eq!(key_ctx.signing_key().kind(), sig_kind);

        let signing = SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: &kid,
            signer_pub: public_key.clone(),
        };
        let members = vec![build_verified_recipient_key(public_key)];
        let encrypted = encrypt_file_content(b"payload", &members, &signing).unwrap();

        let doc: FileEncDocument = serde_json::from_str(&encrypted).unwrap();
        let verified = verify_file_document(&doc).unwrap();
        let decrypted =
            decrypt_file_document_with_context(&verified, ALICE_MEMBER_HANDLE, &key_ctx).unwrap();
        assert_eq!(decrypted.value.as_ref() as &[u8], b"payload");
    }
}

#[test]
fn test_kv_enc_round_trips_for_every_kem_and_signing_key_combination() {
    use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
    use crate::format::token::TokenCodec;
    use std::collections::HashMap;

    for (kem_kind, sig_kind) in ALL_KIND_COMBINATIONS {
        let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
        let kid =
            install_active_key_of_kinds(temp_dir.path(), ALICE_MEMBER_HANDLE, kem_kind, sig_kind);
        let keystore_root = temp_dir.path().join("keys");
        let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
        let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
        let mut kv_map = HashMap::new();
        kv_map.insert("API_KEY".to_string(), "secret123".to_string());

        let signing = SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: &kid,
            signer_pub: public_key.clone(),
        };
        let members = vec![build_verified_recipient_key(public_key)];
        let encrypted = encrypt_kv_map_with_wrap_mutation(
            &kv_map,
            &members,
            &signing,
            TokenCodec::JsonJcs,
            false,
            |_| Ok(()),
        )
        .unwrap();

        let doc = parse_kv_document(&encrypted).unwrap();
        let verified = verify_kv_document(&doc).unwrap();
        let decrypted =
            decrypt_kv_document_with_context(&verified, ALICE_MEMBER_HANDLE, &key_ctx).unwrap();
        let value = decrypted.value.into_iter().find(|(k, _)| k == "API_KEY");
        assert_eq!(value.map(|(_, v)| v.to_vec()), Some(b"secret123".to_vec()));
    }
}

fn other_alg_with_signature_of_its_length(kind: SigKeyKind) -> (&'static str, String) {
    match kind {
        SigKeyKind::Ed25519 => (
            crate::model::wire::algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
            crate::format::codec::base64_public::encode_base64url_nopad(&[0u8; 3373]),
        ),
        SigKeyKind::MlDsa65Ed25519 => (
            crate::model::wire::algorithm::SIGNATURE_ED25519,
            crate::format::codec::base64_public::encode_base64url_nopad(&[0u8; 64]),
        ),
    }
}

/// Spoil the embedded signer statement so that any verification of it fails.
fn spoil_signer_pub(signature: &mut crate::model::signature::ArtifactSignature) {
    signature.signer_pub.signature = "AAAA".to_string();
}

#[test]
fn test_file_enc_with_the_algorithm_of_the_other_kind_is_refused_before_the_signer_is_verified() {
    for sig_kind in [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519] {
        let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
        let kid = install_active_key_of_kinds(
            temp_dir.path(),
            ALICE_MEMBER_HANDLE,
            KemKeyKind::X25519,
            sig_kind,
        );
        let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
        let keystore_root = temp_dir.path().join("keys");
        let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
        let signing = SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: &kid,
            signer_pub: public_key.clone(),
        };
        let members = vec![build_verified_recipient_key(public_key)];
        let encrypted = encrypt_file_content(b"payload", &members, &signing).unwrap();
        let mut doc: FileEncDocument = serde_json::from_str(&encrypted).unwrap();
        verify_file_document(&doc).unwrap();

        let (alg, sig) = other_alg_with_signature_of_its_length(sig_kind);
        doc.signature.alg = alg.to_string();
        doc.signature.sig = sig;
        let error = verify_file_document(&doc).unwrap_err();
        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));

        // The mismatch is reported even when the signer statement is unusable,
        // because it is settled before that statement is verified.
        spoil_signer_pub(&mut doc.signature);
        let error = verify_file_document(&doc).unwrap_err();
        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    }
}

#[test]
fn test_kv_enc_with_the_algorithm_of_the_other_kind_is_refused_before_the_signer_is_verified() {
    use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
    use crate::format::token::TokenCodec;
    use std::collections::HashMap;

    for sig_kind in [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519] {
        let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
        let kid = install_active_key_of_kinds(
            temp_dir.path(),
            ALICE_MEMBER_HANDLE,
            KemKeyKind::X25519,
            sig_kind,
        );
        let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
        let keystore_root = temp_dir.path().join("keys");
        let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
        let mut kv_map = HashMap::new();
        kv_map.insert("API_KEY".to_string(), "secret123".to_string());
        let signing = SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: &kid,
            signer_pub: public_key.clone(),
        };
        let members = vec![build_verified_recipient_key(public_key)];
        let encrypted = encrypt_kv_map_with_wrap_mutation(
            &kv_map,
            &members,
            &signing,
            TokenCodec::JsonJcs,
            false,
            |_| Ok(()),
        )
        .unwrap();
        let mut doc = parse_kv_document(&encrypted).unwrap();
        verify_kv_document(&doc).unwrap();

        let (alg, sig) = other_alg_with_signature_of_its_length(sig_kind);
        doc.signature.alg = alg.to_string();
        doc.signature.sig = sig;
        let error = verify_kv_document(&doc).unwrap_err();
        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));

        spoil_signer_pub(&mut doc.signature);
        let error = verify_kv_document(&doc).unwrap_err();
        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    }
}
