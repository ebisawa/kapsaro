// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the signing-scheme rules of trust store verification.
//! Covers both signing key kinds, the algorithm-to-key binding and its ordering.

use crate::crypto::kem::KemKeyKind;
use crate::crypto::sign::SigKeyKind;
use crate::feature::trust::signature::sign_trust_store;
use crate::feature::trust::signer_keys::SignerKeySnapshot;
use crate::feature::trust::verification::verify_trust_store;
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::trust_store::{TrustStoreDocument, TrustStoreProtected};
use crate::model::wire::algorithm;
use crate::model::wire::format::LOCAL_TRUST_V1;
use crate::test_support::storage::keystore::storage::load_public_key;
use crate::test_utils::keygen_helpers::install_active_key_of_kinds;
use crate::test_utils::ALICE_MEMBER_HANDLE;
use crate::test_utils::{setup_member_key_context, setup_test_keystore_from_fixtures};

struct SignedStore {
    doc: TrustStoreDocument,
    signer_keys: SignerKeySnapshot,
}

fn build_signed_store(sig_kind: SigKeyKind) -> SignedStore {
    let home = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let kid = install_active_key_of_kinds(
        home.path(),
        ALICE_MEMBER_HANDLE,
        KemKeyKind::X25519,
        sig_kind,
    );
    let key_ctx = setup_member_key_context(&home, ALICE_MEMBER_HANDLE, Some(&kid));
    let protected = TrustStoreProtected {
        format: LOCAL_TRUST_V1.to_string(),
        owner_handle: ALICE_MEMBER_HANDLE.to_string(),
        created_at: "2026-03-29T12:34:56Z".to_string(),
        updated_at: "2026-03-29T12:34:56Z".to_string(),
        known_keys: Vec::new(),
        recipient_sets: Vec::new(),
    };
    let doc = sign_trust_store(&protected, key_ctx.signing_key(), &kid).unwrap();
    let keystore_root = home.path().join("keys");
    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
    let signer_keys = SignerKeySnapshot::new(
        MemberHandle::try_from(ALICE_MEMBER_HANDLE).unwrap(),
        keystore_root,
        Some((Kid::from_canonical(kid).unwrap(), public_key)),
    );
    SignedStore { doc, signer_keys }
}

#[test]
fn test_verify_trust_store_accepts_a_store_signed_with_either_key_kind() {
    for sig_kind in [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519] {
        let store = build_signed_store(sig_kind);
        verify_trust_store(&store.doc, &store.signer_keys).unwrap();
    }
}

#[test]
fn test_verify_trust_store_rejects_a_composite_signature_with_only_one_part_tampered() {
    let mut store = build_signed_store(SigKeyKind::MlDsa65Ed25519);
    let mut bytes = crate::format::codec::base64_public::decode_base64url_nopad(
        &store.doc.signature.sig,
        "sig",
    )
    .unwrap();
    bytes[0] ^= 1;
    store.doc.signature.sig = encode_base64url_nopad(&bytes);
    assert!(verify_trust_store(&store.doc, &store.signer_keys).is_err());

    let mut store = build_signed_store(SigKeyKind::MlDsa65Ed25519);
    let mut bytes = crate::format::codec::base64_public::decode_base64url_nopad(
        &store.doc.signature.sig,
        "sig",
    )
    .unwrap();
    bytes[3309 + 5] ^= 1;
    store.doc.signature.sig = encode_base64url_nopad(&bytes);
    assert!(verify_trust_store(&store.doc, &store.signer_keys).is_err());
}

#[test]
fn test_verify_trust_store_reports_an_algorithm_of_the_other_kind_with_its_rule() {
    for (sig_kind, other_alg, other_sig_len) in [
        (
            SigKeyKind::Ed25519,
            algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
            3373,
        ),
        (SigKeyKind::MlDsa65Ed25519, algorithm::SIGNATURE_ED25519, 64),
    ] {
        let mut store = build_signed_store(sig_kind);
        store.doc.signature.alg = other_alg.to_string();
        store.doc.signature.sig = encode_base64url_nopad(&vec![0u8; other_sig_len]);

        let error = verify_trust_store(&store.doc, &store.signer_keys).unwrap_err();

        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    }
}

#[test]
fn test_verify_trust_store_reports_the_mismatch_before_the_signer_key_is_verified() {
    let mut store = build_signed_store(SigKeyKind::MlDsa65Ed25519);
    store.doc.signature.alg = algorithm::SIGNATURE_ED25519.to_string();
    store.doc.signature.sig = encode_base64url_nopad(&[0u8; 64]);
    let kid = Kid::from_canonical(store.doc.signature.kid.clone()).unwrap();
    let mut spoiled = store.signer_keys.find(&kid).unwrap().clone();
    spoiled.signature = "AAAA".to_string();
    let signer_keys = SignerKeySnapshot::new(
        store.signer_keys.owner().clone(),
        store.signer_keys.keystore_root().to_path_buf(),
        Some((kid, spoiled)),
    );

    let error = verify_trust_store(&store.doc, &signer_keys).unwrap_err();

    assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
}
