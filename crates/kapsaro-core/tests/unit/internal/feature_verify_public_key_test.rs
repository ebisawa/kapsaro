// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the self-signature of a PublicKey for each signing key kind.
//! The scheme and the signature length follow the kind of `keys.sig`.

use crate::crypto::kem::KemKeyKind;
use crate::crypto::sign::{
    SigKeyKind, COMPOSITE_SIGNATURE_SIZE, ED25519_SIGNATURE_SIZE, MLDSA65_SIGNATURE_SIZE,
};
use crate::feature::verify::public_key::verify_public_key_with_attestation_context;
use crate::format::codec::base64_public::{decode_base64url_nopad, encode_base64url_nopad};
use crate::model::public_key::PublicKey;
use crate::service_test_utils::flip_signature_byte;
use crate::test_utils::keygen_helpers::keygen_test_with_kinds;
use crate::test_utils::{setup_test_keystore_from_fixtures, ALICE_MEMBER_HANDLE};

fn generate_public_key(kem_kind: KemKeyKind, sig_kind: SigKeyKind) -> PublicKey {
    let home = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let ssh_priv = home.path().join(".ssh").join("test_ed25519");
    let ssh_pub = std::fs::read_to_string(home.path().join(".ssh").join("test_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();
    keygen_test_with_kinds(kem_kind, sig_kind, ALICE_MEMBER_HANDLE, &ssh_priv, &ssh_pub)
        .unwrap()
        .1
}

#[test]
fn test_self_signature_verifies_for_every_kem_and_signing_key_combination() {
    for kem_kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        for sig_kind in [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519] {
            let public_key = generate_public_key(kem_kind, sig_kind);
            verify_public_key_with_attestation_context(&public_key, "test").unwrap();
        }
    }
}

#[test]
fn test_self_signature_has_the_length_of_its_signing_key_kind() {
    for (kind, length) in [
        (SigKeyKind::Ed25519, ED25519_SIGNATURE_SIZE),
        (SigKeyKind::MlDsa65Ed25519, COMPOSITE_SIGNATURE_SIZE),
    ] {
        let public_key = generate_public_key(KemKeyKind::X25519, kind);
        let bytes = decode_base64url_nopad(&public_key.signature, "signature").unwrap();
        assert_eq!(bytes.len(), length);
    }
}

#[test]
fn test_composite_self_signature_with_only_one_part_tampered_error() {
    for index in [0usize, MLDSA65_SIGNATURE_SIZE + 5] {
        let mut public_key = generate_public_key(KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519);
        public_key.signature = flip_signature_byte(&public_key.signature, index);
        assert!(verify_public_key_with_attestation_context(&public_key, "test").is_err());
    }
}

#[test]
fn test_self_signature_of_the_length_of_the_other_kind_error() {
    let mut ed25519_key = generate_public_key(KemKeyKind::X25519, SigKeyKind::Ed25519);
    ed25519_key.signature = encode_base64url_nopad(&[0u8; COMPOSITE_SIGNATURE_SIZE]);
    assert!(verify_public_key_with_attestation_context(&ed25519_key, "test").is_err());

    let mut composite_key = generate_public_key(KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519);
    composite_key.signature = encode_base64url_nopad(&[0u8; ED25519_SIGNATURE_SIZE]);
    assert!(verify_public_key_with_attestation_context(&composite_key, "test").is_err());
}
