// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the check that a PrivateKey and its PublicKey carry the same KEM public key.
//! Covers an agreeing pair and a different KEM key of either suite.

use super::verify_private_kem_matches_public_key;
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::format::kem_key::encode_kem_public_key;
use crate::model::private_key::PrivateKeyPlaintext;
use crate::model::public_key::PublicKey;
use crate::test_utils::{keygen_test, setup_test_keystore_from_fixtures, ALICE_MEMBER_HANDLE};

fn build_key_pair() -> (PrivateKeyPlaintext, PublicKey) {
    let home = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let ssh_public_key = std::fs::read_to_string(home.path().join(".ssh/test_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();
    keygen_test(
        ALICE_MEMBER_HANDLE,
        &home.path().join(".ssh/test_ed25519"),
        &ssh_public_key,
    )
    .unwrap()
}

fn publish_other_kem_key(public_key: &mut PublicKey, kind: KemKeyKind) {
    let (_, other) = generate_keypair(kind).unwrap();
    public_key.protected.keys.kem = encode_kem_public_key(&other);
}

#[test]
fn test_matching_kem_public_keys_are_accepted() {
    let (plaintext, public_key) = build_key_pair();
    verify_private_kem_matches_public_key(&plaintext, &public_key).unwrap();
}

#[test]
fn test_a_public_key_with_another_kem_key_is_rejected_for_either_suite() {
    for kind in [KemKeyKind::XWing, KemKeyKind::X25519] {
        let (plaintext, mut public_key) = build_key_pair();
        publish_other_kem_key(&mut public_key, kind);
        assert!(
            verify_private_kem_matches_public_key(&plaintext, &public_key).is_err(),
            "{kind:?}"
        );
    }
}
