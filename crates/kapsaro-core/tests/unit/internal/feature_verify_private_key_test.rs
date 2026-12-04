// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the check that a PrivateKey and its PublicKey carry the same public keys.
//! Covers an agreeing pair, a different KEM key of either suite, and a different
//! signing key of either kind, including a difference in one composite half only.

use super::{
    verify_private_kem_matches_public_key, verify_private_keys_match_public_key,
    verify_private_sig_matches_public_key,
};
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::crypto::sign::{
    derive_signing_key, generate_signing_key_seed, SigKeyKind, SigPublicKey, SigningKeySeed,
    ED25519_SEED_SIZE, MLDSA65_PUBLIC_KEY_SIZE, MLDSA65_SEED_SIZE,
};
use crate::error::PRIVATE_KEY_MISMATCH_RULE;
use crate::format::kem_key::encode_kem_public_key;
use crate::format::sig_key::{
    decode_sig_private_key, encode_sig_private_key, encode_sig_public_key,
};
use crate::model::private_key::PrivateKeyPlaintext;
use crate::model::public_key::PublicKey;
use crate::test_utils::keygen_helpers::keygen_test_with_kinds;
use crate::test_utils::{setup_test_keystore_from_fixtures, ALICE_MEMBER_HANDLE};
use crate::Error;
use zeroize::Zeroizing;

const SIG_KINDS: [SigKeyKind; 2] = [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519];

fn build_key_pair() -> (PrivateKeyPlaintext, PublicKey) {
    build_key_pair_of_kind(SigKeyKind::Ed25519)
}

fn build_key_pair_of_kind(sig_kind: SigKeyKind) -> (PrivateKeyPlaintext, PublicKey) {
    let home = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let ssh_public_key = std::fs::read_to_string(home.path().join(".ssh/test_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();
    keygen_test_with_kinds(
        KemKeyKind::X25519,
        sig_kind,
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

fn assert_private_key_mismatch(error: Error) {
    assert_eq!(error.rule(), Some(PRIVATE_KEY_MISMATCH_RULE), "{error}");
}

fn publish_sig_key(public_key: &mut PublicKey, key: &SigPublicKey) {
    public_key.protected.keys.sig = encode_sig_public_key(key);
}

fn store_sig_seed(plaintext: &mut PrivateKeyPlaintext, seed: &SigningKeySeed) {
    let public = derive_signing_key(seed).unwrap().public_key().clone();
    plaintext.keys.sig = encode_sig_private_key(seed, &public).unwrap();
}

fn stored_seed_bytes(plaintext: &PrivateKeyPlaintext) -> Vec<u8> {
    let (seed, _) = decode_sig_private_key(&plaintext.keys.sig).unwrap();
    seed.as_bytes().to_vec()
}

fn composite_seed(mldsa: &[u8], ed25519: &[u8]) -> SigningKeySeed {
    let mut bytes = [0u8; MLDSA65_SEED_SIZE + ED25519_SEED_SIZE];
    bytes[..MLDSA65_SEED_SIZE].copy_from_slice(mldsa);
    bytes[MLDSA65_SEED_SIZE..].copy_from_slice(ed25519);
    SigningKeySeed::from_composite_zeroizing(Zeroizing::new(bytes))
}

fn another_composite_seed_bytes() -> Vec<u8> {
    generate_signing_key_seed(SigKeyKind::MlDsa65Ed25519)
        .unwrap()
        .as_bytes()
        .to_vec()
}

#[test]
fn test_matching_signing_public_keys_are_accepted_for_both_kinds() {
    for kind in SIG_KINDS {
        let (plaintext, public_key) = build_key_pair_of_kind(kind);
        verify_private_sig_matches_public_key(&plaintext, &public_key).unwrap();
        verify_private_keys_match_public_key(&plaintext, &public_key).unwrap();
    }
}

#[test]
fn test_a_public_key_with_another_signing_key_of_the_same_kind_error() {
    for kind in SIG_KINDS {
        let (plaintext, mut public_key) = build_key_pair_of_kind(kind);
        let other = derive_signing_key(&generate_signing_key_seed(kind).unwrap()).unwrap();
        publish_sig_key(&mut public_key, other.public_key());

        let error = verify_private_sig_matches_public_key(&plaintext, &public_key).unwrap_err();
        assert_private_key_mismatch(error);
        let error = verify_private_keys_match_public_key(&plaintext, &public_key).unwrap_err();
        assert_private_key_mismatch(error);
    }
}

#[test]
fn test_a_composite_key_differing_in_the_mldsa_half_only_error() {
    let (mut plaintext, public_key) = build_key_pair_of_kind(SigKeyKind::MlDsa65Ed25519);
    let published = stored_seed_bytes(&plaintext);
    let other = another_composite_seed_bytes();
    let seed = composite_seed(&other[..MLDSA65_SEED_SIZE], &published[MLDSA65_SEED_SIZE..]);
    store_sig_seed(&mut plaintext, &seed);

    let error = verify_private_sig_matches_public_key(&plaintext, &public_key).unwrap_err();
    assert_private_key_mismatch(error);
}

#[test]
fn test_a_composite_key_differing_in_the_ed25519_half_only_error() {
    let (mut plaintext, public_key) = build_key_pair_of_kind(SigKeyKind::MlDsa65Ed25519);
    let published = stored_seed_bytes(&plaintext);
    let other = another_composite_seed_bytes();
    let seed = composite_seed(&published[..MLDSA65_SEED_SIZE], &other[MLDSA65_SEED_SIZE..]);
    store_sig_seed(&mut plaintext, &seed);

    let error = verify_private_sig_matches_public_key(&plaintext, &public_key).unwrap_err();
    assert_private_key_mismatch(error);
}

#[test]
fn test_an_ed25519_public_key_equal_to_the_ed25519_half_of_a_composite_key_error() {
    let (plaintext, mut public_key) = build_key_pair_of_kind(SigKeyKind::MlDsa65Ed25519);
    let (_, composite_public) = decode_sig_private_key(&plaintext.keys.sig).unwrap();
    let half = SigPublicKey::from_slice(
        SigKeyKind::Ed25519,
        &composite_public.as_slice()[MLDSA65_PUBLIC_KEY_SIZE..],
    )
    .unwrap();
    publish_sig_key(&mut public_key, &half);

    let error = verify_private_sig_matches_public_key(&plaintext, &public_key).unwrap_err();
    assert_private_key_mismatch(error);
}

#[test]
fn test_the_combined_check_reports_a_kem_mismatch_with_the_same_rule() {
    let (plaintext, mut public_key) = build_key_pair();
    publish_other_kem_key(&mut public_key, KemKeyKind::X25519);
    let error = verify_private_keys_match_public_key(&plaintext, &public_key).unwrap_err();
    assert_private_key_mismatch(error);
}
