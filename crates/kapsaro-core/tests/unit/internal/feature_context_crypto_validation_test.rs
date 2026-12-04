// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Validation tests for feature::context::crypto module
//!
//! Tests for private key material validation helpers.

use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::crypto::sign::{
    derive_signing_key, generate_signing_key_seed, SigKeyKind, SigPublicKey, SigningKeySeed,
    COMPOSITE_SEED_SIZE, MLDSA65_PUBLIC_KEY_SIZE, MLDSA65_SEED_SIZE,
};
use crate::feature::context::crypto::{LocalKeyIdentity, PublicKeyMatch};
use crate::feature::key::material::{
    build_private_key_plaintext, generate_keypairs, verify_kem_consistency,
    verify_private_key_material, verify_sig_consistency,
};
use crate::format::sig_key::encode_sig_public_key;
use crate::model::private_key::{JwkKemPrivateKey, JwkSigPrivateKey, PrivateKeyPlaintext};
use crate::model::public_key::{JwkSigPublicKey, PublicKey};
use crate::test_utils::keygen_helpers::keygen_test_with_kinds;
use zeroize::Zeroizing;

const SIG_KINDS: [SigKeyKind; 2] = [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519];

fn assert_error_contains<T>(result: crate::Result<T>, fragment: &str) {
    let message = match result {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected an error containing '{fragment}'"),
    };
    assert!(message.contains(fragment), "got: {message}");
}

fn generate_sig_pair(kind: SigKeyKind) -> (SigningKeySeed, SigPublicKey) {
    let seed = generate_signing_key_seed(kind).unwrap();
    let public = derive_signing_key(&seed).unwrap().public_key().clone();
    (seed, public)
}

#[test]
fn test_verify_sig_consistency_accepts_matching_pair_of_both_kinds() {
    for kind in SIG_KINDS {
        let (seed, public) = generate_sig_pair(kind);
        let signing_key = verify_sig_consistency(&seed, &public).unwrap();
        assert_eq!(signing_key.public_key(), &public);
    }
}

#[test]
fn test_verify_sig_consistency_rejects_mismatched_pair_of_both_kinds() {
    for kind in SIG_KINDS {
        let (seed, _) = generate_sig_pair(kind);
        let (_, other_public) = generate_sig_pair(kind);
        let msg = verify_sig_consistency(&seed, &other_public)
            .unwrap_err()
            .to_string();
        assert!(msg.contains("key pair inconsistency"), "got: {msg}");
        assert!(msg.contains(kind.wire_name()), "got: {msg}");
    }
}

#[test]
fn test_verify_sig_consistency_rejects_public_key_of_another_kind() {
    let (seed, _) = generate_sig_pair(SigKeyKind::MlDsa65Ed25519);
    let (_, ed25519_public) = generate_sig_pair(SigKeyKind::Ed25519);
    assert_error_contains(
        verify_sig_consistency(&seed, &ed25519_public),
        "key pair inconsistency",
    );
}

#[test]
fn test_verify_sig_consistency_rejects_a_mismatch_in_the_mldsa_half_only() {
    let (seed, public) = generate_sig_pair(SigKeyKind::MlDsa65Ed25519);
    let (other_seed, _) = generate_sig_pair(SigKeyKind::MlDsa65Ed25519);
    // ML-DSA seed of the other key, Ed25519 seed of this key.
    let mut mixed = [0u8; COMPOSITE_SEED_SIZE];
    mixed[..MLDSA65_SEED_SIZE].copy_from_slice(&other_seed.as_bytes()[..MLDSA65_SEED_SIZE]);
    mixed[MLDSA65_SEED_SIZE..].copy_from_slice(&seed.as_bytes()[MLDSA65_SEED_SIZE..]);
    let mixed = SigningKeySeed::from_composite_zeroizing(Zeroizing::new(mixed));
    assert_error_contains(
        verify_sig_consistency(&mixed, &public),
        "key pair inconsistency",
    );
}

#[test]
fn test_verify_sig_consistency_rejects_a_mismatch_in_the_ed25519_half_only() {
    let (seed, public) = generate_sig_pair(SigKeyKind::MlDsa65Ed25519);
    let (other_seed, _) = generate_sig_pair(SigKeyKind::MlDsa65Ed25519);
    // ML-DSA seed of this key, Ed25519 seed of the other key.
    let mut mixed = [0u8; COMPOSITE_SEED_SIZE];
    mixed[..MLDSA65_SEED_SIZE].copy_from_slice(&seed.as_bytes()[..MLDSA65_SEED_SIZE]);
    mixed[MLDSA65_SEED_SIZE..].copy_from_slice(&other_seed.as_bytes()[MLDSA65_SEED_SIZE..]);
    let mixed = SigningKeySeed::from_composite_zeroizing(Zeroizing::new(mixed));
    assert_error_contains(
        verify_sig_consistency(&mixed, &public),
        "key pair inconsistency",
    );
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
    assert_error_contains(
        verify_kem_consistency(&secret, &x25519_public),
        "key pair inconsistency",
    );
}

fn build_plaintext_with_sig(kem_kind: KemKeyKind, sig_kind: SigKeyKind) -> PrivateKeyPlaintext {
    let keypairs = generate_keypairs(kem_kind, sig_kind).unwrap();
    build_private_key_plaintext(&keypairs.kem_sk, &keypairs.sig_seed, &keypairs.sig_pk).unwrap()
}

fn build_plaintext(kind: KemKeyKind) -> PrivateKeyPlaintext {
    build_plaintext_with_sig(kind, SigKeyKind::Ed25519)
}

#[test]
fn test_verify_private_key_material_accepts_all_kind_combinations() {
    for kem_kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        for sig_kind in SIG_KINDS {
            let plaintext = build_plaintext_with_sig(kem_kind, sig_kind);
            let signing_key = verify_private_key_material(&plaintext).unwrap();
            assert_eq!(signing_key.kind(), sig_kind);
        }
    }
}

#[test]
fn test_verify_private_key_material_rejects_composite_priv_that_does_not_match_pub() {
    let mut plaintext = build_plaintext_with_sig(KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519);
    let other = build_plaintext_with_sig(KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519);
    let (JwkSigPrivateKey::Akp(target), JwkSigPrivateKey::Akp(source)) =
        (&mut plaintext.keys.sig, &other.keys.sig)
    else {
        panic!("expected AKP signing keys");
    };
    target.priv_ = source.priv_.clone();

    let msg = verify_private_key_material(&plaintext)
        .unwrap_err()
        .to_string();
    assert!(msg.contains("key pair inconsistency"), "got: {msg}");
}

#[test]
fn test_verify_private_key_material_rejects_ed25519_d_that_does_not_match_x() {
    let mut plaintext = build_plaintext(KemKeyKind::X25519);
    let other = build_plaintext(KemKeyKind::X25519);
    let (JwkSigPrivateKey::Okp(target), JwkSigPrivateKey::Okp(source)) =
        (&mut plaintext.keys.sig, &other.keys.sig)
    else {
        panic!("expected OKP signing keys");
    };
    target.d = source.d.clone();

    let msg = verify_private_key_material(&plaintext)
        .unwrap_err()
        .to_string();
    assert!(msg.contains("key pair inconsistency"), "got: {msg}");
}

#[test]
fn test_verify_private_key_material_rejects_signing_key_with_wrong_identifiers() {
    let mut plaintext = build_plaintext(KemKeyKind::X25519);
    let JwkSigPrivateKey::Okp(okp) = &mut plaintext.keys.sig else {
        panic!("expected an OKP signing key");
    };
    okp.crv = "P-256".to_string();
    assert_error_contains(
        verify_private_key_material(&plaintext),
        "Invalid signature curve",
    );

    let mut plaintext = build_plaintext_with_sig(KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519);
    let JwkSigPrivateKey::Akp(akp) = &mut plaintext.keys.sig else {
        panic!("expected an AKP signing key");
    };
    akp.alg = "MLKEM768-X25519".to_string();
    assert_error_contains(
        verify_private_key_material(&plaintext),
        "Invalid signature algorithm",
    );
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

    assert_error_contains(
        verify_private_key_material(&plaintext),
        "key pair inconsistency",
    );
}

#[test]
fn test_verify_private_key_material_rejects_unsupported_akp_algorithm() {
    let mut plaintext = build_plaintext(KemKeyKind::XWing);
    let JwkKemPrivateKey::Akp(akp) = &mut plaintext.keys.kem else {
        panic!("expected an AKP KEM key");
    };
    akp.alg = "MLKEM1024-X448".to_string();

    assert_error_contains(
        verify_private_key_material(&plaintext),
        "Invalid KEM algorithm",
    );
}

const IDENTITY_HANDLE: &str = "alice@example.com";

/// Generate a key of the given kinds with real attestation and return its public document.
fn generate_public_key(sig_kind: SigKeyKind) -> PublicKey {
    let temp_dir = crate::test_utils::setup_test_keystore_from_fixtures(IDENTITY_HANDLE);
    let ssh_priv = temp_dir.path().join(".ssh").join("test_ed25519");
    let ssh_pub = std::fs::read_to_string(temp_dir.path().join(".ssh").join("test_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();
    keygen_test_with_kinds(
        KemKeyKind::X25519,
        sig_kind,
        IDENTITY_HANDLE,
        &ssh_priv,
        &ssh_pub,
    )
    .unwrap()
    .1
}

fn identity_of(public_key: &PublicKey) -> LocalKeyIdentity {
    LocalKeyIdentity::from_public_key(public_key).unwrap()
}

#[test]
fn test_local_key_identity_matches_its_own_public_key_for_both_kinds() {
    for kind in SIG_KINDS {
        let public_key = generate_public_key(kind);
        assert_eq!(
            identity_of(&public_key)
                .check_public_key(&public_key)
                .unwrap(),
            PublicKeyMatch::Matches
        );
    }
}

/// A document that keeps the handle and key id of the local key but carries
/// another signing public key is reported as exactly that.
#[test]
fn test_local_key_identity_reports_a_different_composite_signing_key() {
    let public_key = generate_public_key(SigKeyKind::MlDsa65Ed25519);
    let other = generate_public_key(SigKeyKind::MlDsa65Ed25519);
    let identity = identity_of(&public_key);
    let mut swapped = public_key.clone();
    swapped.protected.keys.sig = other.protected.keys.sig.clone();

    assert_eq!(
        identity.check_public_key(&swapped).unwrap(),
        PublicKeyMatch::SignaturePublicKeyMismatch
    );
}

#[test]
fn test_local_key_identity_reports_a_change_in_only_one_half_of_a_composite_key() {
    let public_key = generate_public_key(SigKeyKind::MlDsa65Ed25519);
    let other = generate_public_key(SigKeyKind::MlDsa65Ed25519);
    let identity = identity_of(&public_key);
    let own = decode_sig_public_key_bytes(&public_key);
    let foreign = decode_sig_public_key_bytes(&other);

    let mut mldsa_changed = own.clone();
    mldsa_changed[..MLDSA65_PUBLIC_KEY_SIZE].copy_from_slice(&foreign[..MLDSA65_PUBLIC_KEY_SIZE]);
    let mut ed25519_changed = own.clone();
    ed25519_changed[MLDSA65_PUBLIC_KEY_SIZE..].copy_from_slice(&foreign[MLDSA65_PUBLIC_KEY_SIZE..]);

    for changed in [mldsa_changed, ed25519_changed] {
        let mut document = public_key.clone();
        document.protected.keys.sig = encode_sig_public_key(
            &SigPublicKey::from_slice(SigKeyKind::MlDsa65Ed25519, &changed).unwrap(),
        );
        assert_eq!(
            identity.check_public_key(&document).unwrap(),
            PublicKeyMatch::SignaturePublicKeyMismatch
        );
    }
}

#[test]
fn test_local_key_identity_does_not_match_an_ed25519_key_equal_to_the_composite_half() {
    let public_key = generate_public_key(SigKeyKind::MlDsa65Ed25519);
    let identity = identity_of(&public_key);
    let half = SigPublicKey::from_slice(
        SigKeyKind::Ed25519,
        &decode_sig_public_key_bytes(&public_key)[MLDSA65_PUBLIC_KEY_SIZE..],
    )
    .unwrap();
    let mut document = public_key.clone();
    document.protected.keys.sig = encode_sig_public_key(&half);

    assert_eq!(
        identity.check_public_key(&document).unwrap(),
        PublicKeyMatch::SignaturePublicKeyMismatch
    );
}

fn decode_sig_public_key_bytes(public_key: &PublicKey) -> Vec<u8> {
    match &public_key.protected.keys.sig {
        JwkSigPublicKey::Akp(akp) => {
            crate::format::codec::base64_public::decode_base64url_nopad(&akp.pub_, "pub").unwrap()
        }
        JwkSigPublicKey::Okp(_) => panic!("expected a composite key"),
    }
}
