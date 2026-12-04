// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests for the kind-aware signature facade

use crate::crypto::sign::{
    derive_signing_key, generate_signing_key_seed, sign_detached_bytes, verify_detached_signature,
    SigKeyKind, SigPublicKey, SignatureBytes, SigningKeySeed, COMPOSITE_PUBLIC_KEY_SIZE,
    COMPOSITE_SIGNATURE_SIZE, ED25519_PUBLIC_KEY_SIZE, ED25519_SIGNATURE_SIZE,
    MLDSA65_PUBLIC_KEY_SIZE,
};
use ed25519_dalek::SigningKey as DalekSigningKey;
use zeroize::Zeroizing;

const MESSAGE: &[u8] = b"signature facade test message";
const KINDS: [SigKeyKind; 2] = [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519];

fn public_key_of_kind(kind: SigKeyKind, fill: u8) -> SigPublicKey {
    let len = match kind {
        SigKeyKind::Ed25519 => ED25519_PUBLIC_KEY_SIZE,
        SigKeyKind::MlDsa65Ed25519 => COMPOSITE_PUBLIC_KEY_SIZE,
    };
    SigPublicKey::from_slice(kind, &vec![fill; len]).unwrap()
}

#[test]
fn test_sign_detached_bytes_roundtrip_for_each_kind() {
    for kind in KINDS {
        let seed = generate_signing_key_seed(kind).unwrap();
        assert_eq!(seed.kind(), kind);
        let key = derive_signing_key(&seed).unwrap();
        assert_eq!(key.kind(), kind);
        let signature = sign_detached_bytes(MESSAGE, &key).unwrap();
        assert_eq!(signature.kind(), kind);
        verify_detached_signature(MESSAGE, key.public_key(), &signature).unwrap();
        assert!(verify_detached_signature(b"other", key.public_key(), &signature).is_err());
    }
}

#[test]
fn test_derive_signing_key_is_deterministic_for_each_kind() {
    for kind in KINDS {
        let seed = generate_signing_key_seed(kind).unwrap();
        let first = derive_signing_key(&seed).unwrap();
        let second = derive_signing_key(&seed).unwrap();
        assert!(first.public_key().ct_matches(second.public_key()));
    }
}

#[test]
fn test_generate_signing_key_seed_returns_distinct_seeds() {
    for kind in KINDS {
        let first = generate_signing_key_seed(kind).unwrap();
        let second = generate_signing_key_seed(kind).unwrap();
        assert_ne!(first.as_bytes(), second.as_bytes());
    }
}

#[test]
fn test_generate_signing_key_seed_composite_halves_are_independent() {
    let seed = generate_signing_key_seed(SigKeyKind::MlDsa65Ed25519).unwrap();
    let (mldsa, ed25519) = seed.as_bytes().split_at(32);
    assert_eq!(seed.as_bytes().len(), 64);
    assert_ne!(mldsa, ed25519);
}

#[test]
fn test_derive_signing_key_ed25519_public_key_matches_dalek() {
    let seed_bytes = [7u8; 32];
    let seed = SigningKeySeed::from_ed25519_zeroizing(Zeroizing::new(seed_bytes));
    let key = derive_signing_key(&seed).unwrap();
    let expected = DalekSigningKey::from_bytes(&seed_bytes)
        .verifying_key()
        .to_bytes();
    assert_eq!(key.public_key().as_slice(), expected.as_slice());
}

#[test]
fn test_verify_detached_signature_with_kind_mismatch_error() {
    let ed25519 =
        derive_signing_key(&generate_signing_key_seed(SigKeyKind::Ed25519).unwrap()).unwrap();
    let composite =
        derive_signing_key(&generate_signing_key_seed(SigKeyKind::MlDsa65Ed25519).unwrap())
            .unwrap();
    let ed25519_signature = sign_detached_bytes(MESSAGE, &ed25519).unwrap();
    let composite_signature = sign_detached_bytes(MESSAGE, &composite).unwrap();

    assert!(
        verify_detached_signature(MESSAGE, composite.public_key(), &ed25519_signature).is_err()
    );
    assert!(
        verify_detached_signature(MESSAGE, ed25519.public_key(), &composite_signature).is_err()
    );
}

#[test]
fn test_sig_public_key_ct_matches_compares_kind_and_bytes() {
    let a = public_key_of_kind(SigKeyKind::Ed25519, 1);
    assert!(a.ct_matches(&public_key_of_kind(SigKeyKind::Ed25519, 1)));
    assert!(!a.ct_matches(&public_key_of_kind(SigKeyKind::Ed25519, 2)));
    assert_eq!(a, public_key_of_kind(SigKeyKind::Ed25519, 1));

    let composite = public_key_of_kind(SigKeyKind::MlDsa65Ed25519, 1);
    assert!(composite.ct_matches(&public_key_of_kind(SigKeyKind::MlDsa65Ed25519, 1)));
    assert!(!composite.ct_matches(&public_key_of_kind(SigKeyKind::MlDsa65Ed25519, 2)));
}

#[test]
fn test_sig_public_key_ct_matches_rejects_ed25519_key_equal_to_composite_half() {
    let composite = public_key_of_kind(SigKeyKind::MlDsa65Ed25519, 9);
    let half = SigPublicKey::from_slice(
        SigKeyKind::Ed25519,
        &composite.as_slice()[MLDSA65_PUBLIC_KEY_SIZE..],
    )
    .unwrap();
    assert_eq!(
        half.as_slice(),
        &composite.as_slice()[MLDSA65_PUBLIC_KEY_SIZE..]
    );
    assert!(!half.ct_matches(&composite));
    assert!(!composite.ct_matches(&half));
}

#[test]
fn test_sig_public_key_from_slice_enforces_exact_length() {
    for (kind, exact) in [
        (SigKeyKind::Ed25519, ED25519_PUBLIC_KEY_SIZE),
        (SigKeyKind::MlDsa65Ed25519, COMPOSITE_PUBLIC_KEY_SIZE),
    ] {
        assert!(SigPublicKey::from_slice(kind, &vec![0; exact - 1]).is_err());
        assert!(SigPublicKey::from_slice(kind, &vec![0; exact]).is_ok());
        assert!(SigPublicKey::from_slice(kind, &vec![0; exact + 1]).is_err());
    }
}

#[test]
fn test_signature_bytes_from_slice_enforces_exact_length() {
    for (kind, exact) in [
        (SigKeyKind::Ed25519, ED25519_SIGNATURE_SIZE),
        (SigKeyKind::MlDsa65Ed25519, COMPOSITE_SIGNATURE_SIZE),
    ] {
        assert!(SignatureBytes::from_slice(kind, &vec![0; exact - 1]).is_err());
        assert_eq!(
            SignatureBytes::from_slice(kind, &vec![0; exact])
                .unwrap()
                .as_slice()
                .len(),
            exact
        );
        assert!(SignatureBytes::from_slice(kind, &vec![0; exact + 1]).is_err());
    }
}

/// The identity point: a valid encoding of a small-order Ed25519 key.
fn small_order_ed25519_point() -> [u8; ED25519_PUBLIC_KEY_SIZE] {
    let mut point = [0u8; ED25519_PUBLIC_KEY_SIZE];
    point[0] = 1;
    point
}

#[test]
fn test_sig_public_key_validate_encoding_accepts_derived_keys() {
    for kind in KINDS {
        let key = derive_signing_key(&generate_signing_key_seed(kind).unwrap()).unwrap();
        key.public_key().validate_encoding().unwrap();
    }
}

#[test]
fn test_sig_public_key_validate_encoding_with_small_order_ed25519_key_error() {
    let key = SigPublicKey::from_slice(SigKeyKind::Ed25519, &small_order_ed25519_point()).unwrap();
    assert!(key.validate_encoding().is_err());
}

#[test]
fn test_sig_public_key_validate_encoding_with_small_order_composite_half_error() {
    let valid = derive_signing_key(&generate_signing_key_seed(SigKeyKind::MlDsa65Ed25519).unwrap())
        .unwrap();
    let mut bytes = valid.public_key().as_slice().to_vec();
    bytes[MLDSA65_PUBLIC_KEY_SIZE..].copy_from_slice(&small_order_ed25519_point());
    let key = SigPublicKey::from_slice(SigKeyKind::MlDsa65Ed25519, &bytes).unwrap();
    assert!(key.validate_encoding().is_err());
}

#[test]
fn test_sig_public_key_validate_encoding_with_undecodable_ed25519_point_error() {
    // y = 2 is not the y coordinate of any curve point.
    let mut point = [0u8; ED25519_PUBLIC_KEY_SIZE];
    point[0] = 2;
    let key = SigPublicKey::from_slice(SigKeyKind::Ed25519, &point).unwrap();
    assert!(key.validate_encoding().is_err());
}
