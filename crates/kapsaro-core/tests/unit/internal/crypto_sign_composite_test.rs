// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests for the composite ML-DSA-65 + Ed25519 signature

use crate::crypto::build_crypto_operation_error;
use crate::crypto::sign::composite::{
    derive_composite_key, sign_composite, sign_composite_with_rng, verify_composite,
    CompositeSigningKey, SIGN_ERROR_MESSAGE,
};
use crate::crypto::sign::ed25519::verify_ed25519_bytes;
use crate::crypto::sign::{
    SigKeyKind, SigningKey, SigningKeySeed, COMPOSITE_PUBLIC_KEY_SIZE, COMPOSITE_SEED_SIZE,
    COMPOSITE_SIGNATURE_SIZE, ED25519_PUBLIC_KEY_SIZE, MLDSA65_PUBLIC_KEY_SIZE,
    MLDSA65_SIGNATURE_SIZE,
};
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use rand::{TryCryptoRng, TryRng};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const MESSAGE: &[u8] = b"composite signature test message";

fn seed_bytes(fill: u8) -> [u8; COMPOSITE_SEED_SIZE] {
    let mut seed = [0u8; COMPOSITE_SEED_SIZE];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = fill.wrapping_add(i as u8);
    }
    seed
}

fn new_key(fill: u8) -> (CompositeSigningKey, Box<[u8; COMPOSITE_PUBLIC_KEY_SIZE]>) {
    derive_composite_key(&seed_bytes(fill)).unwrap()
}

fn signed(
    fill: u8,
) -> (
    Box<[u8; COMPOSITE_PUBLIC_KEY_SIZE]>,
    Box<[u8; COMPOSITE_SIGNATURE_SIZE]>,
) {
    let (key, public_key) = new_key(fill);
    let signature = sign_composite(&key, &[], MESSAGE).unwrap();
    (public_key, signature)
}

fn verify_error_text(
    public_key: &[u8; COMPOSITE_PUBLIC_KEY_SIZE],
    message: &[u8],
    signature: &[u8; COMPOSITE_SIGNATURE_SIZE],
) -> String {
    verify_composite(public_key, &[], message, signature)
        .unwrap_err()
        .to_string()
}

#[test]
fn test_sign_composite_roundtrip() {
    let (public_key, signature) = signed(1);
    verify_composite(&public_key, &[], MESSAGE, &signature).unwrap();
}

#[test]
fn test_sign_composite_with_same_key_and_message_differs_between_calls() {
    let (key, _) = new_key(1);
    let first = sign_composite(&key, &[], MESSAGE).unwrap();
    let second = sign_composite(&key, &[], MESSAGE).unwrap();
    assert_ne!(
        first[..MLDSA65_SIGNATURE_SIZE],
        second[..MLDSA65_SIGNATURE_SIZE]
    );
}

/// An RNG that always fails, to reach the signing error path.
struct FailingRng;

impl TryRng for FailingRng {
    type Error = std::fmt::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(std::fmt::Error)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(std::fmt::Error)
    }

    fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), Self::Error> {
        Err(std::fmt::Error)
    }
}

impl TryCryptoRng for FailingRng {}

#[test]
fn test_sign_composite_with_failing_rng_reports_the_uniform_signing_error() {
    let (key, _) = new_key(1);
    let error = sign_composite_with_rng(&key, &[], MESSAGE, &mut FailingRng).unwrap_err();
    assert_eq!(
        error.to_string(),
        build_crypto_operation_error(SIGN_ERROR_MESSAGE).to_string()
    );
}

#[test]
fn test_verify_composite_with_flipped_mldsa_bit_fails() {
    let (public_key, mut signature) = signed(1);
    signature[100] ^= 0x01;
    assert!(verify_composite(&public_key, &[], MESSAGE, &signature).is_err());
}

#[test]
fn test_verify_composite_with_flipped_ed25519_bit_fails() {
    let (public_key, mut signature) = signed(1);
    signature[MLDSA65_SIGNATURE_SIZE + 5] ^= 0x01;
    assert!(verify_composite(&public_key, &[], MESSAGE, &signature).is_err());
}

#[test]
fn test_verify_composite_with_wrong_message_fails() {
    let (public_key, signature) = signed(1);
    assert!(verify_composite(&public_key, &[], b"another message", &signature).is_err());
}

#[test]
fn test_verify_composite_with_wrong_context_fails() {
    let (public_key, signature) = signed(1);
    assert!(verify_composite(&public_key, b"ctx", MESSAGE, &signature).is_err());
}

#[test]
fn test_verify_composite_with_overlong_context_fails() {
    let (public_key, signature) = signed(1);
    assert!(verify_composite(&public_key, &[0u8; 256], MESSAGE, &signature).is_err());
}

#[test]
fn test_verify_composite_with_replaced_mldsa_key_half_fails() {
    let (mut public_key, signature) = signed(1);
    let (_, other) = new_key(2);
    public_key[..MLDSA65_PUBLIC_KEY_SIZE].copy_from_slice(&other[..MLDSA65_PUBLIC_KEY_SIZE]);
    assert!(verify_composite(&public_key, &[], MESSAGE, &signature).is_err());
}

#[test]
fn test_verify_composite_with_replaced_ed25519_key_half_fails() {
    let (mut public_key, signature) = signed(1);
    let (_, other) = new_key(2);
    public_key[MLDSA65_PUBLIC_KEY_SIZE..].copy_from_slice(&other[MLDSA65_PUBLIC_KEY_SIZE..]);
    assert!(verify_composite(&public_key, &[], MESSAGE, &signature).is_err());
}

#[test]
fn test_verify_composite_reports_the_same_error_for_every_failure_cause() {
    let (public_key, signature) = signed(1);

    let mut mldsa_failure = signature.clone();
    mldsa_failure[100] ^= 0x01;
    let mut ed25519_failure = signature.clone();
    ed25519_failure[MLDSA65_SIGNATURE_SIZE + 5] ^= 0x01;
    // An all-0xff ML-DSA part cannot be decoded as a signature.
    let mut undecodable = signature.clone();
    undecodable[..MLDSA65_SIGNATURE_SIZE].fill(0xff);
    let mut invalid_ed25519_point = public_key.clone();
    invalid_ed25519_point[MLDSA65_PUBLIC_KEY_SIZE..].fill(0xff);

    let expected = verify_error_text(&public_key, b"another message", &signature);
    assert_eq!(
        verify_error_text(&public_key, MESSAGE, &mldsa_failure),
        expected
    );
    assert_eq!(
        verify_error_text(&public_key, MESSAGE, &ed25519_failure),
        expected
    );
    assert_eq!(
        verify_error_text(&public_key, MESSAGE, &undecodable),
        expected
    );
    assert_eq!(
        verify_error_text(&invalid_ed25519_point, MESSAGE, &signature),
        expected
    );
}

#[test]
fn test_verify_composite_with_small_order_ed25519_key_half_fails() {
    let (public_key, signature) = signed(1);
    // The identity point has small order and must be rejected by strict verification.
    let mut identity = [0u8; ED25519_PUBLIC_KEY_SIZE];
    identity[0] = 1;
    let mut weak_key = public_key.clone();
    weak_key[MLDSA65_PUBLIC_KEY_SIZE..].copy_from_slice(&identity);
    assert!(verify_composite(&weak_key, &[], MESSAGE, &signature).is_err());
}

#[test]
fn test_sign_composite_ed25519_part_alone_does_not_verify_over_the_original_message() {
    let (public_key, signature) = signed(1);
    let key_bytes: [u8; ED25519_PUBLIC_KEY_SIZE] =
        public_key[MLDSA65_PUBLIC_KEY_SIZE..].try_into().unwrap();
    let verifying_key = Ed25519VerifyingKey::from_bytes(&key_bytes).unwrap();
    assert!(verify_ed25519_bytes(
        MESSAGE,
        &verifying_key,
        &signature[MLDSA65_SIGNATURE_SIZE..]
    )
    .is_err());
}

#[test]
fn test_signing_key_and_seed_debug_output_hides_secret_bytes() {
    let seed =
        SigningKeySeed::from_composite_zeroizing(Zeroizing::new([0xA7; COMPOSITE_SEED_SIZE]));
    let key = crate::crypto::sign::derive_signing_key(&seed).unwrap();
    let seed_debug = format!("{seed:?}");
    let key_debug = format!("{key:?}");
    assert!(!seed_debug.contains("167") && !seed_debug.to_lowercase().contains("a7"));
    assert!(!key_debug.contains("167") && !key_debug.to_lowercase().contains("a7"));
    assert!(seed_debug.contains("MlDsa65Ed25519"));
    assert_eq!(key.kind(), SigKeyKind::MlDsa65Ed25519);
}

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn test_secret_key_types_zeroize_on_drop() {
    assert_zeroize_on_drop::<SigningKey>();
    assert_zeroize_on_drop::<SigningKeySeed>();
    assert_zeroize_on_drop::<CompositeSigningKey>();
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa65>>();
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
}
