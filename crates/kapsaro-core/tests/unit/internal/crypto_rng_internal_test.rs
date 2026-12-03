// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::BufferedCryptoRng;
use rand::Rng;
use zeroize::Zeroizing;

#[test]
fn test_buffered_crypto_rng_supplies_exact_bytes() {
    let seed = Zeroizing::new([7u8; 32]);
    let mut rng = BufferedCryptoRng::new(seed);
    let mut output = [0u8; 32];

    rng.fill_bytes(&mut output);

    assert_eq!(output, [7u8; 32]);
    rng.ensure_consumed_exactly().unwrap();
}

#[test]
fn test_buffered_crypto_rng_rejects_partial_consumption() {
    let seed = Zeroizing::new([7u8; 32]);
    let mut rng = BufferedCryptoRng::new(seed);
    let mut output = [0u8; 16];

    rng.fill_bytes(&mut output);

    let err = rng.ensure_consumed_exactly().unwrap_err();
    assert_eq!(
        err.to_string(),
        "Cryptographic error: HPKE sender RNG consumed unexpected randomness"
    );
}

#[test]
fn test_buffered_crypto_rng_rejects_extra_consumption() {
    let seed = Zeroizing::new([7u8; 32]);
    let mut rng = BufferedCryptoRng::new(seed);
    let mut output = [0u8; 33];

    rng.fill_bytes(&mut output);

    assert_eq!(output, [0u8; 33]);
    let err = rng.ensure_consumed_exactly().unwrap_err();
    assert_eq!(
        err.to_string(),
        "Cryptographic error: HPKE sender RNG consumed unexpected randomness"
    );
}

#[test]
fn test_buffered_crypto_rng_rejects_integer_generation() {
    let seed = Zeroizing::new([7u8; 32]);
    let mut rng = BufferedCryptoRng::new(seed);

    assert_eq!(rng.next_u32(), 0);

    let err = rng.ensure_consumed_exactly().unwrap_err();
    assert_eq!(
        err.to_string(),
        "Cryptographic error: HPKE sender RNG consumed unexpected randomness"
    );
}

#[test]
fn test_buffered_crypto_rng_of_64_bytes_requires_exactly_64_bytes() {
    let mut partial = BufferedCryptoRng::<64>::from_fixed_bytes([5u8; 64]);
    let mut first_half = [0u8; 32];
    partial.fill_bytes(&mut first_half);
    assert!(partial.ensure_consumed_exactly().is_err());

    let mut full = BufferedCryptoRng::<64>::from_fixed_bytes([5u8; 64]);
    let mut output = [0u8; 64];
    full.fill_bytes(&mut output);
    assert_eq!(output, [5u8; 64]);
    full.ensure_consumed_exactly().unwrap();
}

#[test]
fn test_hpke_sender_setup_rng_supplies_the_requested_size() {
    let mut rng = super::hpke_sender_setup_rng::<64>().unwrap();
    let mut output = [0u8; 64];

    rng.fill_bytes(&mut output);

    rng.ensure_consumed_exactly().unwrap();
}
