// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Composite ML-DSA-65 + Ed25519 signatures (id-MLDSA65-Ed25519-SHA512).
//!
//! Both component signatures are made over the same message representative
//! and a signature is valid only when both components verify.

use crate::crypto::build_crypto_operation_error;
use crate::crypto::rng::os_crypto_rng;
use crate::crypto::sign::ed25519::{sign_ed25519_bytes, verify_ed25519_bytes};
use crate::crypto::sign::{
    COMPOSITE_PUBLIC_KEY_SIZE, COMPOSITE_SEED_SIZE, COMPOSITE_SIGNATURE_SIZE,
    ED25519_PUBLIC_KEY_SIZE, ED25519_SEED_SIZE, MLDSA65_PUBLIC_KEY_SIZE, MLDSA65_SEED_SIZE,
    MLDSA65_SIGNATURE_SIZE,
};
use crate::Result;
use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed, Signature,
    VerifyingKey,
};
use rand::TryCryptoRng;
use sha2::{Digest, Sha512};
use zeroize::ZeroizeOnDrop;

/// Fixed prefix of the message representative.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// Algorithm label; it is also the context string of the ML-DSA component.
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

const SIGN_ERROR_MESSAGE: &str = "Composite signing failed";
const VERIFY_ERROR_MESSAGE: &str = "Signature verification failed";

/// Composite signing key: the expanded ML-DSA-65 key and the Ed25519 key.
pub struct CompositeSigningKey {
    mldsa: Box<ExpandedSigningKey<MlDsa65>>,
    ed25519: Ed25519SigningKey,
}

// Both components zeroize their own memory on drop.
impl ZeroizeOnDrop for CompositeSigningKey {}

/// Expand a composite seed into a signing key and its encoded public key.
pub fn derive_composite_key(
    seed: &[u8; COMPOSITE_SEED_SIZE],
) -> Result<(CompositeSigningKey, Box<[u8; COMPOSITE_PUBLIC_KEY_SIZE]>)> {
    let (mldsa_seed, ed25519_seed) = split_seed(seed)?;
    let mldsa = Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(mldsa_seed));
    let ed25519 = Ed25519SigningKey::from_bytes(ed25519_seed);

    let mut public_key = Box::new([0u8; COMPOSITE_PUBLIC_KEY_SIZE]);
    let (mldsa_part, ed25519_part) = public_key.split_at_mut(MLDSA65_PUBLIC_KEY_SIZE);
    mldsa_part.copy_from_slice(&mldsa.verifying_key().encode());
    ed25519_part.copy_from_slice(&ed25519.verifying_key().to_bytes());
    Ok((CompositeSigningKey { mldsa, ed25519 }, public_key))
}

/// Split a composite seed into its ML-DSA and Ed25519 parts by reference.
fn split_seed(seed: &[u8; COMPOSITE_SEED_SIZE]) -> Result<(&Seed, &[u8; ED25519_SEED_SIZE])> {
    let invalid = || build_crypto_operation_error("Invalid composite signing seed");
    let (mldsa_seed, rest) = seed
        .split_first_chunk::<MLDSA65_SEED_SIZE>()
        .ok_or_else(invalid)?;
    let (ed25519_seed, _) = rest
        .split_first_chunk::<ED25519_SEED_SIZE>()
        .ok_or_else(invalid)?;
    Ok((mldsa_seed.into(), ed25519_seed))
}

/// Build M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
fn build_message_representative(label: &[u8], ctx: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| build_crypto_operation_error("Signature context is too long"))?;
    let mut representative = Vec::with_capacity(PREFIX.len() + label.len() + 1 + ctx.len() + 64);
    representative.extend_from_slice(PREFIX);
    representative.extend_from_slice(label);
    representative.push(ctx_len);
    representative.extend_from_slice(ctx);
    representative.extend_from_slice(&Sha512::digest(message));
    Ok(representative)
}

/// Sign with both components using hedged ML-DSA signing.
pub fn sign_composite(
    key: &CompositeSigningKey,
    ctx: &[u8],
    message: &[u8],
) -> Result<Box<[u8; COMPOSITE_SIGNATURE_SIZE]>> {
    sign_composite_with_rng(key, ctx, message, &mut os_crypto_rng())
}

/// Sign with the given randomness source; any RNG failure aborts signing.
///
/// This stays private so that production signing always draws from the OS RNG.
fn sign_composite_with_rng<R: TryCryptoRng>(
    key: &CompositeSigningKey,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Box<[u8; COMPOSITE_SIGNATURE_SIZE]>> {
    let sign_error = || build_crypto_operation_error(SIGN_ERROR_MESSAGE);
    let representative = build_message_representative(LABEL, ctx, message)?;
    let mldsa_signature = key
        .mldsa
        .sign_randomized(&representative, LABEL, rng)
        .map_err(|_| sign_error())?
        .encode();
    let ed25519_signature =
        sign_ed25519_bytes(&representative, &key.ed25519).map_err(|_| sign_error())?;

    let mut signature = Box::new([0u8; COMPOSITE_SIGNATURE_SIZE]);
    let (mldsa_part, ed25519_part) = signature.split_at_mut(MLDSA65_SIGNATURE_SIZE);
    mldsa_part.copy_from_slice(&mldsa_signature);
    ed25519_part.copy_from_slice(&ed25519_signature);
    Ok(signature)
}

/// Verify both components. Every failure cause yields the same error.
pub fn verify_composite(
    public_key: &[u8; COMPOSITE_PUBLIC_KEY_SIZE],
    ctx: &[u8],
    message: &[u8],
    signature: &[u8; COMPOSITE_SIGNATURE_SIZE],
) -> Result<()> {
    let representative = build_message_representative(LABEL, ctx, message)?;
    let (mldsa_key, ed25519_key) = public_key.split_at(MLDSA65_PUBLIC_KEY_SIZE);
    let (mldsa_signature, ed25519_signature) = signature.split_at(MLDSA65_SIGNATURE_SIZE);

    let mldsa_valid = verify_mldsa_component(mldsa_key, &representative, mldsa_signature);
    let ed25519_valid = verify_ed25519_component(ed25519_key, &representative, ed25519_signature);
    // Non-short-circuit combination: both components always run.
    if mldsa_valid & ed25519_valid {
        Ok(())
    } else {
        Err(build_crypto_operation_error(VERIFY_ERROR_MESSAGE))
    }
}

fn verify_mldsa_component(public_key: &[u8], representative: &[u8], signature: &[u8]) -> bool {
    let (Ok(encoded_key), Ok(encoded_signature)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(public_key),
        EncodedSignature::<MlDsa65>::try_from(signature),
    ) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa65>::decode(&encoded_signature) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&encoded_key).verify_with_context(
        representative,
        LABEL,
        &signature,
    )
}

fn verify_ed25519_component(public_key: &[u8], representative: &[u8], signature: &[u8]) -> bool {
    let Ok(key_bytes) = <&[u8; ED25519_PUBLIC_KEY_SIZE]>::try_from(public_key) else {
        return false;
    };
    let Ok(verifying_key) = Ed25519VerifyingKey::from_bytes(key_bytes) else {
        return false;
    };
    verify_ed25519_bytes(representative, &verifying_key, signature).is_ok()
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/crypto_sign_composite_kat_test.rs"]
mod crypto_sign_composite_kat_test;

#[cfg(test)]
#[path = "../../../tests/unit/internal/crypto_sign_composite_test.rs"]
mod crypto_sign_composite_test;
