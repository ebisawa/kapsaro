// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Pure key material builders used during key generation.

use crate::crypto::kem::{
    derive_public_key_from_secret, generate_keypair as generate_kem_keypair, KemKeyKind,
    KemPublicKey, KemSecretKey,
};
use crate::crypto::sign::{
    derive_signing_key, generate_signing_key_seed, SigKeyKind, SigPublicKey, SigningKey,
    SigningKeySeed,
};
use crate::format::kem_key::{
    decode_kem_private_key, encode_kem_private_key, encode_kem_public_key,
};
use crate::format::sig_key::{
    decode_sig_private_key, encode_sig_private_key, encode_sig_public_key,
};
use crate::model::private_key::{IdentityKeysPrivate, PrivateKeyPlaintext};
use crate::model::public_key::IdentityKeys;
use crate::{Error, Result};
use zeroize::ZeroizeOnDrop;

#[derive(ZeroizeOnDrop)]
pub struct KeypairMaterial {
    pub kem_sk: KemSecretKey,
    #[zeroize(skip)]
    pub kem_pk: KemPublicKey,
    /// Seed of the signing key; it is what the private key document stores.
    pub sig_seed: SigningKeySeed,
    pub sig_sk: SigningKey,
    #[zeroize(skip)]
    pub sig_pk: SigPublicKey,
}

/// Generate a new key pair (KEM and signing keys of the given kinds).
pub fn generate_keypairs(kem_kind: KemKeyKind, sig_kind: SigKeyKind) -> Result<KeypairMaterial> {
    let (kem_sk, kem_pk) = generate_kem_keypair(kem_kind)?;

    let sig_seed = generate_signing_key_seed(sig_kind)?;
    let sig_sk = derive_signing_key(&sig_seed)?;
    let sig_pk = sig_sk.public_key().clone();

    Ok(KeypairMaterial {
        kem_sk,
        kem_pk,
        sig_seed,
        sig_sk,
        sig_pk,
    })
}

/// Build identity keys from KEM and signing public keys.
pub fn build_identity_keys(kem_pk: &KemPublicKey, sig_pk: &SigPublicKey) -> Result<IdentityKeys> {
    Ok(IdentityKeys {
        kem: encode_kem_public_key(kem_pk),
        sig: encode_sig_public_key(sig_pk),
    })
}

/// Build private key plaintext from the KEM secret key and the signing seed.
pub fn build_private_key_plaintext(
    kem_sk: &KemSecretKey,
    sig_seed: &SigningKeySeed,
    sig_pk: &SigPublicKey,
) -> Result<PrivateKeyPlaintext> {
    Ok(PrivateKeyPlaintext {
        keys: IdentityKeysPrivate {
            kem: encode_kem_private_key(kem_sk)?,
            sig: encode_sig_private_key(sig_seed, sig_pk)?,
        },
    })
}

/// Validate that a signing seed derives to the stored public key and return the derived key.
///
/// The two public keys are compared in constant time, as key material is. The
/// seed is expanded once here; callers keep the returned key rather than
/// deriving it again.
pub fn verify_sig_consistency(
    seed: &SigningKeySeed,
    stored_public_key: &SigPublicKey,
) -> Result<SigningKey> {
    let signing_key = derive_signing_key(seed)?;
    if !signing_key.public_key().ct_matches(stored_public_key) {
        return Err(Error::build_crypto_error(format!(
            "{} key pair inconsistency: private key does not derive to public key",
            seed.kind().wire_name()
        )));
    }
    Ok(signing_key)
}

/// Validate that a KEM secret key derives to the stored public key.
///
/// The two public keys are compared in constant time, as key material is.
pub fn verify_kem_consistency(
    kem_secret_key: &KemSecretKey,
    stored_public_key: &KemPublicKey,
) -> Result<()> {
    let derived_public = derive_public_key_from_secret(kem_secret_key)?;
    if !derived_public.ct_matches(stored_public_key) {
        return Err(Error::build_crypto_error(format!(
            "{} KEM key pair inconsistency: private key does not derive to public key",
            kem_secret_key.kind().wire_name()
        )));
    }
    Ok(())
}

/// Validate private key plaintext key material and return its signing key.
pub(crate) fn verify_private_key_material(plaintext: &PrivateKeyPlaintext) -> Result<SigningKey> {
    let (kem_sk, kem_stored_pk) = decode_kem_private_key(&plaintext.keys.kem)?;
    verify_kem_consistency(&kem_sk, &kem_stored_pk)?;

    let (sig_seed, sig_stored_pk) = decode_sig_private_key(&plaintext.keys.sig)?;
    verify_sig_consistency(&sig_seed, &sig_stored_pk)
}
