// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Pure key material builders used during key generation.

use crate::crypto::kem::{
    derive_public_key_from_secret, generate_keypair as generate_kem_keypair, KemKeyKind,
    KemPublicKey, KemSecretKey,
};
use crate::crypto::rng::generate_secret_array;
use crate::format::codec::base64_public::{decode_base64url_nopad_array, encode_base64url_nopad};
use crate::format::codec::base64_secret::{
    decode_base64url_nopad_secret_32, encode_base64url_nopad_secret_32,
};
use crate::format::kem_key::{
    decode_kem_private_key, encode_kem_private_key, encode_kem_public_key,
};
use crate::model::private_key::{IdentityKeysPrivate, JwkOkpPrivateKey, PrivateKeyPlaintext};
use crate::model::public_key::{IdentityKeys, JwkOkpPublicKey};
use crate::model::wire::jwk::{self, CURVE_ED25519, KEY_TYPE_OKP};
use crate::support::secret::SecretArray;
use crate::{Error, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

#[derive(ZeroizeOnDrop)]
pub struct KeypairMaterial {
    pub kem_sk: KemSecretKey,
    #[zeroize(skip)]
    pub kem_pk: KemPublicKey,
    pub sig_sk: SigningKey,
    #[zeroize(skip)]
    pub sig_pk: VerifyingKey,
}

/// Generate a new key pair (KEM of the given kind and signing keys).
pub fn generate_keypairs(kem_kind: KemKeyKind) -> Result<KeypairMaterial> {
    let (kem_sk, kem_pk) = generate_kem_keypair(kem_kind)?;

    let sig_seed = generate_secret_array::<32>()?;
    let sig_sk = SigningKey::from_bytes(&sig_seed);
    let sig_pk: VerifyingKey = sig_sk.verifying_key();

    Ok(KeypairMaterial {
        kem_sk,
        kem_pk,
        sig_sk,
        sig_pk,
    })
}

/// Build identity keys from KEM and signing public keys.
pub fn build_identity_keys(kem_pk: &KemPublicKey, sig_pk: &VerifyingKey) -> Result<IdentityKeys> {
    Ok(IdentityKeys {
        kem: encode_kem_public_key(kem_pk),
        sig: JwkOkpPublicKey {
            kty: KEY_TYPE_OKP.to_string(),
            crv: CURVE_ED25519.to_string(),
            x: encode_base64url_nopad(sig_pk.as_bytes()),
        },
    })
}

/// Build private key plaintext from the KEM secret key and the signing keys.
pub fn build_private_key_plaintext(
    kem_sk: &KemSecretKey,
    sig_sk: &SigningKey,
    sig_pk: &VerifyingKey,
) -> Result<PrivateKeyPlaintext> {
    Ok(PrivateKeyPlaintext {
        keys: IdentityKeysPrivate {
            kem: encode_kem_private_key(kem_sk)?,
            sig: JwkOkpPrivateKey {
                kty: KEY_TYPE_OKP.to_string(),
                crv: jwk::CURVE_ED25519.to_string(),
                x: encode_base64url_nopad(sig_pk.as_bytes()),
                d: encode_base64url_nopad_secret_32(&SecretArray::new(*sig_sk.as_bytes()))
                    .into_plain_string_for_output(),
            },
        },
    })
}

/// Validate an OKP private/public key pair shape.
pub fn parse_okp_key(
    kty: &str,
    crv: &str,
    expected_crv: &str,
    d: &str,
    x: &str,
    label: &str,
) -> Result<(SecretArray<32>, [u8; 32])> {
    if kty != KEY_TYPE_OKP {
        return Err(Error::build_crypto_error(format!(
            "Invalid {} key type: expected '{}', got '{}'",
            label, KEY_TYPE_OKP, kty
        )));
    }
    if crv != expected_crv {
        return Err(Error::build_crypto_error(format!(
            "Invalid {} curve: expected '{}', got '{}'",
            label, expected_crv, crv
        )));
    }
    let d_bytes = decode_base64url_nopad_secret_32(d, &format!("{} private key", label))?;
    let x_bytes = decode_base64url_nopad_array(x, &format!("{} public key", label))?;
    Ok((d_bytes, x_bytes))
}

/// Validate that an Ed25519 private key derives to the provided public key.
///
/// The two public keys are compared in constant time, as key material is.
pub fn verify_ed25519_consistency(
    sig_d_bytes: &SecretArray<32>,
    sig_x_bytes: &[u8; 32],
) -> Result<()> {
    let signing_key = SigningKey::from_bytes(sig_d_bytes.as_array());
    let derived_vk = signing_key.verifying_key();
    let derived_x_bytes = derived_vk.as_bytes();
    if !bool::from(derived_x_bytes.as_slice().ct_eq(sig_x_bytes.as_slice())) {
        return Err(Error::build_crypto_error(
            "Ed25519 key pair inconsistency: private key does not derive to public key".to_string(),
        ));
    }
    Ok(())
}

/// Validate that a KEM secret key derives to the stored public key.
///
/// The two public keys are compared in constant time, as key material is.
pub fn verify_kem_consistency(
    kem_secret_key: &KemSecretKey,
    stored_public_key: &KemPublicKey,
) -> Result<()> {
    let derived_public = derive_public_key_from_secret(kem_secret_key)?;
    let matches = derived_public.kind() == stored_public_key.kind()
        && bool::from(
            derived_public
                .as_slice()
                .ct_eq(stored_public_key.as_slice()),
        );
    if !matches {
        return Err(Error::build_crypto_error(format!(
            "{:?} KEM key pair inconsistency: private key does not derive to public key",
            kem_secret_key.kind()
        )));
    }
    Ok(())
}

/// Validate private key plaintext key material.
pub(crate) fn verify_private_key_material(plaintext: &PrivateKeyPlaintext) -> Result<()> {
    let (kem_sk, kem_stored_pk) = decode_kem_private_key(&plaintext.keys.kem)?;
    verify_kem_consistency(&kem_sk, &kem_stored_pk)?;

    let sig = &plaintext.keys.sig;
    let (sig_d_bytes, sig_x_bytes) = parse_okp_key(
        &sig.kty,
        &sig.crv,
        jwk::CURVE_ED25519,
        &sig.d,
        &sig.x,
        "Sig",
    )?;
    verify_ed25519_consistency(&sig_d_bytes, &sig_x_bytes)?;

    Ok(())
}
