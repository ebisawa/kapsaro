// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Typed conversion between KEM key JWK documents and crypto KEM keys.
//! Checks the key type identifiers and fixed lengths of both supported suites.

use crate::crypto::kem::{
    derive_public_key_from_secret, KemKeyKind, KemPublicKey, KemSecretKey, X25519PublicKey,
    X25519SecretKey, XWingPublicKey, XWingSecretKey, XWING_PUBLIC_KEY_SIZE,
};
use crate::format::codec::base64_public::{decode_base64url_nopad_array, encode_base64url_nopad};
use crate::format::codec::base64_secret::{
    decode_base64url_nopad_secret_32, encode_base64url_nopad_secret_32,
};
use crate::model::private_key::{JwkAkpPrivateKey, JwkKemPrivateKey, JwkOkpPrivateKey};
use crate::model::public_key::{JwkAkpPublicKey, JwkKemPublicKey, JwkOkpPublicKey};
use crate::model::wire::jwk::{
    ALGORITHM_MLKEM768_X25519, CURVE_X25519, KEY_TYPE_AKP, KEY_TYPE_OKP,
};
use crate::support::secret::SecretArray;
use crate::{Error, Result};

const KEM_PUBLIC_LABEL: &str = "KEM public key";
const KEM_PRIVATE_LABEL: &str = "KEM private key";

/// The KEM suite a public key JWK is written for.
pub(crate) fn kem_public_key_kind(jwk: &JwkKemPublicKey) -> KemKeyKind {
    match jwk {
        JwkKemPublicKey::Okp(_) => KemKeyKind::X25519,
        JwkKemPublicKey::Akp(_) => KemKeyKind::XWing,
    }
}

/// Decode a KEM public key JWK into the crypto key of its suite.
pub(crate) fn decode_kem_public_key(jwk: &JwkKemPublicKey) -> Result<KemPublicKey> {
    match jwk {
        JwkKemPublicKey::Okp(okp) => {
            expect_identifier("KEM key type", KEY_TYPE_OKP, &okp.kty)?;
            expect_identifier("KEM curve", CURVE_X25519, &okp.crv)?;
            decode_x25519_public(&okp.x)
        }
        JwkKemPublicKey::Akp(akp) => {
            expect_identifier("KEM key type", KEY_TYPE_AKP, &akp.kty)?;
            expect_identifier("KEM algorithm", ALGORITHM_MLKEM768_X25519, &akp.alg)?;
            decode_xwing_public(&akp.pub_)
        }
    }
}

/// Decode a KEM private key JWK into its secret key and the public key it stores.
///
/// The stored public key is returned as written so that callers can compare it
/// with the one derived from the secret key.
pub(crate) fn decode_kem_private_key(
    jwk: &JwkKemPrivateKey,
) -> Result<(KemSecretKey, KemPublicKey)> {
    match jwk {
        JwkKemPrivateKey::Okp(okp) => {
            expect_identifier("KEM key type", KEY_TYPE_OKP, &okp.kty)?;
            expect_identifier("KEM curve", CURVE_X25519, &okp.crv)?;
            let seed = decode_base64url_nopad_secret_32(&okp.d, KEM_PRIVATE_LABEL)?;
            let secret = X25519SecretKey::from_zeroizing(seed.into_zeroizing());
            Ok((KemSecretKey::X25519(secret), decode_x25519_public(&okp.x)?))
        }
        JwkKemPrivateKey::Akp(akp) => {
            expect_identifier("KEM key type", KEY_TYPE_AKP, &akp.kty)?;
            expect_identifier("KEM algorithm", ALGORITHM_MLKEM768_X25519, &akp.alg)?;
            let seed = decode_base64url_nopad_secret_32(&akp.priv_, KEM_PRIVATE_LABEL)?;
            let secret = XWingSecretKey::from_zeroizing(seed.into_zeroizing());
            Ok((KemSecretKey::XWing(secret), decode_xwing_public(&akp.pub_)?))
        }
    }
}

/// Encode a crypto KEM public key as its JWK form.
pub(crate) fn encode_kem_public_key(public_key: &KemPublicKey) -> JwkKemPublicKey {
    match public_key {
        KemPublicKey::X25519(key) => JwkKemPublicKey::Okp(JwkOkpPublicKey {
            kty: KEY_TYPE_OKP.to_string(),
            crv: CURVE_X25519.to_string(),
            x: encode_base64url_nopad(key.as_bytes()),
        }),
        KemPublicKey::XWing(key) => JwkKemPublicKey::Akp(JwkAkpPublicKey {
            kty: KEY_TYPE_AKP.to_string(),
            alg: ALGORITHM_MLKEM768_X25519.to_string(),
            pub_: encode_base64url_nopad(key.as_bytes()),
        }),
    }
}

/// Encode a KEM secret key as its JWK form, deriving the public part from it.
pub(crate) fn encode_kem_private_key(secret_key: &KemSecretKey) -> Result<JwkKemPrivateKey> {
    let public_key = derive_public_key_from_secret(secret_key)?;
    Ok(match (secret_key, &public_key) {
        (KemSecretKey::X25519(secret), KemPublicKey::X25519(public)) => {
            JwkKemPrivateKey::Okp(JwkOkpPrivateKey {
                kty: KEY_TYPE_OKP.to_string(),
                crv: CURVE_X25519.to_string(),
                x: encode_base64url_nopad(public.as_bytes()),
                d: encode_secret_seed(secret.as_bytes()),
            })
        }
        (KemSecretKey::XWing(secret), KemPublicKey::XWing(public)) => {
            JwkKemPrivateKey::Akp(JwkAkpPrivateKey {
                kty: KEY_TYPE_AKP.to_string(),
                alg: ALGORITHM_MLKEM768_X25519.to_string(),
                pub_: encode_base64url_nopad(public.as_bytes()),
                priv_: encode_secret_seed(secret.as_bytes()),
            })
        }
        _ => {
            return Err(Error::build_crypto_error(
                "Derived KEM public key does not match the secret key suite".to_string(),
            ))
        }
    })
}

fn encode_secret_seed(seed: &[u8; 32]) -> String {
    encode_base64url_nopad_secret_32(&SecretArray::new(*seed)).into_plain_string_for_output()
}

fn decode_x25519_public(x: &str) -> Result<KemPublicKey> {
    let bytes = decode_base64url_nopad_array::<32>(x, KEM_PUBLIC_LABEL)?;
    Ok(KemPublicKey::X25519(X25519PublicKey::from_bytes(bytes)))
}

fn decode_xwing_public(value: &str) -> Result<KemPublicKey> {
    let bytes = decode_base64url_nopad_array::<XWING_PUBLIC_KEY_SIZE>(value, KEM_PUBLIC_LABEL)?;
    Ok(KemPublicKey::XWing(XWingPublicKey::from_slice(&bytes)?))
}

fn expect_identifier(label: &str, expected: &str, actual: &str) -> Result<()> {
    if actual == expected {
        return Ok(());
    }
    Err(Error::build_crypto_error(format!(
        "Invalid {}: expected '{}', got '{}'",
        label, expected, actual
    )))
}

#[cfg(test)]
#[path = "../../tests/unit/internal/format_kem_key_test.rs"]
mod format_kem_key_test;
