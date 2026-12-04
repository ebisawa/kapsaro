// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Typed conversion between signing key JWK documents and crypto signing keys.
//! Checks the key type identifiers and fixed lengths of both supported schemes.

use crate::crypto::sign::{SigKeyKind, SigPublicKey, SigningKeySeed, COMPOSITE_PUBLIC_KEY_SIZE};
use crate::format::codec::base64_public::{decode_base64url_nopad_array, encode_base64url_nopad};
use crate::format::codec::base64_secret::{
    decode_base64url_nopad_secret_32, decode_base64url_nopad_secret_64,
    encode_base64url_nopad_secret_slice,
};
use crate::model::private_key::{JwkAkpPrivateKey, JwkOkpPrivateKey, JwkSigPrivateKey};
use crate::model::public_key::{JwkAkpPublicKey, JwkOkpPublicKey, JwkSigPublicKey};
use crate::model::wire::jwk::{
    ALGORITHM_MLDSA65_ED25519_SHA512, CURVE_ED25519, KEY_TYPE_AKP, KEY_TYPE_OKP,
};
use crate::{Error, Result};

const SIG_PUBLIC_LABEL: &str = "signature public key";
const SIG_PRIVATE_LABEL: &str = "signature private key";

/// The signing scheme a public key JWK is written for, judged by its identifiers alone.
///
/// The key bytes are not read, so a statement whose key material is damaged
/// still names its scheme.
pub(crate) fn sig_public_key_kind(jwk: &JwkSigPublicKey) -> Result<SigKeyKind> {
    match jwk {
        JwkSigPublicKey::Okp(okp) => expect_okp_identifiers(&okp.kty, &okp.crv),
        JwkSigPublicKey::Akp(akp) => expect_akp_identifiers(&akp.kty, &akp.alg),
    }
}

/// Decode a signing public key JWK into the crypto key of its scheme.
///
/// A key whose components cannot be parsed is rejected here, before any
/// signature is checked against it.
pub(crate) fn decode_sig_public_key(jwk: &JwkSigPublicKey) -> Result<SigPublicKey> {
    let kind = sig_public_key_kind(jwk)?;
    let encoded = match jwk {
        JwkSigPublicKey::Okp(okp) => &okp.x,
        JwkSigPublicKey::Akp(akp) => &akp.pub_,
    };
    let public_key = decode_public_bytes(kind, encoded)?;
    public_key.validate_encoding()?;
    Ok(public_key)
}

/// Decode a signing private key JWK into its seed and the public key it stores.
///
/// The stored public key is returned as written so that callers can compare it
/// with the one derived from the seed.
pub(crate) fn decode_sig_private_key(
    jwk: &JwkSigPrivateKey,
) -> Result<(SigningKeySeed, SigPublicKey)> {
    match jwk {
        JwkSigPrivateKey::Okp(okp) => {
            expect_okp_identifiers(&okp.kty, &okp.crv)?;
            let seed = decode_base64url_nopad_secret_32(&okp.d, SIG_PRIVATE_LABEL)?;
            let seed = SigningKeySeed::from_ed25519_zeroizing(seed.into_zeroizing());
            Ok((seed, decode_validated_public(SigKeyKind::Ed25519, &okp.x)?))
        }
        JwkSigPrivateKey::Akp(akp) => {
            expect_akp_identifiers(&akp.kty, &akp.alg)?;
            let seed = decode_base64url_nopad_secret_64(&akp.priv_, SIG_PRIVATE_LABEL)?;
            let seed = SigningKeySeed::from_composite_zeroizing(seed.into_zeroizing());
            let public = decode_validated_public(SigKeyKind::MlDsa65Ed25519, &akp.pub_)?;
            Ok((seed, public))
        }
    }
}

/// Encode a crypto signing public key as its JWK form.
pub(crate) fn encode_sig_public_key(public_key: &SigPublicKey) -> JwkSigPublicKey {
    let encoded = encode_base64url_nopad(public_key.as_slice());
    match public_key.kind() {
        SigKeyKind::Ed25519 => JwkSigPublicKey::Okp(JwkOkpPublicKey {
            kty: KEY_TYPE_OKP.to_string(),
            crv: CURVE_ED25519.to_string(),
            x: encoded,
        }),
        SigKeyKind::MlDsa65Ed25519 => JwkSigPublicKey::Akp(JwkAkpPublicKey {
            kty: KEY_TYPE_AKP.to_string(),
            alg: ALGORITHM_MLDSA65_ED25519_SHA512.to_string(),
            pub_: encoded,
        }),
    }
}

/// Encode a signing seed and its public key as the JWK form of their scheme.
pub(crate) fn encode_sig_private_key(
    seed: &SigningKeySeed,
    public_key: &SigPublicKey,
) -> Result<JwkSigPrivateKey> {
    if seed.kind() != public_key.kind() {
        return Err(Error::build_crypto_error(
            "Signing seed and public key are of different schemes".to_string(),
        ));
    }
    let public = encode_base64url_nopad(public_key.as_slice());
    let secret =
        encode_base64url_nopad_secret_slice(seed.as_bytes()).into_plain_string_for_output();
    Ok(match seed.kind() {
        SigKeyKind::Ed25519 => JwkSigPrivateKey::Okp(JwkOkpPrivateKey {
            kty: KEY_TYPE_OKP.to_string(),
            crv: CURVE_ED25519.to_string(),
            x: public,
            d: secret,
        }),
        SigKeyKind::MlDsa65Ed25519 => JwkSigPrivateKey::Akp(JwkAkpPrivateKey {
            kty: KEY_TYPE_AKP.to_string(),
            alg: ALGORITHM_MLDSA65_ED25519_SHA512.to_string(),
            pub_: public,
            priv_: secret,
        }),
    })
}

/// Decode a public key of a known scheme and reject one that cannot be parsed.
fn decode_validated_public(kind: SigKeyKind, encoded: &str) -> Result<SigPublicKey> {
    let public_key = decode_public_bytes(kind, encoded)?;
    public_key.validate_encoding()?;
    Ok(public_key)
}

fn decode_public_bytes(kind: SigKeyKind, encoded: &str) -> Result<SigPublicKey> {
    match kind {
        SigKeyKind::Ed25519 => {
            let bytes = decode_base64url_nopad_array::<32>(encoded, SIG_PUBLIC_LABEL)?;
            SigPublicKey::from_slice(kind, &bytes)
        }
        SigKeyKind::MlDsa65Ed25519 => {
            let bytes = decode_base64url_nopad_array::<COMPOSITE_PUBLIC_KEY_SIZE>(
                encoded,
                SIG_PUBLIC_LABEL,
            )?;
            SigPublicKey::from_slice(kind, &bytes)
        }
    }
}

fn expect_okp_identifiers(kty: &str, crv: &str) -> Result<SigKeyKind> {
    expect_identifier("signature key type", KEY_TYPE_OKP, kty)?;
    expect_identifier("signature curve", CURVE_ED25519, crv)?;
    Ok(SigKeyKind::Ed25519)
}

fn expect_akp_identifiers(kty: &str, alg: &str) -> Result<SigKeyKind> {
    expect_identifier("signature key type", KEY_TYPE_AKP, kty)?;
    expect_identifier("signature algorithm", ALGORITHM_MLDSA65_ED25519_SHA512, alg)?;
    Ok(SigKeyKind::MlDsa65Ed25519)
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
#[path = "../../tests/unit/internal/format_sig_key_test.rs"]
mod format_sig_key_test;
