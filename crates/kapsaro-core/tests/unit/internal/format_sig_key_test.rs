// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the conversion between signing key JWK documents and crypto signing keys.
//! Covers both schemes, identifier checks, fixed-length checks, and point validity.

use super::{
    decode_sig_private_key, decode_sig_public_key, encode_sig_private_key, encode_sig_public_key,
    sig_public_key_kind,
};
use crate::crypto::kem::{generate_keypair as generate_kem_keypair, KemKeyKind};
use crate::crypto::sign::{
    derive_signing_key, generate_signing_key_seed, SigKeyKind, SigPublicKey, SigningKeySeed,
    ED25519_PUBLIC_KEY_SIZE,
};
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::kem_key::encode_kem_public_key;
use crate::model::private_key::{JwkAkpPrivateKey, JwkOkpPrivateKey, JwkSigPrivateKey};
use crate::model::public_key::{JwkAkpPublicKey, JwkOkpPublicKey, JwkSigPublicKey};
use crate::model::wire::jwk::{
    ALGORITHM_MLDSA65_ED25519_SHA512, CURVE_ED25519, CURVE_X25519, KEY_TYPE_AKP, KEY_TYPE_OKP,
};
use crate::Result;

const KINDS: [SigKeyKind; 2] = [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519];

fn error_text<T>(result: Result<T>) -> String {
    match result {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected an error"),
    }
}

fn assert_error_contains<T>(result: Result<T>, fragment: &str) {
    let text = error_text(result);
    assert!(text.contains(fragment), "got: {text}");
}

fn generate(kind: SigKeyKind) -> (SigningKeySeed, SigPublicKey) {
    let seed = generate_signing_key_seed(kind).unwrap();
    let public = derive_signing_key(&seed).unwrap().public_key().clone();
    (seed, public)
}

fn public_jwk(kind: SigKeyKind) -> JwkSigPublicKey {
    encode_sig_public_key(&generate(kind).1)
}

fn okp_public(kind: SigKeyKind) -> JwkOkpPublicKey {
    match public_jwk(kind) {
        JwkSigPublicKey::Okp(okp) => okp,
        JwkSigPublicKey::Akp(_) => panic!("expected an OKP key"),
    }
}

fn akp_public(kind: SigKeyKind) -> JwkAkpPublicKey {
    match public_jwk(kind) {
        JwkSigPublicKey::Akp(akp) => akp,
        JwkSigPublicKey::Okp(_) => panic!("expected an AKP key"),
    }
}

fn akp_private() -> JwkAkpPrivateKey {
    let (seed, public) = generate(SigKeyKind::MlDsa65Ed25519);
    match encode_sig_private_key(&seed, &public).unwrap() {
        JwkSigPrivateKey::Akp(akp) => akp,
        JwkSigPrivateKey::Okp(_) => panic!("expected an AKP key"),
    }
}

fn okp_private() -> JwkOkpPrivateKey {
    let (seed, public) = generate(SigKeyKind::Ed25519);
    match encode_sig_private_key(&seed, &public).unwrap() {
        JwkSigPrivateKey::Okp(okp) => okp,
        JwkSigPrivateKey::Akp(_) => panic!("expected an OKP key"),
    }
}

#[test]
fn test_public_key_for_both_kinds_roundtrip() {
    for kind in KINDS {
        let (_, public) = generate(kind);
        let jwk = encode_sig_public_key(&public);
        assert_eq!(sig_public_key_kind(&jwk).unwrap(), kind);
        let decoded = decode_sig_public_key(&jwk).unwrap();
        assert_eq!(decoded, public);
        assert_eq!(decoded.kind(), kind);
    }
}

#[test]
fn test_private_key_for_both_kinds_roundtrip() {
    for kind in KINDS {
        let (seed, public) = generate(kind);
        let jwk = encode_sig_private_key(&seed, &public).unwrap();
        let (decoded_seed, decoded_public) = decode_sig_private_key(&jwk).unwrap();
        assert_eq!(decoded_seed.kind(), kind);
        assert_eq!(decoded_seed.as_bytes(), seed.as_bytes());
        assert_eq!(decoded_public, public);
    }
}

#[test]
fn test_encoded_public_key_has_the_wire_shape_of_its_kind() {
    let okp = serde_json::to_value(public_jwk(SigKeyKind::Ed25519)).unwrap();
    assert_eq!(okp["kty"], "OKP");
    assert_eq!(okp["crv"], "Ed25519");
    assert_eq!(okp["x"].as_str().unwrap().len(), 43);

    let akp = serde_json::to_value(public_jwk(SigKeyKind::MlDsa65Ed25519)).unwrap();
    assert_eq!(akp["kty"], "AKP");
    assert_eq!(akp["alg"], "MLDSA65-Ed25519-SHA512");
    assert_eq!(akp["pub"].as_str().unwrap().len(), 2646);
}

#[test]
fn test_encoded_private_key_has_the_wire_shape_of_its_kind() {
    let okp = serde_json::to_value(JwkSigPrivateKey::Okp(okp_private())).unwrap();
    assert_eq!(okp["d"].as_str().unwrap().len(), 43);
    let akp = serde_json::to_value(JwkSigPrivateKey::Akp(akp_private())).unwrap();
    assert_eq!(akp["pub"].as_str().unwrap().len(), 2646);
    assert_eq!(akp["priv"].as_str().unwrap().len(), 86);
}

#[test]
fn test_public_key_with_wrong_identifiers_error() {
    let mut okp = okp_public(SigKeyKind::Ed25519);
    okp.crv = CURVE_X25519.to_string();
    let jwk = JwkSigPublicKey::Okp(okp.clone());
    assert_error_contains(sig_public_key_kind(&jwk), "Invalid signature curve");
    assert_error_contains(decode_sig_public_key(&jwk), "Invalid signature curve");
    okp.crv = CURVE_ED25519.to_string();
    okp.kty = KEY_TYPE_AKP.to_string();
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Okp(okp)),
        "Invalid signature key type",
    );

    let mut akp = akp_public(SigKeyKind::MlDsa65Ed25519);
    akp.alg = "MLDSA87-Ed448".to_string();
    let jwk = JwkSigPublicKey::Akp(akp.clone());
    assert_error_contains(sig_public_key_kind(&jwk), "Invalid signature algorithm");
    assert_error_contains(decode_sig_public_key(&jwk), "Invalid signature algorithm");
    akp.alg = ALGORITHM_MLDSA65_ED25519_SHA512.to_string();
    akp.kty = KEY_TYPE_OKP.to_string();
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Akp(akp)),
        "Invalid signature key type",
    );
}

#[test]
fn test_kem_akp_key_in_the_sig_slot_error() {
    let (_, kem_public) = generate_kem_keypair(KemKeyKind::XWing).unwrap();
    let kem_akp = serde_json::to_value(encode_kem_public_key(&kem_public)).unwrap();
    let as_sig: JwkAkpPublicKey = serde_json::from_value(kem_akp).unwrap();
    let jwk = JwkSigPublicKey::Akp(as_sig);
    assert_error_contains(sig_public_key_kind(&jwk), "Invalid signature algorithm");
    assert_error_contains(decode_sig_public_key(&jwk), "Invalid signature algorithm");
}

#[test]
fn test_akp_public_key_length_boundaries() {
    let mut akp = akp_public(SigKeyKind::MlDsa65Ed25519);
    assert_eq!(akp.pub_.len(), 2646);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Akp(akp.clone())).is_ok());
    akp.pub_.pop();
    assert_eq!(akp.pub_.len(), 2645);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Akp(akp.clone())),
        "signature public key",
    );
    akp.pub_.push_str("AA");
    assert_eq!(akp.pub_.len(), 2647);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Akp(akp)),
        "signature public key",
    );
}

#[test]
fn test_okp_public_key_length_boundaries() {
    let mut okp = okp_public(SigKeyKind::Ed25519);
    assert_eq!(okp.x.len(), 43);
    okp.x.pop();
    assert_eq!(okp.x.len(), 42);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Okp(okp.clone())),
        "signature public key",
    );
    okp.x.push_str("AA");
    assert_eq!(okp.x.len(), 44);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Okp(okp)),
        "signature public key",
    );
}

#[test]
fn test_akp_private_key_length_boundaries() {
    let mut akp = akp_private();
    assert_eq!(akp.priv_.len(), 86);
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Akp(clone_akp_private(&akp))).is_ok());
    akp.priv_.pop();
    assert_eq!(akp.priv_.len(), 85);
    assert_error_contains(
        decode_sig_private_key(&JwkSigPrivateKey::Akp(clone_akp_private(&akp))),
        "signature private key",
    );
    akp.priv_.push_str("AA");
    assert_eq!(akp.priv_.len(), 87);
    assert_error_contains(
        decode_sig_private_key(&JwkSigPrivateKey::Akp(akp)),
        "signature private key",
    );
}

fn clone_akp_private(akp: &JwkAkpPrivateKey) -> JwkAkpPrivateKey {
    JwkAkpPrivateKey {
        kty: akp.kty.clone(),
        alg: akp.alg.clone(),
        pub_: akp.pub_.clone(),
        priv_: akp.priv_.clone(),
    }
}

#[test]
fn test_private_key_with_wrong_identifiers_error() {
    let mut akp = akp_private();
    akp.alg = "MLKEM768-X25519".to_string();
    assert_error_contains(
        decode_sig_private_key(&JwkSigPrivateKey::Akp(clone_akp_private(&akp))),
        "Invalid signature algorithm",
    );
    akp.alg = ALGORITHM_MLDSA65_ED25519_SHA512.to_string();
    akp.kty = KEY_TYPE_OKP.to_string();
    assert_error_contains(
        decode_sig_private_key(&JwkSigPrivateKey::Akp(akp)),
        "Invalid signature key type",
    );

    let mut okp = okp_private();
    okp.crv = CURVE_X25519.to_string();
    assert_error_contains(
        decode_sig_private_key(&JwkSigPrivateKey::Okp(okp)),
        "Invalid signature curve",
    );
    let mut okp = okp_private();
    okp.kty = KEY_TYPE_AKP.to_string();
    assert_error_contains(
        decode_sig_private_key(&JwkSigPrivateKey::Okp(okp)),
        "Invalid signature key type",
    );
}

#[test]
fn test_composite_public_key_with_invalid_ed25519_point_error() {
    let mut akp = akp_public(SigKeyKind::MlDsa65Ed25519);
    let (_, public) = generate(SigKeyKind::MlDsa65Ed25519);
    let mut bytes = public.as_slice().to_vec();
    // y = 2 is not the y coordinate of any curve point.
    let tail = bytes.len() - ED25519_PUBLIC_KEY_SIZE;
    bytes[tail..].fill(0);
    bytes[tail] = 2;
    akp.pub_ = encode_base64url_nopad(&bytes);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Akp(akp)),
        "Invalid Ed25519 public key",
    );
}

#[test]
fn test_ed25519_public_key_with_invalid_point_error() {
    let mut okp = okp_public(SigKeyKind::Ed25519);
    let mut bytes = [0u8; ED25519_PUBLIC_KEY_SIZE];
    bytes[0] = 2;
    okp.x = encode_base64url_nopad(&bytes);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Okp(okp)),
        "Invalid Ed25519 public key",
    );
}

#[test]
fn test_ed25519_public_key_with_small_order_point_error() {
    let mut okp = okp_public(SigKeyKind::Ed25519);
    let mut point = [0u8; ED25519_PUBLIC_KEY_SIZE];
    point[0] = 1;
    okp.x = encode_base64url_nopad(&point);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Okp(okp)),
        "Invalid Ed25519 public key",
    );
}

#[test]
fn test_composite_public_key_with_small_order_ed25519_half_error() {
    let mut akp = akp_public(SigKeyKind::MlDsa65Ed25519);
    let (_, public) = generate(SigKeyKind::MlDsa65Ed25519);
    let mut bytes = public.as_slice().to_vec();
    let tail = bytes.len() - ED25519_PUBLIC_KEY_SIZE;
    bytes[tail..].fill(0);
    bytes[tail] = 1;
    akp.pub_ = encode_base64url_nopad(&bytes);
    assert_error_contains(
        decode_sig_public_key(&JwkSigPublicKey::Akp(akp)),
        "Invalid Ed25519 public key",
    );
}

#[test]
fn test_encoding_a_seed_with_a_public_key_of_another_kind_error() {
    let (seed, _) = generate(SigKeyKind::Ed25519);
    let (_, composite_public) = generate(SigKeyKind::MlDsa65Ed25519);
    assert_error_contains(
        encode_sig_private_key(&seed, &composite_public),
        "different schemes",
    );
}

#[test]
fn test_debug_of_private_jwk_types_hides_the_secret() {
    let akp = akp_private();
    let akp_debug = format!("{:?}", akp);
    assert!(!akp_debug.contains(&akp.priv_));
    assert!(akp_debug.contains("[REDACTED]"));
    let okp = okp_private();
    let okp_debug = format!("{:?}", JwkSigPrivateKey::Okp(okp_private_clone(&okp)));
    assert!(!okp_debug.contains(&okp.d));
    assert!(okp_debug.contains("[REDACTED]"));
}

fn okp_private_clone(okp: &JwkOkpPrivateKey) -> JwkOkpPrivateKey {
    JwkOkpPrivateKey {
        kty: okp.kty.clone(),
        crv: okp.crv.clone(),
        x: okp.x.clone(),
        d: okp.d.clone(),
    }
}
