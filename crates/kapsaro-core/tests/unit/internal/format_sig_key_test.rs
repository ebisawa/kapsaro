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
};
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::kem_key::encode_kem_public_key;
use crate::model::private_key::{JwkAkpPrivateKey, JwkOkpPrivateKey, JwkSigPrivateKey};
use crate::model::public_key::{JwkAkpPublicKey, JwkOkpPublicKey, JwkSigPublicKey};

const KINDS: [SigKeyKind; 2] = [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519];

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
fn test_public_key_round_trips_for_both_kinds() {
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
fn test_private_key_round_trips_for_both_kinds() {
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
fn test_public_key_with_wrong_identifiers_is_rejected() {
    let mut okp = okp_public(SigKeyKind::Ed25519);
    okp.crv = "X25519".to_string();
    assert!(sig_public_key_kind(&JwkSigPublicKey::Okp(okp.clone())).is_err());
    assert!(decode_sig_public_key(&JwkSigPublicKey::Okp(okp.clone())).is_err());
    okp.crv = "Ed25519".to_string();
    okp.kty = "AKP".to_string();
    assert!(decode_sig_public_key(&JwkSigPublicKey::Okp(okp)).is_err());

    let mut akp = akp_public(SigKeyKind::MlDsa65Ed25519);
    akp.alg = "MLDSA87-Ed448".to_string();
    assert!(sig_public_key_kind(&JwkSigPublicKey::Akp(akp.clone())).is_err());
    assert!(decode_sig_public_key(&JwkSigPublicKey::Akp(akp.clone())).is_err());
    akp.alg = "MLDSA65-Ed25519-SHA512".to_string();
    akp.kty = "OKP".to_string();
    assert!(decode_sig_public_key(&JwkSigPublicKey::Akp(akp)).is_err());
}

#[test]
fn test_kem_akp_key_in_the_sig_slot_is_rejected() {
    let (_, kem_public) = generate_kem_keypair(KemKeyKind::XWing).unwrap();
    let kem_akp = serde_json::to_value(encode_kem_public_key(&kem_public)).unwrap();
    let as_sig: JwkAkpPublicKey = serde_json::from_value(kem_akp).unwrap();
    let jwk = JwkSigPublicKey::Akp(as_sig);
    assert!(sig_public_key_kind(&jwk).is_err());
    assert!(decode_sig_public_key(&jwk).is_err());
}

#[test]
fn test_akp_public_key_length_boundaries() {
    let mut akp = akp_public(SigKeyKind::MlDsa65Ed25519);
    assert_eq!(akp.pub_.len(), 2646);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Akp(akp.clone())).is_ok());
    akp.pub_.pop();
    assert_eq!(akp.pub_.len(), 2645);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Akp(akp.clone())).is_err());
    akp.pub_.push_str("AA");
    assert_eq!(akp.pub_.len(), 2647);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Akp(akp)).is_err());
}

#[test]
fn test_okp_public_key_length_boundaries() {
    let mut okp = okp_public(SigKeyKind::Ed25519);
    assert_eq!(okp.x.len(), 43);
    okp.x.pop();
    assert_eq!(okp.x.len(), 42);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Okp(okp.clone())).is_err());
    okp.x.push_str("AA");
    assert_eq!(okp.x.len(), 44);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Okp(okp)).is_err());
}

#[test]
fn test_akp_private_key_length_boundaries() {
    let mut akp = akp_private();
    assert_eq!(akp.priv_.len(), 86);
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Akp(clone_akp_private(&akp))).is_ok());
    akp.priv_.pop();
    assert_eq!(akp.priv_.len(), 85);
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Akp(clone_akp_private(&akp))).is_err());
    akp.priv_.push_str("AA");
    assert_eq!(akp.priv_.len(), 87);
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Akp(akp)).is_err());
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
fn test_private_key_with_wrong_identifiers_is_rejected() {
    let mut akp = akp_private();
    akp.alg = "MLKEM768-X25519".to_string();
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Akp(clone_akp_private(&akp))).is_err());
    akp.alg = "MLDSA65-Ed25519-SHA512".to_string();
    akp.kty = "OKP".to_string();
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Akp(akp)).is_err());

    let mut okp = okp_private();
    okp.crv = "X25519".to_string();
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Okp(okp)).is_err());
    let mut okp = okp_private();
    okp.kty = "AKP".to_string();
    assert!(decode_sig_private_key(&JwkSigPrivateKey::Okp(okp)).is_err());
}

#[test]
fn test_composite_public_key_with_invalid_ed25519_point_is_rejected() {
    let mut akp = akp_public(SigKeyKind::MlDsa65Ed25519);
    let (_, public) = generate(SigKeyKind::MlDsa65Ed25519);
    let mut bytes = public.as_slice().to_vec();
    // y = 2 is not the y coordinate of any curve point.
    let tail = bytes.len() - 32;
    bytes[tail..].fill(0);
    bytes[tail] = 2;
    akp.pub_ = encode_base64url_nopad(&bytes);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Akp(akp)).is_err());
}

#[test]
fn test_ed25519_public_key_with_invalid_point_is_rejected() {
    let mut okp = okp_public(SigKeyKind::Ed25519);
    let mut bytes = [0u8; 32];
    bytes[0] = 2;
    okp.x = encode_base64url_nopad(&bytes);
    assert!(decode_sig_public_key(&JwkSigPublicKey::Okp(okp)).is_err());
}

#[test]
fn test_encoding_a_seed_with_a_public_key_of_another_kind_is_rejected() {
    let (seed, _) = generate(SigKeyKind::Ed25519);
    let (_, composite_public) = generate(SigKeyKind::MlDsa65Ed25519);
    assert!(encode_sig_private_key(&seed, &composite_public).is_err());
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
