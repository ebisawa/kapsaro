// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the conversion between KEM key JWK documents and crypto KEM keys.
//! Covers both suites, identifier checks, and fixed-length checks.

use super::{
    decode_kem_private_key, decode_kem_public_key, detect_kem_public_key_kind,
    encode_kem_private_key, encode_kem_public_key,
};
use crate::crypto::kem::{derive_public_key_from_secret, generate_keypair, KemKeyKind};
use crate::model::private_key::{JwkAkpPrivateKey, JwkKemPrivateKey};
use crate::model::public_key::{JwkAkpPublicKey, JwkKemPublicKey};

const KINDS: [KemKeyKind; 2] = [KemKeyKind::X25519, KemKeyKind::XWing];

fn akp_public(pair_public: &JwkKemPublicKey) -> JwkAkpPublicKey {
    match pair_public {
        JwkKemPublicKey::Akp(akp) => akp.clone(),
        JwkKemPublicKey::Okp(_) => panic!("expected an AKP key"),
    }
}

fn generate_public_jwk(kind: KemKeyKind) -> JwkKemPublicKey {
    let (_, public) = generate_keypair(kind).unwrap();
    encode_kem_public_key(&public)
}

#[test]
fn test_public_key_round_trips_for_both_kinds() {
    for kind in KINDS {
        let (_, public) = generate_keypair(kind).unwrap();
        let decoded = decode_kem_public_key(&encode_kem_public_key(&public)).unwrap();
        assert_eq!(decoded, public);
        assert_eq!(decoded.kind(), kind);
    }
}

#[test]
fn test_private_key_round_trips_for_both_kinds() {
    for kind in KINDS {
        let (secret, public) = generate_keypair(kind).unwrap();
        let jwk = encode_kem_private_key(&secret).unwrap();
        let (decoded_secret, decoded_public) = decode_kem_private_key(&jwk).unwrap();
        assert_eq!(decoded_secret.kind(), kind);
        assert_eq!(decoded_public, public);
        assert_eq!(
            derive_public_key_from_secret(&decoded_secret).unwrap(),
            public
        );
    }
}

#[test]
fn test_encoded_public_key_has_the_wire_shape_of_its_kind() {
    let okp = serde_json::to_value(generate_public_jwk(KemKeyKind::X25519)).unwrap();
    assert_eq!(okp["kty"], "OKP");
    assert_eq!(okp["crv"], "X25519");
    assert_eq!(okp["x"].as_str().unwrap().len(), 43);

    let akp = serde_json::to_value(generate_public_jwk(KemKeyKind::XWing)).unwrap();
    assert_eq!(akp["kty"], "AKP");
    assert_eq!(akp["alg"], "MLKEM768-X25519");
    assert_eq!(akp["pub"].as_str().unwrap().len(), 1622);
}

#[test]
fn test_public_key_with_wrong_identifiers_is_rejected() {
    let mut okp = match generate_public_jwk(KemKeyKind::X25519) {
        JwkKemPublicKey::Okp(okp) => okp,
        JwkKemPublicKey::Akp(_) => unreachable!(),
    };
    okp.crv = "Ed25519".to_string();
    assert!(decode_kem_public_key(&JwkKemPublicKey::Okp(okp.clone())).is_err());
    okp.crv = "X25519".to_string();
    okp.kty = "AKP".to_string();
    assert!(decode_kem_public_key(&JwkKemPublicKey::Okp(okp)).is_err());

    let mut akp = akp_public(&generate_public_jwk(KemKeyKind::XWing));
    akp.alg = "MLKEM1024-X448".to_string();
    assert!(decode_kem_public_key(&JwkKemPublicKey::Akp(akp.clone())).is_err());
    akp.alg = "MLKEM768-X25519".to_string();
    akp.kty = "OKP".to_string();
    assert!(decode_kem_public_key(&JwkKemPublicKey::Akp(akp)).is_err());
}

#[test]
fn test_detect_kem_public_key_kind_names_the_suite_of_both_kinds() {
    for kind in KINDS {
        assert_eq!(
            detect_kem_public_key_kind(&generate_public_jwk(kind)).unwrap(),
            kind
        );
    }
}

/// The suite is read off the identifiers, so a key whose bytes fail the
/// ML-KEM modulus check still names it while decoding refuses the key.
#[test]
fn test_detect_kem_public_key_kind_names_the_suite_of_undecodable_key_bytes() {
    let mut akp = akp_public(&generate_public_jwk(KemKeyKind::XWing));
    akp.pub_ = format!("{}w", "_".repeat(1621));
    let jwk = JwkKemPublicKey::Akp(akp);

    assert_eq!(detect_kem_public_key_kind(&jwk).unwrap(), KemKeyKind::XWing);
    assert!(decode_kem_public_key(&jwk).is_err());
}

#[test]
fn test_detect_kem_public_key_kind_with_wrong_identifiers_error() {
    let JwkKemPublicKey::Okp(mut okp) = generate_public_jwk(KemKeyKind::X25519) else {
        unreachable!()
    };
    okp.crv = "X448".to_string();
    assert!(detect_kem_public_key_kind(&JwkKemPublicKey::Okp(okp)).is_err());

    let mut akp = akp_public(&generate_public_jwk(KemKeyKind::XWing));
    akp.kty = "OKP".to_string();
    assert!(detect_kem_public_key_kind(&JwkKemPublicKey::Akp(akp)).is_err());
}

#[test]
fn test_public_key_with_wrong_length_is_rejected() {
    let mut akp = akp_public(&generate_public_jwk(KemKeyKind::XWing));
    akp.pub_.pop();
    assert!(decode_kem_public_key(&JwkKemPublicKey::Akp(akp.clone())).is_err());
    akp.pub_.push_str("AA");
    assert!(decode_kem_public_key(&JwkKemPublicKey::Akp(akp)).is_err());

    let JwkKemPublicKey::Okp(mut okp) = generate_public_jwk(KemKeyKind::X25519) else {
        unreachable!()
    };
    okp.x = "AAAA".to_string();
    assert!(decode_kem_public_key(&JwkKemPublicKey::Okp(okp)).is_err());
}

#[test]
fn test_private_key_with_wrong_identifiers_or_length_is_rejected() {
    let (secret, _) = generate_keypair(KemKeyKind::XWing).unwrap();
    let JwkKemPrivateKey::Akp(valid) = encode_kem_private_key(&secret).unwrap() else {
        unreachable!()
    };
    let rebuild = |alg: &str, priv_: &str| {
        JwkKemPrivateKey::Akp(JwkAkpPrivateKey {
            kty: valid.kty.clone(),
            alg: alg.to_string(),
            pub_: valid.pub_.clone(),
            priv_: priv_.to_string(),
        })
    };
    assert!(decode_kem_private_key(&rebuild("MLKEM768-X25519", &valid.priv_)).is_ok());
    assert!(decode_kem_private_key(&rebuild("X25519", &valid.priv_)).is_err());
    assert!(decode_kem_private_key(&rebuild("MLKEM768-X25519", "AAAA")).is_err());
}
