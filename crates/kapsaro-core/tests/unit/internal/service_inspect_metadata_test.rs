// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the metadata view of a KEM public key in either JWK form.

use super::KemPublicKeyMetadata;
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::format::kem_key::encode_kem_public_key;

#[test]
fn test_metadata_of_an_x25519_key_is_okp() {
    let (_, public) = generate_keypair(KemKeyKind::X25519).unwrap();
    let jwk = encode_kem_public_key(&public);

    let KemPublicKeyMetadata::Okp(metadata) = KemPublicKeyMetadata::from(&jwk) else {
        panic!("expected OKP metadata");
    };

    assert_eq!(metadata.kty, "OKP");
    assert_eq!(metadata.crv, "X25519");
    assert_eq!(metadata.x.len(), 43);
}

#[test]
fn test_metadata_of_an_xwing_key_is_akp() {
    let (_, public) = generate_keypair(KemKeyKind::XWing).unwrap();
    let jwk = encode_kem_public_key(&public);

    let KemPublicKeyMetadata::Akp(metadata) = KemPublicKeyMetadata::from(&jwk) else {
        panic!("expected AKP metadata");
    };

    assert_eq!(metadata.kty, "AKP");
    assert_eq!(metadata.alg, "MLKEM768-X25519");
    assert_eq!(metadata.public_key.len(), 1622);
}
