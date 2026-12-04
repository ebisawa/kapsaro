// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the metadata view of KEM and signing public keys in either JWK form,
//! and the signature algorithm reported for an artifact.

use super::{build_artifact_signature_metadata, KemPublicKeyMetadata, SigPublicKeyMetadata};
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::crypto::sign::{derive_signing_key, generate_signing_key_seed, SigKeyKind};
use crate::format::kem_key::encode_kem_public_key;
use crate::format::sig_key::encode_sig_public_key;
use crate::model::public_key::JwkSigPublicKey;
use crate::model::signature::ArtifactSignature;
use crate::test_utils::keygen_helpers::{build_dummy_key_possession_proof, build_dummy_public_key};

fn sig_public_jwk(kind: SigKeyKind) -> JwkSigPublicKey {
    let seed = generate_signing_key_seed(kind).unwrap();
    encode_sig_public_key(derive_signing_key(&seed).unwrap().public_key())
}

fn artifact_signature(alg: &str) -> ArtifactSignature {
    ArtifactSignature {
        alg: alg.to_string(),
        kid: "KAD1AAAA1111BBBB2222CCCC3333DDDD".to_string(),
        signer_pub: build_dummy_public_key("KAD1AAAA1111BBBB2222CCCC3333DDDD"),
        mac: build_dummy_key_possession_proof(),
        sig: "dummy".to_string(),
    }
}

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

#[test]
fn test_metadata_of_an_ed25519_signing_key_is_okp() {
    let jwk = sig_public_jwk(SigKeyKind::Ed25519);

    let SigPublicKeyMetadata::Okp(metadata) = SigPublicKeyMetadata::from(&jwk) else {
        panic!("expected OKP metadata");
    };

    assert_eq!(metadata.kty, "OKP");
    assert_eq!(metadata.crv, "Ed25519");
    assert_eq!(metadata.x.len(), 43);
}

#[test]
fn test_metadata_of_a_composite_signing_key_is_akp() {
    let jwk = sig_public_jwk(SigKeyKind::MlDsa65Ed25519);

    let SigPublicKeyMetadata::Akp(metadata) = SigPublicKeyMetadata::from(&jwk) else {
        panic!("expected AKP metadata");
    };

    assert_eq!(metadata.kty, "AKP");
    assert_eq!(metadata.alg, "MLDSA65-Ed25519-SHA512");
    assert!(!metadata.public_key.is_empty());
}

#[test]
fn test_signature_metadata_is_hybrid_signed_for_the_composite_algorithm() {
    let metadata =
        build_artifact_signature_metadata(&artifact_signature("mldsa65-ed25519-sha512")).unwrap();

    assert!(metadata.hybrid_signed);
    assert_eq!(metadata.alg, "mldsa65-ed25519-sha512");
}

#[test]
fn test_signature_metadata_is_not_hybrid_signed_for_ed25519() {
    let metadata = build_artifact_signature_metadata(&artifact_signature("eddsa-ed25519")).unwrap();

    assert!(!metadata.hybrid_signed);
    assert_eq!(metadata.alg, "eddsa-ed25519");
}
