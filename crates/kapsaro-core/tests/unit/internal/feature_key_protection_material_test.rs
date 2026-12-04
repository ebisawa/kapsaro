// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests for fresh PrivateKey protection salt generation

use super::serialize_private_key_plaintext;
use crate::crypto::kem::KemKeyKind;
use crate::crypto::sign::SigKeyKind;
use crate::feature::key::material::{build_private_key_plaintext, generate_keypairs};
use crate::feature::key::protection::material::FreshPrivateKeyProtectionMaterial;

#[test]
fn test_generate_salt_lengths() {
    let material = FreshPrivateKeyProtectionMaterial::generate().unwrap();

    assert_eq!(material.ikm_salt.as_bytes().len(), 32);
    assert_eq!(material.hkdf_salt.as_bytes().len(), 32);
}

#[test]
fn test_generate_salt_randomness() {
    let material1 = FreshPrivateKeyProtectionMaterial::generate().unwrap();
    let material2 = FreshPrivateKeyProtectionMaterial::generate().unwrap();

    assert_ne!(material1.ikm_salt.as_bytes(), material2.ikm_salt.as_bytes());
    assert_ne!(
        material1.hkdf_salt.as_bytes(),
        material2.hkdf_salt.as_bytes()
    );
}

#[test]
fn test_plaintext_serialization_matches_the_json_of_both_kinds() {
    for kind in [KemKeyKind::X25519, KemKeyKind::XWing] {
        let keypairs = generate_keypairs(kind, SigKeyKind::Ed25519).unwrap();
        let plaintext =
            build_private_key_plaintext(&keypairs.kem_sk, &keypairs.sig_seed, &keypairs.sig_pk)
                .unwrap();
        let serialized = serialize_private_key_plaintext(&plaintext).unwrap();
        assert_eq!(
            serialized.as_bytes(),
            serde_json::to_vec(&plaintext).unwrap().as_slice()
        );
    }
}
