// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the active-member KEM check, which may claim hybrid keys only for members it verified.

use super::check_active_member_kem;
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::kem_key::encode_kem_public_key;
use crate::model::public_key::{
    Attestation, IdentityKeys, JwkOkpPublicKey, PublicKey, PublicKeyParts,
};

fn member(handle: &str, kind: KemKeyKind) -> PublicKey {
    let (_, kem_public) = generate_keypair(kind).unwrap();
    PublicKey::new(PublicKeyParts {
        subject_handle: handle.to_string(),
        kid: "KAD1AAAA1111BBBB2222CCCC3333DDDD".to_string(),
        keys: IdentityKeys {
            kem: encode_kem_public_key(&kem_public),
            sig: JwkOkpPublicKey {
                kty: "OKP".to_string(),
                crv: "Ed25519".to_string(),
                x: encode_base64url_nopad(&[1u8; 32]),
            },
        },
        binding_claims: None,
        attestation: Attestation {
            method: "ssh".to_string(),
            pub_: "ssh-ed25519 AAAA test".to_string(),
            sig: "sig".to_string(),
        },
        expires_at: "2030-01-01T00:00:00Z".to_string(),
        created_at: None,
        signature: "signature".to_string(),
    })
}

fn message_of(keys: &[PublicKey], member_count: usize) -> Option<String> {
    check_active_member_kem(keys, member_count).map(|check| check.message)
}

#[test]
fn test_kem_check_claims_hybrid_only_when_every_member_verified() {
    let keys = [
        member("alice", KemKeyKind::XWing),
        member("bob", KemKeyKind::XWing),
    ];
    assert_eq!(
        message_of(&keys, 2).unwrap(),
        "All verified active members use hybrid post-quantum (X-Wing) keys"
    );
    assert_eq!(message_of(&keys, 3), None);
}

#[test]
fn test_kem_check_names_x25519_members_even_when_some_files_failed() {
    let keys = [
        member("alice", KemKeyKind::XWing),
        member("bob", KemKeyKind::X25519),
    ];
    let expected = "Verified active members with X25519 keys: bob";
    assert_eq!(message_of(&keys, 2).unwrap(), expected);
    assert_eq!(message_of(&keys, 3).unwrap(), expected);
}

#[test]
fn test_kem_check_reports_nothing_when_no_member_verified() {
    assert_eq!(message_of(&[], 2), None);
}
