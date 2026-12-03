// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the active-member KEM check, which may claim hybrid keys only for members it verified.

use super::check_active_member_kem;
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::format::kem_key::encode_kem_public_key;
use crate::model::public_key::PublicKey;
use crate::test_utils::keygen_helpers::build_dummy_public_key;

fn member(handle: &str, kind: KemKeyKind) -> PublicKey {
    let (_, kem_public) = generate_keypair(kind).unwrap();
    let mut key = build_dummy_public_key("KAD1AAAA1111BBBB2222CCCC3333DDDD");
    key.protected.subject_handle = handle.to_string();
    key.protected.keys.kem = encode_kem_public_key(&kem_public);
    key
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
