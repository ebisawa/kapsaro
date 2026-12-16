// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the active-member signing key check, which may claim hybrid keys only for members it verified.

use super::check_active_member_sig;
use crate::crypto::sign::{derive_signing_key, generate_signing_key_seed, SigKeyKind};
use crate::format::sig_key::encode_sig_public_key;
use crate::model::public_key::PublicKey;
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::keygen_helpers::build_dummy_public_key;

fn member(handle: &str, kind: SigKeyKind) -> PublicKey {
    let seed = generate_signing_key_seed(kind).unwrap();
    let mut key = build_dummy_public_key("KAD1AAAA1111BBBB2222CCCC3333DDDD");
    key.protected.subject_handle = handle.to_string();
    key.protected.keys.sig = encode_sig_public_key(derive_signing_key(&seed).unwrap().public_key());
    key
}

fn message_of(keys: &[PublicKey], member_count: usize) -> Option<String> {
    check_active_member_sig(keys, member_count).map(|check| check.message)
}

#[test]
fn test_sig_check_claims_hybrid_only_when_every_member_verified() {
    let keys = [
        member("alice", SigKeyKind::MlDsa65Ed25519),
        member("bob", SigKeyKind::MlDsa65Ed25519),
    ];
    assert_eq!(
        message_of(&keys, 2).unwrap(),
        "All verified active members use hybrid post-quantum (ML-DSA-65 + Ed25519) signing keys"
    );
    assert_eq!(message_of(&keys, 3), None);
}

#[test]
fn test_sig_check_names_ed25519_members_in_member_order_even_when_some_files_failed() {
    let keys = [
        member("alice", SigKeyKind::Ed25519),
        member("bob", SigKeyKind::MlDsa65Ed25519),
        member("carol", SigKeyKind::Ed25519),
    ];
    let expected = "Verified active members with Ed25519 signing keys: alice, carol";
    assert_eq!(message_of(&keys, 3).unwrap(), expected);
    assert_eq!(message_of(&keys, 4).unwrap(), expected);
}

#[test]
fn test_sig_check_is_informational_only() {
    let keys = [member("alice", SigKeyKind::Ed25519)];

    let check = check_active_member_sig(&keys, 1).unwrap();

    assert_eq!(check.id, "members.active.sig");
    assert_eq!(grade(&check.outcome), Grade::Ok);
}

#[test]
fn test_sig_check_reports_nothing_when_no_member_verified() {
    assert_eq!(message_of(&[], 2), None);
}
