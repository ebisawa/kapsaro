// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for KEM public key comparison and suite names.

use crate::crypto::kem::{generate_keypair, KemKeyKind};

#[test]
fn test_kem_key_kind_wire_name_matches_the_published_suite_names() {
    assert_eq!(KemKeyKind::XWing.wire_name(), "MLKEM768-X25519");
    assert_eq!(KemKeyKind::X25519.wire_name(), "X25519");
}

#[test]
fn test_kem_public_key_ct_matches_compares_suite_and_bytes() {
    let (_, x25519_a) = generate_keypair(KemKeyKind::X25519).unwrap();
    let (_, x25519_b) = generate_keypair(KemKeyKind::X25519).unwrap();
    let (_, xwing_a) = generate_keypair(KemKeyKind::XWing).unwrap();
    let (_, xwing_b) = generate_keypair(KemKeyKind::XWing).unwrap();

    assert!(x25519_a.ct_matches(&x25519_a.clone()));
    assert!(xwing_a.ct_matches(&xwing_a.clone()));
    assert!(!x25519_a.ct_matches(&x25519_b));
    assert!(!xwing_a.ct_matches(&xwing_b));
    assert!(!x25519_a.ct_matches(&xwing_a));
}
