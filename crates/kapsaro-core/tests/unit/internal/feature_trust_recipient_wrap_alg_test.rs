// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::{collect_wrap_algs, enforce_wrap_algs_match_members};
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::format::kem_key::encode_kem_public_key;
use crate::model::common::WrapItem;
use crate::model::public_key::PublicKey;
use crate::model::wire::algorithm;
use crate::test_utils::keygen_helpers::build_dummy_public_key;
use crate::ErrorKind;
use std::collections::BTreeMap;

const MEMBER_KID: &str = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";

fn wrap_item(kid: &str, alg: &str) -> WrapItem {
    WrapItem {
        recipient_handle: "signer@test".to_string(),
        kid: kid.to_string(),
        alg: alg.to_string(),
        enc: "enc".to_string(),
        ct: "ct".to_string(),
    }
}

fn members_with_kem(kind: KemKeyKind) -> BTreeMap<String, PublicKey> {
    let (_, public) = generate_keypair(kind).unwrap();
    let mut key = build_dummy_public_key(MEMBER_KID);
    key.protected.keys.kem = encode_kem_public_key(&public);
    BTreeMap::from([(MEMBER_KID.to_string(), key)])
}

#[test]
fn test_matching_wrap_algs_are_accepted() {
    for (kind, alg) in [
        (
            KemKeyKind::XWing,
            algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305,
        ),
        (
            KemKeyKind::X25519,
            algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305,
        ),
    ] {
        let entries = collect_wrap_algs(&[wrap_item(MEMBER_KID, alg)]).unwrap();

        enforce_wrap_algs_match_members(&entries, &members_with_kem(kind)).unwrap();
    }
}

#[test]
fn test_wrap_alg_that_differs_from_the_member_key_is_rejected() {
    for (kind, alg) in [
        (
            KemKeyKind::X25519,
            algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305,
        ),
        (
            KemKeyKind::XWing,
            algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305,
        ),
    ] {
        let entries = collect_wrap_algs(&[wrap_item(MEMBER_KID, alg)]).unwrap();

        let error = enforce_wrap_algs_match_members(&entries, &members_with_kem(kind))
            .expect_err("a suite that the member key cannot open must be rejected");

        assert_eq!(error.kind(), ErrorKind::Verify);
        assert_eq!(error.rule(), Some("E_WRAP_ALG_MISMATCH"));
    }
}

#[test]
fn test_wrap_for_a_kid_that_is_not_an_active_member_is_left_to_other_checks() {
    let entries = collect_wrap_algs(&[wrap_item(
        "OTHERKIDOTHERKIDOTHERKIDOTHERKID",
        algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305,
    )])
    .unwrap();

    enforce_wrap_algs_match_members(&entries, &members_with_kem(KemKeyKind::X25519)).unwrap();
}
