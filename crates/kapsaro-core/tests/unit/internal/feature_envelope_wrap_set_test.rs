// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the typed recipient wrap parsed from a wire wrap item.
//! Fixes that the algorithm is matched first and `enc` follows its fixed length.

use super::WrapSet;
use crate::crypto::kem::KemKeyKind;
use crate::model::common::WrapItem;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::wire::algorithm;

const RECIPIENT: &str = "alice@example.com";
const KID: &str = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";
const CT_48: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn wrap_item(alg: &str, enc_len: usize) -> WrapItem {
    WrapItem {
        recipient_handle: RECIPIENT.to_string(),
        kid: KID.to_string(),
        alg: alg.to_string(),
        enc: "A".repeat(enc_len),
        ct: CT_48.to_string(),
    }
}

fn parse_single(item: WrapItem) -> crate::Result<WrapSet> {
    WrapSet::parse(&[item], "Document")
}

#[test]
fn test_parse_keeps_the_algorithm_and_decodes_enc_per_algorithm() {
    for (alg, enc_len, kind, enc_bytes) in [
        (
            algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305,
            1494,
            KemKeyKind::XWing,
            1120,
        ),
        (
            algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305,
            43,
            KemKeyKind::X25519,
            32,
        ),
    ] {
        let set = parse_single(wrap_item(alg, enc_len)).unwrap();
        let wrap = set
            .find_by_kid_for_member(
                &Kid::new(KID).unwrap(),
                &MemberHandle::new(RECIPIENT).unwrap(),
            )
            .unwrap();

        assert_eq!(wrap.alg().kind(), kind);
        assert_eq!(wrap.enc().as_bytes().len(), enc_bytes);
        assert_eq!(wrap.ciphertext().as_bytes().len(), 48);
    }
}

#[test]
fn test_parse_rejects_enc_length_that_does_not_belong_to_the_algorithm() {
    let xwing = algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305;
    let x25519 = algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305;

    assert!(parse_single(wrap_item(xwing, 43)).is_err());
    assert!(parse_single(wrap_item(xwing, 1493)).is_err());
    assert!(parse_single(wrap_item(x25519, 1494)).is_err());
}

#[test]
fn test_parse_rejects_unknown_algorithm() {
    assert!(parse_single(wrap_item("hpke-99-1-3", 43)).is_err());
}
