// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::build_kem_key_view;
use kapsaro_core::api::inspect::{
    AkpPublicKeyMetadata, JwkPublicKeyMetadata, KemPublicKeyMetadata,
};
use serde_json::json;

#[test]
fn test_kem_key_view_keeps_the_wire_shape_of_each_key_type() {
    let cases = [
        (
            KemPublicKeyMetadata::Okp(JwkPublicKeyMetadata {
                kty: "OKP".to_string(),
                crv: "X25519".to_string(),
                x: "AAAA".to_string(),
            }),
            json!({"kty": "OKP", "crv": "X25519", "x": "AAAA"}),
        ),
        (
            KemPublicKeyMetadata::Akp(AkpPublicKeyMetadata {
                kty: "AKP".to_string(),
                alg: "MLKEM768-X25519".to_string(),
                public_key: "BBBB".to_string(),
            }),
            json!({"kty": "AKP", "alg": "MLKEM768-X25519", "pub": "BBBB"}),
        ),
    ];

    for (kem, expected) in cases {
        assert_eq!(build_kem_key_view(&kem), expected);
    }
}
