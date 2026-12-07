// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::{build_kem_key_view, build_sig_key_view, build_signature_view};
use crate::test_utils::build_signature_metadata;
use kapsaro_core::api::inspect::{
    AkpPublicKeyMetadata, JwkPublicKeyMetadata, KemPublicKeyMetadata, SigPublicKeyMetadata,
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

#[test]
fn test_sig_key_view_keeps_the_wire_shape_of_each_key_type() {
    let cases = [
        (
            SigPublicKeyMetadata::Okp(JwkPublicKeyMetadata {
                kty: "OKP".to_string(),
                crv: "Ed25519".to_string(),
                x: "AAAA".to_string(),
            }),
            json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}),
        ),
        (
            SigPublicKeyMetadata::Akp(AkpPublicKeyMetadata {
                kty: "AKP".to_string(),
                alg: "MLDSA65-Ed25519-SHA512".to_string(),
                public_key: "BBBB".to_string(),
            }),
            json!({"kty": "AKP", "alg": "MLDSA65-Ed25519-SHA512", "pub": "BBBB"}),
        ),
    ];

    for (sig, expected) in cases {
        assert_eq!(build_sig_key_view(&sig), expected);
    }
}

#[test]
fn test_signature_view_reports_hybrid_signed_next_to_the_algorithm() {
    let hybrid = build_signature_view(&build_signature_metadata(true));
    let traditional = build_signature_view(&build_signature_metadata(false));

    assert_eq!(hybrid["alg"], "mldsa65-ed25519-sha512");
    assert_eq!(hybrid["hybrid_signed"], true);
    assert_eq!(traditional["alg"], "eddsa-ed25519");
    assert_eq!(traditional["hybrid_signed"], false);
}
