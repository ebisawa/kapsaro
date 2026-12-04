// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the signature algorithm identifier: parsing, per-algorithm signature
//! lengths, and the binding between the algorithm and the signing key kind.

use super::{enforce_signature_alg_for_signer, SigAlg};
use crate::crypto::sign::SigKeyKind;
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::model::public_key::{JwkSigPublicKey, PublicKey};
use crate::model::wire::algorithm::{SIGNATURE_ED25519, SIGNATURE_MLDSA65_ED25519_SHA512};
use crate::test_utils::keygen_helpers::build_dummy_public_key;

const KID: &str = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";

fn encoded_signature(len: usize) -> String {
    encode_base64url_nopad(&vec![7u8; len])
}

#[test]
fn test_parse_accepts_both_algorithms() {
    assert_eq!(SigAlg::parse(SIGNATURE_ED25519).unwrap(), SigAlg::Ed25519);
    assert_eq!(
        SigAlg::parse(SIGNATURE_MLDSA65_ED25519_SHA512).unwrap(),
        SigAlg::MlDsa65Ed25519
    );
}

#[test]
fn test_parse_rejects_other_values_naming_the_supported_ones() {
    for value in ["", "ed25519", "EDDSA-ED25519", "mldsa65", "rsa-pss"] {
        let message = SigAlg::parse(value).unwrap_err().to_string();
        assert!(
            message.contains("Unsupported signature algorithm"),
            "{message}"
        );
        assert!(message.contains(SIGNATURE_ED25519), "{message}");
        assert!(
            message.contains(SIGNATURE_MLDSA65_ED25519_SHA512),
            "{message}"
        );
    }
}

#[test]
fn test_kind_and_identifier_follow_the_algorithm() {
    for (kind, alg, name) in [
        (SigKeyKind::Ed25519, SigAlg::Ed25519, SIGNATURE_ED25519),
        (
            SigKeyKind::MlDsa65Ed25519,
            SigAlg::MlDsa65Ed25519,
            SIGNATURE_MLDSA65_ED25519_SHA512,
        ),
    ] {
        assert_eq!(SigAlg::from_kind(kind), alg);
        assert_eq!(alg.kind(), kind);
        assert_eq!(alg.as_str(), name);
    }
}

#[test]
fn test_decode_sig_length_boundaries_of_ed25519() {
    let encoded = encoded_signature(64);
    assert_eq!(encoded.len(), 86);
    let decoded = SigAlg::Ed25519.decode_sig(&encoded).unwrap();
    assert_eq!(decoded.kind(), SigKeyKind::Ed25519);
    assert!(SigAlg::Ed25519.decode_sig(&encoded[..85]).is_err());
    assert!(SigAlg::Ed25519.decode_sig(&format!("{encoded}AA")).is_err());
}

#[test]
fn test_decode_sig_length_boundaries_of_the_composite_algorithm() {
    let encoded = encoded_signature(3373);
    assert_eq!(encoded.len(), 4498);
    let decoded = SigAlg::MlDsa65Ed25519.decode_sig(&encoded).unwrap();
    assert_eq!(decoded.kind(), SigKeyKind::MlDsa65Ed25519);
    assert!(SigAlg::MlDsa65Ed25519.decode_sig(&encoded[..4497]).is_err());
    assert!(SigAlg::MlDsa65Ed25519
        .decode_sig(&format!("{encoded}AA"))
        .is_err());
}

#[test]
fn test_decode_sig_rejects_the_length_of_the_other_algorithm() {
    let composite_length = encoded_signature(3373);
    let ed25519_length = encoded_signature(64);
    assert!(SigAlg::Ed25519.decode_sig(&composite_length).is_err());
    assert!(SigAlg::MlDsa65Ed25519.decode_sig(&ed25519_length).is_err());
}

#[test]
fn test_enforce_key_kind_returns_the_algorithm_on_match() {
    assert_eq!(
        SigAlg::Ed25519
            .enforce_key_kind(SigKeyKind::Ed25519, KID)
            .unwrap(),
        SigAlg::Ed25519
    );
    assert_eq!(
        SigAlg::MlDsa65Ed25519
            .enforce_key_kind(SigKeyKind::MlDsa65Ed25519, KID)
            .unwrap(),
        SigAlg::MlDsa65Ed25519
    );
}

#[test]
fn test_enforce_key_kind_mismatch_carries_the_rule_and_message() {
    let error = SigAlg::Ed25519
        .enforce_key_kind(SigKeyKind::MlDsa65Ed25519, KID)
        .unwrap_err();
    assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    let message = error.to_string();
    assert!(message.contains(
        "Signature algorithm eddsa-ed25519 does not match the MLDSA65-Ed25519-SHA512 signing key (kid: "
    ));

    let error = SigAlg::MlDsa65Ed25519
        .enforce_key_kind(SigKeyKind::Ed25519, KID)
        .unwrap_err();
    assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    assert!(error.to_string().contains(
        "Signature algorithm mldsa65-ed25519-sha512 does not match the Ed25519 signing key (kid: "
    ));
}

/// A signer whose signing key names a curve that no signature algorithm uses.
fn build_signer_with_wrong_curve() -> PublicKey {
    let mut signer = build_dummy_public_key(KID);
    if let JwkSigPublicKey::Okp(okp) = &mut signer.protected.keys.sig {
        okp.crv = "X25519".to_string();
    }
    signer
}

#[test]
fn test_enforce_signature_alg_for_signer_with_unknown_alg_and_wrong_key_identifiers_reports_the_alg(
) {
    let signer = build_signer_with_wrong_curve();

    let error = enforce_signature_alg_for_signer("rsa-2048", &signer).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Unsupported signature algorithm"),
        "got: {error}"
    );
}

#[test]
fn test_enforce_signature_alg_for_signer_with_known_alg_and_wrong_key_identifiers_error() {
    let signer = build_signer_with_wrong_curve();

    let error = enforce_signature_alg_for_signer(SIGNATURE_ED25519, &signer).unwrap_err();
    assert!(
        error.to_string().contains("Invalid signature curve"),
        "got: {error}"
    );
}

#[test]
fn test_enforce_signature_alg_for_signer_follows_the_signer_key_kind() {
    let signer = build_dummy_public_key(KID);
    assert_eq!(
        enforce_signature_alg_for_signer(SIGNATURE_ED25519, &signer).unwrap(),
        SigAlg::Ed25519
    );
    let error =
        enforce_signature_alg_for_signer(SIGNATURE_MLDSA65_ED25519_SHA512, &signer).unwrap_err();
    assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
}
