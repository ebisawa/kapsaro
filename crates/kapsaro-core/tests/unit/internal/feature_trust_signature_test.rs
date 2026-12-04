// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for trust store signing

use crate::crypto::kem::KemKeyKind;
use crate::crypto::sign::{derive_signing_key, generate_signing_key_seed, SigKeyKind, SigningKey};
use crate::feature::key::material::generate_keypairs;
use crate::feature::trust::signature::sign_trust_store;
use crate::feature::trust::verification::verify_trust_store_bytes;
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::trust_store::build_trust_store_signature_bytes;
use crate::model::trust_store::TrustStoreProtected;
use crate::model::wire::algorithm;
use crate::model::wire::format::LOCAL_TRUST_V1;
use crate::test_utils::keygen_helpers::build_ed25519_signing_key;

/// Build a minimal PublicKey JSON that passes schema + self-signature verification.
///
/// This is a lightweight helper for trust store tests only. It generates
/// real Ed25519 keys and creates a proper self-signed PublicKey document.
fn build_self_signed_public_key(
    member_handle: &str,
    signing_key: &SigningKey,
) -> (crate::model::public_key::PublicKey, String) {
    use crate::feature::key::public_key_document::{build_public_key, PublicKeyDocumentParams};
    use crate::model::public_key::{Attestation, IdentityKeys, JwkOkpPublicKey, JwkSigPublicKey};
    use crate::model::wire::jwk;

    let sig_x = encode_base64url_nopad(signing_key.public_key().as_slice());

    // Generate X25519 KEM key pair
    let keypairs =
        generate_keypairs(KemKeyKind::X25519, crate::crypto::sign::SigKeyKind::Ed25519).unwrap();
    let kem_x = encode_base64url_nopad(keypairs.kem_pk.as_slice());

    let identity_keys = IdentityKeys {
        kem: crate::model::public_key::JwkKemPublicKey::Okp(JwkOkpPublicKey {
            kty: "OKP".to_string(),
            crv: jwk::CURVE_X25519.to_string(),
            x: kem_x,
        }),
        sig: JwkSigPublicKey::Okp(JwkOkpPublicKey {
            kty: "OKP".to_string(),
            crv: jwk::CURVE_ED25519.to_string(),
            x: sig_x,
        }),
    };

    // Minimal attestation stub (not cryptographically valid, but sufficient
    // for trust store signature tests since verify_public_key_for_verification
    // will check self-sig and attestation)
    let attestation = Attestation {
        method: "ssh-sign".to_string(),
        pub_: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        sig: "stub".to_string(),
    };

    let now = time::OffsetDateTime::now_utc();
    let created_at = crate::support::time::format_timestamp_rfc3339(now).unwrap();
    let expires_at =
        crate::support::time::format_timestamp_rfc3339(now + time::Duration::days(365)).unwrap();

    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle,
        keys: identity_keys,
        binding_claims: None,
        attestation,
        created_at: &created_at,
        expires_at: &expires_at,
        sig_sk: signing_key,
    })
    .unwrap();

    let kid = public_key.protected.kid.clone();
    (public_key, kid)
}

#[test]
fn test_sign_trust_store_produces_valid_document() {
    let signing_key = build_ed25519_signing_key([5u8; 32]);
    let (_public_key, kid) = build_self_signed_public_key("alice@example.com", &signing_key);

    let protected = TrustStoreProtected {
        format: LOCAL_TRUST_V1.to_string(),
        owner_handle: "alice@example.com".to_string(),
        created_at: "2026-03-29T12:34:56Z".to_string(),
        updated_at: "2026-03-29T12:34:56Z".to_string(),
        known_keys: vec![],
        recipient_sets: Vec::new(),
    };

    let doc = sign_trust_store(&protected, &signing_key, &kid).unwrap();
    assert_eq!(doc.protected.format, LOCAL_TRUST_V1);
    assert_eq!(doc.signature.kid, kid);
    assert!(!doc.signature.sig.is_empty());
}

fn build_test_protected() -> TrustStoreProtected {
    TrustStoreProtected {
        format: LOCAL_TRUST_V1.to_string(),
        owner_handle: "alice@example.com".to_string(),
        created_at: "2026-03-29T12:34:56Z".to_string(),
        updated_at: "2026-03-29T12:34:56Z".to_string(),
        known_keys: vec![],
        recipient_sets: Vec::new(),
    }
}

#[test]
fn test_trust_store_signature_round_trips_with_the_algorithm_of_each_kind() {
    for (kind, alg) in [
        (SigKeyKind::Ed25519, algorithm::SIGNATURE_ED25519),
        (
            SigKeyKind::MlDsa65Ed25519,
            algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
        ),
    ] {
        let signing_key = derive_signing_key(&generate_signing_key_seed(kind).unwrap()).unwrap();
        let protected = build_test_protected();
        let kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";

        let doc = sign_trust_store(&protected, &signing_key, kid).unwrap();

        assert_eq!(doc.signature.alg, alg);
        let canonical = build_trust_store_signature_bytes(&doc.protected).unwrap();
        verify_trust_store_bytes(&canonical, signing_key.public_key(), &doc.signature).unwrap();
    }
}

#[test]
fn test_trust_store_bytes_with_the_algorithm_of_the_other_kind_carry_the_mismatch_rule() {
    for (kind, other_alg) in [
        (
            SigKeyKind::Ed25519,
            algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
        ),
        (SigKeyKind::MlDsa65Ed25519, algorithm::SIGNATURE_ED25519),
    ] {
        let signing_key = derive_signing_key(&generate_signing_key_seed(kind).unwrap()).unwrap();
        let mut doc = sign_trust_store(
            &build_test_protected(),
            &signing_key,
            "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        )
        .unwrap();
        doc.signature.alg = other_alg.to_string();
        let canonical = build_trust_store_signature_bytes(&doc.protected).unwrap();

        let error = verify_trust_store_bytes(&canonical, signing_key.public_key(), &doc.signature)
            .unwrap_err();

        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    }
}
