// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::crypto::sign::{
    derive_signing_key, generate_signing_key_seed, SigKeyKind, SigPublicKey,
    MLDSA65_PUBLIC_KEY_SIZE, MLDSA65_SIGNATURE_SIZE,
};
use crate::crypto::types::keys::MasterKey;
use crate::feature::envelope::key_possession::build_kv_key_possession_proof;
use crate::feature::envelope::key_schedule::KvKeySchedule;
use crate::format::codec::base64_public::{decode_base64url_nopad, encode_base64url_nopad};
use crate::format::kv::enc::parser::KvEncParser;
use crate::format::signature::{
    build_artifact_signature_input, build_kv_artifact_body_bytes_from_unsigned,
};
use crate::model::kv_enc::document::KvEncDocument;
use crate::model::kv_enc::header::{KvFileAlgorithm, KvHeader, KvWrap};
use crate::model::public_key::{
    Attestation, IdentityKeys, JwkOkpPublicKey, JwkSigPublicKey, PublicKeyProtected,
};
use crate::model::signature::ArtifactSignature;
use crate::model::wire::algorithm;
use crate::service_test_utils::flip_signature_byte;
use crate::test_utils::keygen_helpers::build_ed25519_signing_key;
use uuid::Uuid;
use zeroize::Zeroizing;

fn build_dummy_public_key(kid: &str) -> PublicKey {
    PublicKey {
        protected: PublicKeyProtected {
            format: "kapsaro:format:public-key@1".to_string(),
            subject_handle: "signer@test".to_string(),
            kid: kid.to_string(),
                            keys: IdentityKeys {
                    kem: crate::model::public_key::JwkKemPublicKey::Okp(JwkOkpPublicKey {
                        kty: "OKP".to_string(),
                        crv: "X25519".to_string(),
                        x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    }),
                    sig: JwkSigPublicKey::Okp(JwkOkpPublicKey {
                        kty: "OKP".to_string(),
                        crv: "Ed25519".to_string(),
                        x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    }),
                },
                attestation: Attestation {
                    method: "ssh-sign".to_string(),
                    pub_: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    sig: "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ".to_string(),
                },
            binding_claims: None,
            expires_at: "2099-01-01T00:00:00Z".to_string(),
            created_at: Some("2026-01-01T00:00:00Z".to_string()),
        },
        signature: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
    }
}

fn build_test_signing_context<'a>(signing_key: &'a SigningKey, kid: &'a str) -> SigningContext<'a> {
    SigningContext {
        signing_key,
        signer_kid: kid,
        signer_pub: build_dummy_public_key(kid),
    }
}

#[test]
fn test_append_kv_signature_produces_sig_line() {
    let signing_key = build_ed25519_signing_key([11u8; 32]);
    let master_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));
    let sid = Uuid::new_v4();
    let mac_key = KvKeySchedule::extract(&master_key, &sid)
        .unwrap()
        .derive_mac_key()
        .unwrap();
    let kid = "test-kid";
    let unsigned = ":KAPSARO_KV 1\n:HEAD {}\n:WRAP {}\nKEY token\n";
    let signing = build_test_signing_context(&signing_key, kid);

    let result = append_kv_signature(unsigned, &mac_key, &signing, TokenCodec::JsonJcs);

    assert!(result.is_ok());
    let signed = result.unwrap();
    assert!(signed.starts_with(unsigned));
    assert!(signed.contains(":SIG "));
    assert!(signed.ends_with('\n'));
}

#[test]
fn test_append_kv_signature_preserves_unsigned_content() {
    let signing_key = build_ed25519_signing_key([13u8; 32]);
    let master_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));
    let sid = Uuid::new_v4();
    let mac_key = KvKeySchedule::extract(&master_key, &sid)
        .unwrap()
        .derive_mac_key()
        .unwrap();
    let unsigned = ":KAPSARO_KV 1\n:HEAD tok\n:WRAP tok\nA val\nB val\n";
    let signing = build_test_signing_context(&signing_key, "kid");

    let signed = append_kv_signature(unsigned, &mac_key, &signing, TokenCodec::JsonJcs).unwrap();

    assert!(signed.starts_with(unsigned));
    let extra = &signed[unsigned.len()..];
    assert!(extra.starts_with(":SIG "));
    assert_eq!(extra.matches('\n').count(), 1);
}

#[test]
fn test_verify_kv_signature_rejects_tampered_signature_kid() {
    let signing_key = build_ed25519_signing_key([17u8; 32]);
    let verifying_key = signing_key.public_key().clone();
    let master_key = MasterKey::from_zeroizing(Zeroizing::new([7u8; 32]));
    let sid = Uuid::new_v4();
    let mac_key = KvKeySchedule::extract(&master_key, &sid)
        .unwrap()
        .derive_mac_key()
        .unwrap();
    let unsigned = ":KAPSARO_KV 1\n:HEAD {}\n:WRAP {}\nKEY token\n";
    let signing = build_test_signing_context(&signing_key, "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD");
    let body_bytes = build_kv_artifact_body_bytes_from_unsigned(unsigned);
    let mac = build_kv_key_possession_proof(&body_bytes, &mac_key, signing.signer_kid).unwrap();
    let sig_input = build_artifact_signature_input(
        algorithm::SIGNATURE_ED25519,
        signing.signer_kid,
        &body_bytes,
        mac.as_str(),
    )
    .unwrap();
    let mut signature = build_artifact_signature(
        &sig_input,
        SigAlg::Ed25519,
        &signing_key,
        signing.signer_kid,
        signing.signer_pub.clone(),
        mac,
    )
    .unwrap();
    let document = build_test_kv_document(unsigned, sid, signature.clone());

    verify_kv_signature(&document, &verifying_key, &signature).unwrap();

    signature.kid = "4Z8N6K1W3Q7RT5YH9M2PC4XV8D1B6FJA".to_string();
    let result = verify_kv_signature(&document, &verifying_key, &signature);

    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("Signature verification failed"));
}

fn build_test_kv_document(
    unsigned: &str,
    sid: Uuid,
    signature: ArtifactSignature,
) -> KvEncDocument {
    KvEncDocument::new(
        KvEncParser::new(unsigned).parse_all().unwrap(),
        KvHeader {
            sid,
            alg: KvFileAlgorithm {
                aead: algorithm::AEAD_XCHACHA20_POLY1305.to_string(),
            },
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        },
        KvWrap {
            wrap: Vec::new(),
            removed_recipients: None,
        },
        String::new(),
        Vec::new(),
        signature,
    )
}

const KINDS: [SigKeyKind; 2] = [SigKeyKind::Ed25519, SigKeyKind::MlDsa65Ed25519];
const SIGNER_KID: &str = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";
const UNSIGNED_KV: &str = ":KAPSARO_KV 1\n:HEAD {}\n:WRAP {}\nKEY token\n";

fn generate_signing_key(kind: SigKeyKind) -> SigningKey {
    derive_signing_key(&generate_signing_key_seed(kind).unwrap()).unwrap()
}

/// Sign the unsigned kv body with a key and return the document and its signature.
fn sign_kv_with(signing_key: &SigningKey) -> (KvEncDocument, ArtifactSignature) {
    let sid = Uuid::nil();
    let mac_key =
        KvKeySchedule::extract(&MasterKey::from_zeroizing(Zeroizing::new([7u8; 32])), &sid)
            .unwrap()
            .derive_mac_key()
            .unwrap();
    let alg = SigAlg::from_kind(signing_key.kind());
    let body_bytes = build_kv_artifact_body_bytes_from_unsigned(UNSIGNED_KV);
    let mac = build_kv_key_possession_proof(&body_bytes, &mac_key, SIGNER_KID).unwrap();
    let sig_input =
        build_artifact_signature_input(alg.as_str(), SIGNER_KID, &body_bytes, mac.as_str())
            .unwrap();
    let signature = build_artifact_signature(
        &sig_input,
        alg,
        signing_key,
        SIGNER_KID,
        build_dummy_public_key(SIGNER_KID),
        mac,
    )
    .unwrap();
    let document = build_test_kv_document(UNSIGNED_KV, sid, signature.clone());
    (document, signature)
}

fn tamper_signature_byte(signature: &mut ArtifactSignature, index: usize) {
    signature.sig = flip_signature_byte(&signature.sig, index);
}

#[test]
fn test_kv_signature_for_both_kinds_roundtrip() {
    for kind in KINDS {
        let signing_key = generate_signing_key(kind);
        let (document, signature) = sign_kv_with(&signing_key);
        assert_eq!(signature.alg, SigAlg::from_kind(kind).as_str());
        verify_kv_signature(&document, signing_key.public_key(), &signature).unwrap();
    }
}

#[test]
fn test_composite_signature_with_only_the_mldsa_part_tampered_fails() {
    let signing_key = generate_signing_key(SigKeyKind::MlDsa65Ed25519);
    let (document, mut signature) = sign_kv_with(&signing_key);
    tamper_signature_byte(&mut signature, 0);
    assert!(verify_kv_signature(&document, signing_key.public_key(), &signature).is_err());
}

#[test]
fn test_composite_signature_with_only_the_ed25519_part_tampered_fails() {
    let signing_key = generate_signing_key(SigKeyKind::MlDsa65Ed25519);
    let (document, mut signature) = sign_kv_with(&signing_key);
    tamper_signature_byte(&mut signature, MLDSA65_SIGNATURE_SIZE + 5);
    assert!(verify_kv_signature(&document, signing_key.public_key(), &signature).is_err());
}

#[test]
fn test_verification_rejects_an_algorithm_of_the_other_kind_with_the_mismatch_rule() {
    for (signed_kind, other_alg) in [
        (SigKeyKind::Ed25519, SigAlg::MlDsa65Ed25519),
        (SigKeyKind::MlDsa65Ed25519, SigAlg::Ed25519),
    ] {
        let signing_key = generate_signing_key(signed_kind);
        let (document, mut signature) = sign_kv_with(&signing_key);
        signature.alg = other_alg.as_str().to_string();
        let error =
            verify_kv_signature(&document, signing_key.public_key(), &signature).unwrap_err();
        assert_eq!(error.rule(), Some("E_SIG_ALG_MISMATCH"));
    }
}

#[test]
fn test_ed25519_part_of_a_composite_signature_does_not_verify_as_an_ed25519_signature() {
    let signing_key = generate_signing_key(SigKeyKind::MlDsa65Ed25519);
    let (document, mut signature) = sign_kv_with(&signing_key);
    let composite_public = signing_key.public_key().as_slice().to_vec();
    let ed25519_public = SigPublicKey::from_slice(
        SigKeyKind::Ed25519,
        &composite_public[MLDSA65_PUBLIC_KEY_SIZE..],
    )
    .unwrap();
    let composite_signature = decode_base64url_nopad(&signature.sig, "sig").unwrap();
    signature.alg = SigAlg::Ed25519.as_str().to_string();
    signature.sig = encode_base64url_nopad(&composite_signature[MLDSA65_SIGNATURE_SIZE..]);

    assert!(verify_kv_signature(&document, &ed25519_public, &signature).is_err());
}
