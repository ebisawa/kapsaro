// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests for the composite ML-DSA-65 + Ed25519 signature

use crate::crypto::sign::composite::{
    build_message_representative, derive_composite_key, sign_composite, verify_composite,
};
use crate::crypto::sign::{
    verify_detached_signature, SigKeyKind, SigPublicKey, SignatureBytes, COMPOSITE_PUBLIC_KEY_SIZE,
    COMPOSITE_SEED_SIZE, COMPOSITE_SIGNATURE_SIZE, MLDSA65_SEED_SIZE,
};
use crate::format::codec::base64_public::decode_base64_standard;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed};
use ml_dsa::{Signature, VerifyingKey};
use serde::Deserialize;

const RFC_VECTOR: &str = include_str!("../../fixtures/kat/rfc10073_mldsa65_ed25519_sha512.json");
const ACVP_VECTOR: &str = include_str!("../../fixtures/kat/acvp_mldsa65.json");

#[derive(Deserialize)]
struct RfcVector {
    m: String,
    ctx: String,
    pk: String,
    sk: String,
    s: String,
    #[serde(rename = "sWithContext")]
    s_with_context: String,
}

struct Rfc {
    message: Vec<u8>,
    ctx: Vec<u8>,
    pk: [u8; COMPOSITE_PUBLIC_KEY_SIZE],
    sk: [u8; COMPOSITE_SEED_SIZE],
    s: [u8; COMPOSITE_SIGNATURE_SIZE],
    s_with_context: [u8; COMPOSITE_SIGNATURE_SIZE],
}

fn decode_b64(value: &str) -> Vec<u8> {
    decode_base64_standard(value, "vector").unwrap()
}

fn load_rfc() -> Rfc {
    let v: RfcVector = serde_json::from_str(RFC_VECTOR).unwrap();
    Rfc {
        message: decode_b64(&v.m),
        ctx: decode_b64(&v.ctx),
        pk: decode_b64(&v.pk).try_into().unwrap(),
        sk: decode_b64(&v.sk).try_into().unwrap(),
        s: decode_b64(&v.s).try_into().unwrap(),
        s_with_context: decode_b64(&v.s_with_context).try_into().unwrap(),
    }
}

#[test]
fn test_derive_composite_key_matches_rfc_vector_public_key() {
    let rfc = load_rfc();
    let (_, public_key) = derive_composite_key(&rfc.sk).unwrap();
    assert_eq!(public_key.as_slice(), rfc.pk.as_slice());
}

#[test]
fn test_verify_composite_accepts_rfc_vector_signatures() {
    let rfc = load_rfc();
    verify_composite(&rfc.pk, &[], &rfc.message, &rfc.s).unwrap();
    verify_composite(&rfc.pk, &rfc.ctx, &rfc.message, &rfc.s_with_context).unwrap();
}

#[test]
fn test_verify_composite_rfc_vector_signature_under_the_other_context_fails() {
    let rfc = load_rfc();
    assert!(verify_composite(&rfc.pk, &[], &rfc.message, &rfc.s_with_context).is_err());
    assert!(verify_composite(&rfc.pk, &rfc.ctx, &rfc.message, &rfc.s).is_err());
}

#[test]
fn test_verify_detached_signature_accepts_the_rfc_vector_signature_with_empty_context() {
    let rfc = load_rfc();
    let key = SigPublicKey::from_slice(SigKeyKind::MlDsa65Ed25519, &rfc.pk).unwrap();
    let signature = SignatureBytes::from_slice(SigKeyKind::MlDsa65Ed25519, &rfc.s).unwrap();
    verify_detached_signature(&rfc.message, &key, &signature).unwrap();
}

#[test]
fn test_verify_detached_signature_with_the_rfc_vector_context_signature_fails() {
    let rfc = load_rfc();
    let key = SigPublicKey::from_slice(SigKeyKind::MlDsa65Ed25519, &rfc.pk).unwrap();
    let signature =
        SignatureBytes::from_slice(SigKeyKind::MlDsa65Ed25519, &rfc.s_with_context).unwrap();
    assert!(verify_detached_signature(&rfc.message, &key, &signature).is_err());
}

#[test]
fn test_sign_composite_from_rfc_vector_key_verifies_under_rfc_vector_public_key() {
    let rfc = load_rfc();
    let (key, _) = derive_composite_key(&rfc.sk).unwrap();
    let signature = sign_composite(&key, &[], &rfc.message).unwrap();
    verify_composite(&rfc.pk, &[], &rfc.message, &signature).unwrap();
    let signature = sign_composite(&key, &rfc.ctx, &rfc.message).unwrap();
    verify_composite(&rfc.pk, &rfc.ctx, &rfc.message, &signature).unwrap();
}

#[test]
fn test_build_message_representative_matches_rfc_appendix_d_examples() {
    let label = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    let message = hex::decode("00010203040506070809").unwrap();
    let without_ctx = concat!(
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323",
        "5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132",
        "000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f2",
        "02f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533",
    );
    let with_ctx = concat!(
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323",
        "5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132",
        "0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c",
        "3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85",
        "4c342f903533",
    );
    let ctx = hex::decode("0813061205162623").unwrap();

    let built = build_message_representative(label, &[], &message).unwrap();
    assert_eq!(hex::encode(built), without_ctx);
    let built = build_message_representative(label, &ctx, &message).unwrap();
    assert_eq!(hex::encode(built), with_ctx);
}

#[derive(Deserialize)]
struct AcvpVectors {
    #[serde(rename = "keyGen")]
    key_gen: Vec<AcvpKeyGen>,
    #[serde(rename = "sigVer")]
    sig_ver: Vec<AcvpSigVer>,
}

#[derive(Deserialize)]
struct AcvpKeyGen {
    seed: String,
    pk: String,
}

#[derive(Deserialize)]
struct AcvpSigVer {
    #[serde(rename = "testPassed")]
    test_passed: bool,
    pk: String,
    message: String,
    context: String,
    signature: String,
}

fn load_acvp() -> AcvpVectors {
    serde_json::from_str(ACVP_VECTOR).unwrap()
}

#[test]
fn test_mldsa65_key_derivation_matches_acvp_key_gen_vectors() {
    let vectors = load_acvp();
    assert!(!vectors.key_gen.is_empty());
    for case in vectors.key_gen {
        let seed_bytes: [u8; MLDSA65_SEED_SIZE] =
            hex::decode(&case.seed).unwrap().try_into().unwrap();
        let key = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from(seed_bytes));
        assert_eq!(
            hex::encode(key.verifying_key().encode()),
            case.pk.to_lowercase()
        );
    }
}

fn acvp_verify(case: &AcvpSigVer) -> bool {
    let pk = EncodedVerifyingKey::<MlDsa65>::try_from(hex::decode(&case.pk).unwrap().as_slice())
        .unwrap();
    let message = hex::decode(&case.message).unwrap();
    let context = hex::decode(&case.context).unwrap();
    let Ok(encoded) =
        EncodedSignature::<MlDsa65>::try_from(hex::decode(&case.signature).unwrap().as_slice())
    else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa65>::decode(&encoded) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(&message, &context, &signature)
}

#[test]
fn test_mldsa65_verification_matches_acvp_sig_ver_vectors() {
    let vectors = load_acvp();
    assert!(!vectors.sig_ver.is_empty());
    for case in vectors.sig_ver {
        assert_eq!(acvp_verify(&case), case.test_passed);
    }
}
