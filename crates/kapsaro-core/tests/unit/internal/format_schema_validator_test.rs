// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for JSON Schema validator

use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::schema::validator::{load_embedded_validator, SchemaTarget};
use crate::model::wire::algorithm;
use crate::test_utils::keygen_helpers::build_dummy_public_key;

const B64URL_24: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const B64URL_32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const B64URL_48: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const B64URL_64: &str =
    "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ";
const B64URL_VARIABLE_MOD2: &str = "AA";
const B64URL_VARIABLE_MOD3: &str = "AAA";
const B64URL_VARIABLE_MOD1: &str = "A";
const B64URL_VARIABLE_NON_CANONICAL_MOD2: &str = "AB";
const B64URL_VARIABLE_NON_CANONICAL_MOD3: &str = "AAB";

#[test]
fn test_embedded_target_validators_compile() {
    for target in [
        SchemaTarget::PublicKey,
        SchemaTarget::PrivateKey,
        SchemaTarget::FileEnc,
        SchemaTarget::KvHead,
        SchemaTarget::KvWrap,
        SchemaTarget::KvEntry,
        SchemaTarget::ArtifactSignature,
        SchemaTarget::LocalTrust,
    ] {
        load_embedded_validator(target).expect("embedded target validator should compile");
    }
}

#[test]
fn test_validate_public_key_accepts_valid_github_login() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let public_key = build_public_key_with_github_login("alice-gh");

    let result = validator.validate_public_key(&public_key);

    assert!(
        result.is_ok(),
        "Valid GitHub login should pass schema validation: {:?}",
        result
    );
}

#[test]
fn test_validate_public_key_rejects_invalid_github_login() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();

    for login in ["../alice", "alice/keys", "alice?tab=keys", "alice#keys"] {
        let public_key = build_public_key_with_github_login(login);
        let result = validator.validate_public_key(&public_key);
        assert!(result.is_err(), "should reject login: {}", login);
    }
}

#[test]
fn test_validate_public_key_rejects_wrong_crypto_field_lengths() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();

    for (field, path, value) in [
        (
            "kem.x",
            &["protected", "keys", "kem", "x"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "sig.x",
            &["protected", "keys", "sig", "x"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "attestation.sig",
            &["protected", "attestation", "sig"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        ("signature", &["signature"][..], "AAAAAAAAAAAAAAAAAAAAAA"),
    ] {
        let mut public_key = build_public_key_with_github_login("alice-gh");
        set_json_path(&mut public_key, path, value);

        let result = validator.validate_public_key(&public_key);

        assert!(result.is_err(), "should reject wrong {field} length");
    }
}

#[test]
fn test_validate_public_key_rejects_non_canonical_fixed_length_tail_bits() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let mut public_key = build_public_key_with_github_login("alice-gh");
    set_json_path(
        &mut public_key,
        &["protected", "keys", "kem", "x"],
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
    );

    let result = validator.validate_public_key(&public_key);

    assert!(result.is_err(), "should reject non-canonical kem.x");
}

#[test]
fn test_schema_error_message_describes_invalid_field_without_raw_value() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let invalid_login = "alice#keys";
    let public_key = build_public_key_with_github_login(invalid_login);

    let error = validator.validate_public_key(&public_key).unwrap_err();
    let message = error.format_user_message();

    assert!(message.contains("Invalid kapsaro document"));
    assert!(message.contains("protected.binding_claims.github_account.login"));
    assert!(message.contains("does not match"));
    assert!(!message.contains("E_SCHEMA_INVALID"));
    assert!(!message.contains("schema"));
    assert!(!message.contains(invalid_login));
}

fn set_json_path(value: &mut serde_json::Value, path: &[&str], replacement: &str) {
    let mut current = value;
    for segment in &path[..path.len() - 1] {
        current = current
            .get_mut(*segment)
            .expect("test fixture path should exist");
    }
    current[path[path.len() - 1]] = serde_json::Value::String(replacement.to_string());
}

fn build_public_key_with_github_login(login: &str) -> serde_json::Value {
    serde_json::json!({
        "protected": {
            "format": crate::model::wire::format::PUBLIC_KEY_V1,
            "subject_handle": "alice@example.com",
            "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
            "keys": {
                "kem": {
                    "kty": "OKP",
                    "crv": crate::model::wire::jwk::CURVE_X25519,
                    "x": B64URL_32
                },
                "sig": {
                    "kty": "OKP",
                    "crv": crate::model::wire::jwk::CURVE_ED25519,
                    "x": B64URL_32
                }
            },
            "attestation": {
                "method": "ssh-sign",
                "pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "sig": B64URL_64
            },
            "binding_claims": {
                "github_account": {
                    "id": 12345,
                    "login": login
                }
            },
            "expires_at": "2027-01-01T00:00:00Z"
        },
        "signature": B64URL_64
    })
}

#[test]
fn test_validate_private_key_basic() {
    let validator = load_embedded_validator(SchemaTarget::PrivateKey).unwrap();
    let valid_private_key = build_valid_private_key();

    let result = validator.validate_private_key(&valid_private_key);
    assert!(
        result.is_ok(),
        "Valid private key v3 should pass validation: {:?}",
        result
    );
}

/// Pins `PROTECTION_KDF_ARGON2ID_M64T3P4_HKDF_SHA256` to the enum entry in the
/// PrivateKey JSON Schema, the one spelling the constant cannot replace.
#[test]
fn test_validate_private_key_argon2id_without_params() {
    let validator = load_embedded_validator(SchemaTarget::PrivateKey).unwrap();
    let mut valid_private_key = build_valid_private_key();
    let alg = valid_private_key["protected"]["alg"]
        .as_object_mut()
        .unwrap();
    alg["kdf"] =
        crate::model::wire::private_key::PROTECTION_KDF_ARGON2ID_M64T3P4_HKDF_SHA256.into();
    alg.remove("fpr");

    let result = validator.validate_private_key(&valid_private_key);
    assert!(
        result.is_ok(),
        "Argon2id private key v3 should pass validation: {:?}",
        result
    );
}

#[test]
fn test_validate_private_key_rejects_wrong_fixed_lengths() {
    let validator = load_embedded_validator(SchemaTarget::PrivateKey).unwrap();

    for (field, path, value) in [
        (
            "ikm_salt",
            &["protected", "alg", "ikm_salt"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "hkdf_salt",
            &["protected", "alg", "hkdf_salt"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "nonce",
            &["encrypted", "nonce"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
    ] {
        let mut private_key = build_valid_private_key();
        set_json_path(&mut private_key, path, value);

        let result = validator.validate_private_key(&private_key);

        assert!(result.is_err(), "should reject wrong {field} length");
    }
}

fn build_valid_private_key() -> serde_json::Value {
    let ikm_salt = encode_base64url_nopad(&[0u8; 32]);
    let hkdf_salt = encode_base64url_nopad(&[1u8; 32]);
    serde_json::json!({
        "protected": {
            "format": crate::model::wire::format::PRIVATE_KEY_V1,
            "subject_handle": "alice@example.com",
            "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
            "alg": {
                "kdf": crate::model::wire::private_key::PROTECTION_KDF_SSHSIG_ED25519_HKDF_SHA256,
                "fpr": "SHA256:abcdef1234567890",
                "ikm_salt": ikm_salt,
                "hkdf_salt": hkdf_salt,
                "aead": crate::model::wire::algorithm::AEAD_XCHACHA20_POLY1305
            },
            "created_at": "2026-01-14T00:00:00Z",
            "expires_at": "2027-01-14T00:00:00Z"
        },
        "encrypted": {
            "nonce": B64URL_24,
            "ct": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        }
    })
}

#[test]
fn test_validate_private_key_accepts_canonical_variable_length_ct() {
    let validator = load_embedded_validator(SchemaTarget::PrivateKey).unwrap();

    for ct in [B64URL_VARIABLE_MOD2, B64URL_VARIABLE_MOD3, B64URL_48] {
        let mut private_key = build_valid_private_key();
        set_json_path(&mut private_key, &["encrypted", "ct"], ct);

        let result = validator.validate_private_key(&private_key);

        assert!(result.is_ok(), "should accept canonical ct: {ct}");
    }
}

#[test]
fn test_validate_private_key_rejects_non_canonical_variable_length_ct() {
    let validator = load_embedded_validator(SchemaTarget::PrivateKey).unwrap();

    for ct in [
        B64URL_VARIABLE_MOD1,
        B64URL_VARIABLE_NON_CANONICAL_MOD2,
        B64URL_VARIABLE_NON_CANONICAL_MOD3,
    ] {
        let mut private_key = build_valid_private_key();
        set_json_path(&mut private_key, &["encrypted", "ct"], ct);

        let result = validator.validate_private_key(&private_key);

        assert!(result.is_err(), "should reject non-canonical ct: {ct}");
    }
}

#[test]
fn test_validate_file_enc_rejects_wrong_fixed_lengths() {
    let validator = load_embedded_validator(SchemaTarget::FileEnc).unwrap();

    for (field, path, value) in [
        (
            "payload nonce",
            &["protected", "payload", "encrypted", "nonce"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "wrap enc",
            &["protected", "wrap", "0", "enc"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "wrap ct",
            &["protected", "wrap", "0", "ct"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "signature sig",
            &["signature", "sig"][..],
            "AAAAAAAAAAAAAAAAAAAAAA",
        ),
    ] {
        let mut file_enc = build_valid_file_enc_doc("alice@example.com");
        set_json_path_with_array(&mut file_enc, path, value);

        let result = validator.validate_file_enc_document(&file_enc);

        assert!(result.is_err(), "should reject wrong {field} length");
    }
}

#[test]
fn test_validate_file_enc_accepts_canonical_variable_length_payload_ct() {
    let validator = load_embedded_validator(SchemaTarget::FileEnc).unwrap();

    for ct in [B64URL_VARIABLE_MOD2, B64URL_VARIABLE_MOD3, B64URL_48] {
        let mut file_enc = build_valid_file_enc_doc("alice@example.com");
        set_json_path_with_array(
            &mut file_enc,
            &["protected", "payload", "encrypted", "ct"],
            ct,
        );

        let result = validator.validate_file_enc_document(&file_enc);

        assert!(result.is_ok(), "should accept canonical payload ct: {ct}");
    }
}

#[test]
fn test_validate_file_enc_rejects_non_canonical_variable_length_payload_ct() {
    let validator = load_embedded_validator(SchemaTarget::FileEnc).unwrap();

    for ct in [
        B64URL_VARIABLE_MOD1,
        B64URL_VARIABLE_NON_CANONICAL_MOD2,
        B64URL_VARIABLE_NON_CANONICAL_MOD3,
    ] {
        let mut file_enc = build_valid_file_enc_doc("alice@example.com");
        set_json_path_with_array(
            &mut file_enc,
            &["protected", "payload", "encrypted", "ct"],
            ct,
        );

        let result = validator.validate_file_enc_document(&file_enc);

        assert!(
            result.is_err(),
            "should reject non-canonical payload ct: {ct}"
        );
    }
}

#[test]
fn test_validate_kv_entry_accepts_canonical_variable_length_ct() {
    let validator = load_embedded_validator(SchemaTarget::KvEntry).unwrap();

    for ct in [B64URL_VARIABLE_MOD2, B64URL_VARIABLE_MOD3, B64URL_48] {
        let entry = build_kv_entry_value(ct);

        let result = validator.validate_kv_entry(&entry);

        assert!(result.is_ok(), "should accept canonical entry ct: {ct}");
    }
}

#[test]
fn test_validate_kv_entry_rejects_non_canonical_variable_length_ct() {
    let validator = load_embedded_validator(SchemaTarget::KvEntry).unwrap();

    for ct in [
        B64URL_VARIABLE_MOD1,
        B64URL_VARIABLE_NON_CANONICAL_MOD2,
        B64URL_VARIABLE_NON_CANONICAL_MOD3,
    ] {
        let entry = build_kv_entry_value(ct);

        let result = validator.validate_kv_entry(&entry);

        assert!(
            result.is_err(),
            "should reject non-canonical entry ct: {ct}"
        );
    }
}

fn build_kv_entry_value(ct: &str) -> serde_json::Value {
    serde_json::json!({
        "nonce": B64URL_24,
        "ct": ct
    })
}

fn set_json_path_with_array(value: &mut serde_json::Value, path: &[&str], replacement: &str) {
    let mut current = value;
    for segment in &path[..path.len() - 1] {
        current = if let Ok(index) = segment.parse::<usize>() {
            current
                .get_mut(index)
                .expect("test fixture array path should exist")
        } else {
            current
                .get_mut(*segment)
                .expect("test fixture object path should exist")
        };
    }
    current[path[path.len() - 1]] = serde_json::Value::String(replacement.to_string());
}

fn build_valid_file_enc_doc(recipient_handle: &str) -> serde_json::Value {
    let sid = "123e4567-e89b-12d3-a456-426614174000";
    serde_json::json!({
        "protected": {
            "format": crate::model::wire::format::FILE_ENC_V1,
            "sid": sid,
            "payload": {
                "protected": {
                    "format": crate::model::wire::format::FILE_PAYLOAD_V1,
                    "sid": sid,
                    "alg": { "aead": crate::model::wire::algorithm::AEAD_XCHACHA20_POLY1305 }
                },
                "encrypted": { "nonce": B64URL_24, "ct": B64URL_48 }
            },
            "wrap": [{
                "rh": recipient_handle,
                "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
                "alg": algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305,
                "enc": B64URL_32,
                "ct": B64URL_48
            }],
            "created_at": "2026-01-14T00:00:00Z",
            "updated_at": "2026-01-14T00:00:00Z"
        },
        "signature": {
            "alg": crate::model::wire::algorithm::SIGNATURE_ED25519,
            "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
            "signer_pub": serde_json::to_value(build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD")).unwrap(),
            "mac": "hmac-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "sig": B64URL_64
        }
    })
}

#[test]
fn test_validator_allows_member_handle_without_at_in_wrap_rh() {
    let validator = load_embedded_validator(SchemaTarget::FileEnc).unwrap();
    let valid_file_enc_doc = build_valid_file_enc_doc("ebisawa");

    let result = validator.validate_file_enc_document(&valid_file_enc_doc);
    assert!(
        result.is_ok(),
        "Schema should allow member_handle without '@' in wrap.rh: {:?}",
        result
    );
}

fn build_public_key_with_akp_kem(pub_len: usize) -> serde_json::Value {
    let mut public_key = build_public_key_with_github_login("alice-gh");
    public_key["protected"]["keys"]["kem"] = serde_json::json!({
        "kty": "AKP",
        "alg": "MLKEM768-X25519",
        "pub": "A".repeat(pub_len),
    });
    public_key
}

#[test]
fn test_validate_public_key_accepts_akp_kem_key_of_exact_length_only() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();

    for (pub_len, accepted) in [(1621, false), (1622, true), (1623, false)] {
        let result = validator.validate_public_key(&build_public_key_with_akp_kem(pub_len));
        assert_eq!(result.is_ok(), accepted, "pub length {pub_len}: {result:?}");
    }
}

#[test]
fn test_validate_public_key_rejects_non_canonical_akp_tail_bits() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let mut public_key = build_public_key_with_akp_kem(1622);
    let non_canonical = format!("{}B", "A".repeat(1621));
    public_key["protected"]["keys"]["kem"]["pub"] = serde_json::Value::String(non_canonical);

    assert!(validator.validate_public_key(&public_key).is_err());
}

#[test]
fn test_validate_public_key_rejects_wrong_kem_identifiers_and_mixed_fields() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let invalid_kems = [
        serde_json::json!({"kty": "OKP", "alg": "MLKEM768-X25519", "pub": "A".repeat(1622)}),
        serde_json::json!({"kty": "AKP", "alg": "X25519", "pub": "A".repeat(1622)}),
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": B64URL_32}),
        serde_json::json!({"kty": "AKP", "alg": "MLKEM768-X25519", "pub": "A".repeat(1622), "x": B64URL_32}),
        serde_json::json!({"kty": "OKP", "crv": "X25519", "x": B64URL_32, "pub": "A".repeat(1622)}),
    ];

    for kem in invalid_kems {
        let mut public_key = build_public_key_with_github_login("alice-gh");
        public_key["protected"]["keys"]["kem"] = kem.clone();
        assert!(
            validator.validate_public_key(&public_key).is_err(),
            "accepted: {kem}"
        );
    }
}

fn file_enc_doc_with_wrap(alg: &str, enc: &str) -> serde_json::Value {
    let mut doc = build_valid_file_enc_doc("alice@example.com");
    doc["protected"]["wrap"][0]["alg"] = serde_json::Value::String(alg.to_string());
    doc["protected"]["wrap"][0]["enc"] = serde_json::Value::String(enc.to_string());
    doc
}

#[test]
fn test_validate_file_enc_wrap_enc_length_is_tied_to_alg() {
    let validator = load_embedded_validator(SchemaTarget::FileEnc).unwrap();
    let xwing = algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305;
    let x25519 = algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305;
    let cases = [
        (xwing, 1493, false),
        (xwing, 1494, true),
        (xwing, 1495, false),
        (xwing, 43, false),
        (x25519, 43, true),
        (x25519, 1494, false),
    ];

    for (alg, enc_len, accepted) in cases {
        let doc = file_enc_doc_with_wrap(alg, &"A".repeat(enc_len));
        let result = validator.validate_file_enc_document(&doc);
        assert_eq!(result.is_ok(), accepted, "{alg} enc {enc_len}: {result:?}");
    }
}

#[test]
fn test_validate_file_enc_rejects_unknown_wrap_alg() {
    let validator = load_embedded_validator(SchemaTarget::FileEnc).unwrap();
    let doc = file_enc_doc_with_wrap("hpke-99-1-3", B64URL_32);

    assert!(validator.validate_file_enc_document(&doc).is_err());
}

#[test]
fn test_validate_kv_wrap_enc_length_is_tied_to_alg() {
    let validator = load_embedded_validator(SchemaTarget::KvWrap).unwrap();
    let xwing = algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305;
    let x25519 = algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305;

    for (alg, enc_len, accepted) in [(xwing, 1494, true), (xwing, 43, false), (x25519, 43, true)] {
        let wrap = serde_json::json!({"wrap": [{
            "rh": "alice@example.com",
            "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
            "alg": alg,
            "enc": "A".repeat(enc_len),
            "ct": B64URL_48
        }]});
        let result = validator.validate_kv_wrap(&wrap);
        assert_eq!(result.is_ok(), accepted, "{alg} enc {enc_len}: {result:?}");
    }
}

const ED25519_SIG_ALG: &str = "eddsa-ed25519";
const COMPOSITE_SIG_ALG: &str = "mldsa65-ed25519-sha512";
const ED25519_SIG_LEN: usize = 86;
const COMPOSITE_SIG_LEN: usize = 4498;
const AKP_SIG_PUB_LEN: usize = 2646;

fn build_public_key_with_akp_sig(pub_len: usize, signature_len: usize) -> serde_json::Value {
    let mut public_key = build_public_key_with_github_login("alice-gh");
    public_key["protected"]["keys"]["sig"] = akp_sig_key(pub_len);
    public_key["signature"] = serde_json::Value::String("A".repeat(signature_len));
    public_key
}

fn akp_sig_key(pub_len: usize) -> serde_json::Value {
    serde_json::json!({
        "kty": "AKP",
        "alg": "MLDSA65-Ed25519-SHA512",
        "pub": "A".repeat(pub_len),
    })
}

#[test]
fn test_validate_public_key_accepts_okp_sig_with_ed25519_signature() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let mut public_key = build_public_key_with_github_login("alice-gh");
    public_key["signature"] = serde_json::Value::String("A".repeat(ED25519_SIG_LEN));

    let result = validator.validate_public_key(&public_key);

    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn test_validate_public_key_accepts_akp_sig_with_composite_signature() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let public_key = build_public_key_with_akp_sig(AKP_SIG_PUB_LEN, COMPOSITE_SIG_LEN);

    let result = validator.validate_public_key(&public_key);

    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn test_validate_public_key_signature_length_is_tied_to_signing_key_type() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let mut okp_with_composite = build_public_key_with_github_login("alice-gh");
    okp_with_composite["signature"] = serde_json::Value::String("A".repeat(COMPOSITE_SIG_LEN));
    let akp_with_ed25519 = build_public_key_with_akp_sig(AKP_SIG_PUB_LEN, ED25519_SIG_LEN);

    assert!(validator.validate_public_key(&okp_with_composite).is_err());
    assert!(validator.validate_public_key(&akp_with_ed25519).is_err());
}

#[test]
fn test_validate_public_key_accepts_akp_sig_key_of_exact_length_only() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();

    for (pub_len, accepted) in [(2645, false), (2646, true), (2647, false)] {
        let public_key = build_public_key_with_akp_sig(pub_len, COMPOSITE_SIG_LEN);
        let result = validator.validate_public_key(&public_key);
        assert_eq!(result.is_ok(), accepted, "pub length {pub_len}: {result:?}");
    }
}

#[test]
fn test_validate_public_key_composite_signature_has_exact_length_only() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();

    for (signature_len, accepted) in [(4497, false), (4498, true), (4499, false)] {
        let public_key = build_public_key_with_akp_sig(AKP_SIG_PUB_LEN, signature_len);
        let result = validator.validate_public_key(&public_key);
        assert_eq!(
            result.is_ok(),
            accepted,
            "signature length {signature_len}: {result:?}"
        );
    }
}

#[test]
fn test_validate_public_key_rejects_wrong_sig_key_identifiers_and_mixed_fields() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();
    let pub_value = "A".repeat(AKP_SIG_PUB_LEN);
    let invalid_sig_keys = [
        serde_json::json!({"kty": "AKP", "alg": "MLKEM768-X25519", "pub": pub_value}),
        serde_json::json!({"kty": "AKP", "alg": "MLDSA65-Ed25519-SHA512", "pub": pub_value, "x": B64URL_32}),
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": B64URL_32, "pub": pub_value}),
        serde_json::json!({"kty": "OKP", "alg": "MLDSA65-Ed25519-SHA512", "pub": pub_value}),
    ];

    for sig_key in invalid_sig_keys {
        let mut public_key = build_public_key_with_akp_sig(AKP_SIG_PUB_LEN, COMPOSITE_SIG_LEN);
        public_key["protected"]["keys"]["sig"] = sig_key.clone();
        assert!(
            validator.validate_public_key(&public_key).is_err(),
            "accepted: {sig_key}"
        );
    }
}

#[test]
fn test_validate_public_key_attestation_sig_stays_ed25519_length_with_akp_sig_key() {
    let validator = load_embedded_validator(SchemaTarget::PublicKey).unwrap();

    for (attestation_len, accepted) in [(86, true), (4498, false)] {
        let mut public_key = build_public_key_with_akp_sig(AKP_SIG_PUB_LEN, COMPOSITE_SIG_LEN);
        public_key["protected"]["attestation"]["sig"] =
            serde_json::Value::String("A".repeat(attestation_len));
        let result = validator.validate_public_key(&public_key);
        assert_eq!(
            result.is_ok(),
            accepted,
            "attestation sig {attestation_len}: {result:?}"
        );
    }
}

fn artifact_signature_doc(
    alg: &str,
    sig_len: usize,
    signer_pub: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "alg": alg,
        "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        "signer_pub": signer_pub,
        "mac": format!("hmac-sha256:{B64URL_32}"),
        "sig": "A".repeat(sig_len),
    })
}

#[test]
fn test_validate_artifact_signature_length_is_tied_to_alg() {
    let validator = load_embedded_validator(SchemaTarget::ArtifactSignature).unwrap();
    let okp_signer = {
        let mut key = build_public_key_with_github_login("alice-gh");
        key["signature"] = serde_json::Value::String("A".repeat(ED25519_SIG_LEN));
        key
    };
    let cases = [
        (ED25519_SIG_ALG, ED25519_SIG_LEN, true),
        (ED25519_SIG_ALG, COMPOSITE_SIG_LEN, false),
        (COMPOSITE_SIG_ALG, COMPOSITE_SIG_LEN, true),
        (COMPOSITE_SIG_ALG, ED25519_SIG_LEN, false),
        (COMPOSITE_SIG_ALG, 4497, false),
        (COMPOSITE_SIG_ALG, 4499, false),
    ];

    for (alg, sig_len, accepted) in cases {
        let doc = artifact_signature_doc(alg, sig_len, okp_signer.clone());
        let result = validator.validate_artifact_signature(&doc);
        assert_eq!(result.is_ok(), accepted, "{alg} sig {sig_len}: {result:?}");
    }
}

#[test]
fn test_validate_artifact_signature_rejects_unknown_alg() {
    let validator = load_embedded_validator(SchemaTarget::ArtifactSignature).unwrap();
    let signer_pub = build_public_key_with_github_login("alice-gh");

    for sig_len in [ED25519_SIG_LEN, COMPOSITE_SIG_LEN] {
        let doc = artifact_signature_doc("rsa-pss", sig_len, signer_pub.clone());
        assert!(validator.validate_artifact_signature(&doc).is_err());
    }
}

#[test]
fn test_validate_artifact_signature_does_not_cross_check_alg_with_signer_key_type() {
    let validator = load_embedded_validator(SchemaTarget::ArtifactSignature).unwrap();
    let akp_signer = build_public_key_with_akp_sig(AKP_SIG_PUB_LEN, COMPOSITE_SIG_LEN);
    let doc = artifact_signature_doc(ED25519_SIG_ALG, ED25519_SIG_LEN, akp_signer);

    let result = validator.validate_artifact_signature(&doc);

    assert!(result.is_ok(), "{result:?}");
}
