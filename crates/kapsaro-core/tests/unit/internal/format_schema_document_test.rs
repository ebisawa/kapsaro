// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::schema::document::{
    parse_file_enc_str, parse_kv_entry_token_with_source, parse_kv_head_token_with_source,
    parse_kv_signature_token, parse_kv_wrap_token, parse_kv_wrap_token_with_source,
    parse_public_key_str, parse_trust_store_str,
};
use crate::format::token::TokenCodec;
use crate::model::common::WrapItem;
use crate::model::kv_enc::entry::KvEntryValue;
use crate::model::kv_enc::header::{KvFileAlgorithm, KvHeader, KvWrap};
use crate::model::signature::ArtifactSignature;
use crate::model::wire::{algorithm, format};
use crate::support::limits::{
    MAX_BASE64_TOKEN_LENGTH, MAX_JSON_ELEMENTS, MAX_WRAP_ITEMS, MAX_WRAP_TOKEN_LENGTH,
};
use crate::test_utils::keygen_helpers::{build_dummy_key_possession_proof, build_dummy_public_key};
use uuid::Uuid;

#[test]
fn test_json_numbers_follow_safe_integer_contract() {
    use super::parse_json_value;
    for number in ["-9007199254740991", "9007199254740991", "0"] {
        let input = format!(r#"{{"nested":[{{"number":{number}}}]}}"#);
        assert!(parse_json_value(input.as_bytes(), "numbers", "JSON").is_ok());
    }
    for number in [
        "-9007199254740992",
        "9007199254740992",
        "9007199254740993",
        "18446744073709551615",
        "-9223372036854775808",
        "1.0",
        "1e0",
        "1e-999",
        "-0.0",
    ] {
        let input = format!(r#"{{"nested":[{{"number":{number}}}]}}"#);
        let error = parse_json_value(input.as_bytes(), "numbers", "JSON").unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::Parse, "{number}");
    }
}

#[test]
fn test_schema_numbers_follow_safe_integer_contract() {
    use crate::format::schema::validator::Validator;
    let validator = Validator::from_schema_with_resources(serde_json::json!({}), &[]).unwrap();
    for number in [
        serde_json::json!(9007199254740991u64),
        serde_json::json!(-9007199254740991i64),
    ] {
        validator
            .validate_trust_store(&serde_json::json!({"extra": [number]}))
            .unwrap();
    }
    for number in [
        serde_json::json!(9007199254740992u64),
        serde_json::json!(-9007199254740992i64),
        serde_json::json!(1.0),
    ] {
        let error = validator
            .validate_trust_store(&serde_json::json!({"extra": [number]}))
            .unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::Schema);
    }
}

#[test]
fn test_embedded_signer_numbers_follow_safe_integer_contract() {
    use crate::format::schema::validator::{load_embedded_validator, SchemaTarget};
    let validator = load_embedded_validator(SchemaTarget::FileEnc).unwrap();
    for id in [9007199254740991u64, 9007199254740992, 9007199254740993] {
        let mut document = build_file_enc_document();
        document["signature"]["signer_pub"]["protected"]["binding_claims"] =
            serde_json::json!({"github_account": {"id": id, "login": "alice"}});
        let parsed = parse_file_enc_str(&document.to_string(), "embedded signer");
        let validated = validator.validate_file_enc_document(&document);
        let token = encode_base64url_nopad(document["signature"].to_string().as_bytes());
        let signature = parse_kv_signature_token(&token);
        if id == 9007199254740991 {
            parsed.unwrap();
            validated.unwrap();
            signature.unwrap();
        } else {
            assert_eq!(parsed.unwrap_err().kind(), crate::ErrorKind::Parse);
            assert_eq!(validated.unwrap_err().kind(), crate::ErrorKind::Schema);
            assert_eq!(signature.unwrap_err().kind(), crate::ErrorKind::Parse);
        }
    }
}

#[test]
fn test_trust_metadata_numbers_follow_safe_integer_contract() {
    use crate::format::schema::validator::load_embedded_trust_validator;
    let validator = load_embedded_trust_validator().unwrap();
    for number in [
        "9007199254740991",
        "-9007199254740991",
        "9007199254740992",
        "1.0",
        "1e0",
    ] {
        let document = serde_json::json!({
            "protected": {
                "format": "kapsaro:format:local-trust@1", "owner_handle": "alice@example.com",
                "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
                "known_keys": [{
                    "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD", "subject_handle": "alice@example.com",
                    "approved_at": "2026-01-01T00:00:00Z", "approved_via": "manual-review",
                    "extra": [{"nested": serde_json::from_str::<serde_json::Value>(number).unwrap()}]
                }], "recipient_sets": []
            },
            "signature": {"alg": "eddsa-ed25519", "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD", "sig": encode_base64url_nopad(&[0; 64])}
        });
        let parsed = parse_trust_store_str(&document.to_string(), "trust metadata");
        let validated = validator.validate_trust_store(&document);
        if number == "9007199254740991" || number == "-9007199254740991" {
            parsed.unwrap();
            validated.unwrap();
        } else {
            assert_eq!(parsed.unwrap_err().kind(), crate::ErrorKind::Parse);
            assert_eq!(validated.unwrap_err().kind(), crate::ErrorKind::Schema);
        }
    }
}

#[test]
fn test_parse_public_key_str_with_schema() {
    let public_key = serde_json::json!({
            "protected": {
                "format": format::PUBLIC_KEY_V1,
                "subject_handle": "alice@example.com",
                "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
                "keys": {
                    "kem": {
                        "kty": "OKP",
                        "crv": "X25519",
                        "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    },
                    "sig": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    }
                },
                "attestation": {
                    "method": "ssh-sign",
                    "pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "sig": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ"
                }
    ,            "expires_at": "2027-01-01T00:00:00Z"
            },
            "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        });

    let parsed = parse_public_key_str(&public_key.to_string(), "inline public key").unwrap();
    assert_eq!(parsed.protected.subject_handle, "alice@example.com");
}

#[test]
fn test_parse_file_enc_str_with_schema() {
    let file_enc = build_file_enc_document();

    let parsed = parse_file_enc_str(&file_enc.to_string(), "inline file-enc").unwrap();
    assert_eq!(parsed.protected.format, format::FILE_ENC_V1);
}

#[test]
fn test_parse_file_enc_str_rejects_duplicate_top_level_member() {
    let document = build_file_enc_document();
    let file_enc = format!(
        r#"{{"protected":{},"signature":{},"signature":{}}}"#,
        document["protected"], document["signature"], document["signature"],
    );

    let result = parse_file_enc_str(&file_enc, "inline file-enc");

    assert!(result.is_err());
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("duplicate JSON member name"));
    assert!(message.contains("signature"));
}

#[test]
fn test_parse_file_enc_str_rejects_duplicate_nested_member() {
    let file_enc = r#"{
        "protected": {
            "format": "kapsaro:format:file-enc@1",
            "format": "kapsaro:format:file-enc@1"
        },
        "signature": {}
    }"#;

    let result = parse_file_enc_str(file_enc, "inline file-enc");

    assert!(result.is_err());
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("duplicate JSON member name"));
    assert!(message.contains("format"));
}

#[test]
fn test_parse_trust_store_str_rejects_duplicate_nested_member() {
    let trust_store = r#"{
        "protected": {
            "format": "kapsaro:format:local-trust@1",
            "owner_handle": "mallory@example.com",
            "owner_handle": "alice@example.com",
            "created_at": "2026-03-29T12:34:56Z",
            "updated_at": "2026-03-29T12:34:56Z",
            "known_keys": [],
            "recipient_sets": []
        },
        "signature": {
            "alg": "eddsa-ed25519",
            "kid": "9K4W2H7R1M5VX8DPT3QNC6JY0F1BRG4D",
            "sig": "test_signature"
        }
    }"#;

    let result = parse_trust_store_str(trust_store, "inline trust store");

    assert!(result.is_err());
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("duplicate JSON member name"));
    assert!(message.contains("owner_handle"));
}

#[test]
fn test_parse_file_enc_str_rejects_non_canonical_signature_base64url() {
    let mut file_enc = build_file_enc_document();
    let mut non_canonical_sig = encode_base64url_nopad(&[0u8; 64]);
    non_canonical_sig.replace_range(85..86, "B");
    file_enc["signature"]["sig"] = non_canonical_sig.into();

    let result = parse_file_enc_str(&file_enc.to_string(), "inline file-enc");

    assert!(result.is_err());
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("Invalid kapsaro document"));
    assert!(message.contains("signature.sig"));
}

#[test]
fn test_parse_file_enc_str_rejects_non_canonical_payload_ct_base64url() {
    let mut file_enc = build_file_enc_document();
    file_enc["protected"]["payload"]["encrypted"]["ct"] = "AB".into();

    let result = parse_file_enc_str(&file_enc.to_string(), "inline file-enc");

    assert!(result.is_err());
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("Invalid kapsaro document"));
    assert!(message.contains("protected.payload.encrypted.ct"));
}

#[test]
fn test_parse_kv_tokens_with_schema() {
    let head = KvHeader {
        sid: Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap(),
        alg: KvFileAlgorithm {
            aead: algorithm::AEAD_XCHACHA20_POLY1305.to_string(),
        },
        created_at: "2026-01-14T00:00:00Z".to_string(),
        updated_at: "2026-01-14T00:00:00Z".to_string(),
    };
    let wrap = KvWrap {
        wrap: vec![WrapItem {
            recipient_handle: "alice@example.com".to_string(),
            kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
            alg: algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305.to_string(),
            enc: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            ct: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        }],
        removed_recipients: None,
    };
    let entry = KvEntryValue {
        nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        ct: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
        disclosed: false,
    };
    let signature = ArtifactSignature {
        alg: algorithm::SIGNATURE_ED25519.to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
        signer_pub: build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
        mac: build_dummy_key_possession_proof(),
        sig:
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ"
                .to_string(),
    };

    let head_token = TokenCodec::encode(TokenCodec::JsonJcs, &head).unwrap();
    let wrap_token = TokenCodec::encode(TokenCodec::JsonJcs, &wrap).unwrap();
    let entry_token = TokenCodec::encode(TokenCodec::JsonJcs, &entry).unwrap();
    let signature_token = TokenCodec::encode(TokenCodec::JsonJcs, &signature).unwrap();

    assert_eq!(
        parse_kv_head_token_with_source(&head_token, "HEAD token").unwrap(),
        head
    );
    assert_eq!(parse_kv_wrap_token(&wrap_token).unwrap(), wrap);
    assert_eq!(
        parse_kv_entry_token_with_source(&entry_token, "KV entry token").unwrap(),
        entry
    );
    assert_eq!(
        parse_kv_signature_token(&signature_token).unwrap(),
        signature
    );
}

/// A 32-byte tag encoded as base64url leaves the last 4 bits of the final
/// character unused, so a tag whose last character sets them cannot decode to
/// 32 bytes and must be rejected before it reaches verification.
#[test]
fn test_parse_kv_signature_token_rejects_mac_with_non_zero_trailing_bits() {
    let signature = serde_json::json!({
        "alg": algorithm::SIGNATURE_ED25519,
        "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        "signer_pub": build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
        "mac": format!("hmac-sha256:{}B", "A".repeat(42)),
        "sig": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ"
    });
    let signature_token = TokenCodec::encode(TokenCodec::JsonJcs, &signature).unwrap();

    let error = parse_kv_signature_token(&signature_token).unwrap_err();

    let message = error.format_user_message();
    assert!(message.contains("mac"), "got: {message}");
    assert!(message.contains("does not match"), "got: {message}");
}

#[test]
fn test_parse_kv_entry_token_rejects_duplicate_member() {
    let raw_entry = br#"{
        "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "ct": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "ct": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        "disclosed": false
    }"#;
    let entry_token = encode_base64url_nopad(raw_entry);

    let result = parse_kv_entry_token_with_source(&entry_token, "KV entry token");

    assert!(result.is_err());
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("duplicate JSON member name"));
    assert!(message.contains("ct"));
}

#[test]
fn test_parse_kv_entry_token_rejects_non_canonical_ct_base64url() {
    let entry = KvEntryValue {
        nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        ct: "AAB".to_string(),
        disclosed: false,
    };
    let entry_token = TokenCodec::encode(TokenCodec::JsonJcs, &entry).unwrap();

    let result = parse_kv_entry_token_with_source(&entry_token, "KV entry token");

    assert!(result.is_err());
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("Invalid kapsaro document"));
    assert!(message.contains("ct"));
}

#[test]
fn test_parse_kv_head_token_requires_aead_algorithm() {
    let head = serde_json::json!({
        "sid": "123e4567-e89b-12d3-a456-426614174000",
        "created_at": "2026-01-14T00:00:00Z",
        "updated_at": "2026-01-14T00:00:00Z"
    });
    let head_token = TokenCodec::encode(TokenCodec::JsonJcs, &head).unwrap();

    let err = parse_kv_head_token_with_source(&head_token, "HEAD token").unwrap_err();

    assert!(err.to_string().contains("Invalid kapsaro document"));
}

#[test]
fn test_parse_kv_head_token_rejects_unsupported_aead_algorithm() {
    let head = serde_json::json!({
        "sid": "123e4567-e89b-12d3-a456-426614174000",
        "alg": { "aead": "aes-256-gcm" },
        "created_at": "2026-01-14T00:00:00Z",
        "updated_at": "2026-01-14T00:00:00Z"
    });
    let head_token = TokenCodec::encode(TokenCodec::JsonJcs, &head).unwrap();

    let err = parse_kv_head_token_with_source(&head_token, "HEAD token").unwrap_err();

    assert!(err.to_string().contains("Invalid kapsaro document"));
}

#[test]
fn test_parse_kv_signature_token_rejects_unknown_field_error() {
    let invalid_token = TokenCodec::encode(
        TokenCodec::JsonJcs,
        &serde_json::json!({
            "alg": algorithm::SIGNATURE_ED25519,
            "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
            "sig": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ",
            "unexpected": true
        }),
    )
    .unwrap();

    let result = parse_kv_signature_token(&invalid_token);
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("Invalid kapsaro document"));
    assert!(message.contains("document"));
    assert!(message.contains("unexpected"));
    assert!(!message.contains("E_SCHEMA_INVALID"));
    assert!(!message.contains("schema"));
}

#[test]
fn test_parse_kv_signature_token_requires_signer_pub_error() {
    let invalid_token = TokenCodec::encode(
        TokenCodec::JsonJcs,
        &serde_json::json!({
            "alg": algorithm::SIGNATURE_ED25519,
            "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
            "sig": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ"
        }),
    )
    .unwrap();

    let result = parse_kv_signature_token(&invalid_token);
    let error = result.unwrap_err();
    let message = error.format_user_message();
    assert!(message.contains("Invalid kapsaro document"));
    assert!(message.contains("signer_pub"));
    assert!(!message.contains("E_SCHEMA_INVALID"));
    assert!(!message.contains("schema"));
}

fn build_file_enc_document() -> serde_json::Value {
    let mut document = build_file_enc_with_wrap_count(1);
    document["protected"]["wrap"][0]["rh"] = "alice@example.com".into();
    document
}

/// Build a file-enc document carrying `wrap_count` distinct recipients.
fn build_file_enc_with_wrap_count(wrap_count: usize) -> serde_json::Value {
    let sid = "123e4567-e89b-12d3-a456-426614174000";
    let wrap: Vec<_> = (0..wrap_count)
        .map(|index| {
            serde_json::json!({
                "rh": format!("member{index}@example.com"),
                "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
                "alg": algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305,
                "enc": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "ct": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            })
        })
        .collect();

    serde_json::json!({
        "protected": {
            "format": format::FILE_ENC_V1,
            "sid": sid,
            "payload": {
                "protected": {
                    "format": format::FILE_PAYLOAD_V1,
                    "sid": sid,
                    "alg": { "aead": algorithm::AEAD_XCHACHA20_POLY1305 }
                },
                "encrypted": {
                    "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "ct": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }
            },
            "wrap": wrap,
            "created_at": "2026-01-14T00:00:00Z",
            "updated_at": "2026-01-14T00:00:00Z"
        },
        "signature": {
            "alg": algorithm::SIGNATURE_ED25519,
            "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
            "signer_pub": build_dummy_public_key("7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD"),
            "mac": "hmac-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "sig": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ"
        }
    })
}

#[test]
fn test_parse_file_enc_str_rejects_wrap_count_over_limit() {
    let file_enc = build_file_enc_with_wrap_count(MAX_WRAP_ITEMS + 1);

    let result = parse_file_enc_str(&file_enc.to_string(), "inline file-enc");

    let err = result.unwrap_err().to_string();
    assert!(
        err.contains(&format!("more than {MAX_WRAP_ITEMS} items")),
        "expected the wrap item limit to be reported, got: {err}",
    );
}

/// The documented recipient limit has to stay reachable. The pre-parse element
/// scan runs first, so a budget smaller than a full wrap array would reject
/// these documents before the wrap count is ever inspected.
#[test]
fn test_parse_file_enc_str_accepts_wrap_count_at_limit() {
    let file_enc = build_file_enc_with_wrap_count(MAX_WRAP_ITEMS);

    let document = parse_file_enc_str(&file_enc.to_string(), "inline file-enc").unwrap();

    assert_eq!(document.protected.wrap.len(), MAX_WRAP_ITEMS);
}

#[test]
fn test_parse_kv_wrap_token_rejects_wrap_count_over_limit() {
    let wrap_item = WrapItem {
        recipient_handle: "alice@example.com".to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
        alg: algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305.to_string(),
        enc: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        ct: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
    };
    let wrap = KvWrap {
        wrap: vec![wrap_item; MAX_WRAP_ITEMS + 1],
        removed_recipients: None,
    };
    let wrap_token = TokenCodec::encode(TokenCodec::JsonJcs, &wrap).unwrap();

    let result = parse_kv_wrap_token(&wrap_token);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("wrap count") || err.contains("1000"));
}

#[test]
fn test_parse_file_enc_str_rejects_duplicate_wrap_rh() {
    let mut file_enc = build_file_enc_document();
    let mut duplicate = file_enc["protected"]["wrap"][0].clone();
    duplicate["kid"] = "9K4W2H7R1M5VX8DPT3QNC6JY0F1BRG4D".into();
    file_enc["protected"]["wrap"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);

    let result = parse_file_enc_str(&file_enc.to_string(), "inline file-enc");
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("E_DUPLICATE_RECIPIENT_HANDLE"));
}

#[test]
fn test_parse_kv_wrap_token_rejects_duplicate_wrap_rh() {
    let wrap = KvWrap {
        wrap: vec![
            WrapItem {
                recipient_handle: "alice@example.com".to_string(),
                kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
                alg: algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305.to_string(),
                enc: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                ct: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            },
            WrapItem {
                recipient_handle: "alice@example.com".to_string(),
                kid: "9K4W2H7R1M5VX8DPT3QNC6JY0F1BRG4D".to_string(),
                alg: algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305.to_string(),
                enc: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                ct: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            },
        ],
        removed_recipients: None,
    };
    let wrap_token = TokenCodec::encode(TokenCodec::JsonJcs, &wrap).unwrap();

    let result = parse_kv_wrap_token(&wrap_token);
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("E_DUPLICATE_RECIPIENT_HANDLE"));
}

fn build_xwing_wrap_token(recipients: usize) -> String {
    let wrap_items = (0..recipients)
        .map(|index| WrapItem {
            recipient_handle: format!("member{index}@example.com"),
            kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
            alg: algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305.to_string(),
            enc: "A".repeat(1494),
            ct: "A".repeat(64),
        })
        .collect();
    let wrap = KvWrap {
        wrap: wrap_items,
        removed_recipients: None,
    };
    TokenCodec::encode(TokenCodec::JsonJcs, &wrap).unwrap()
}

#[test]
fn test_wrap_token_between_one_and_four_mib_is_accepted() {
    let token = build_xwing_wrap_token(MAX_WRAP_ITEMS);

    assert!(token.len() > MAX_BASE64_TOKEN_LENGTH);
    assert!(token.len() < MAX_WRAP_TOKEN_LENGTH);
    let wrap = parse_kv_wrap_token_with_source(&token, "inline kv-enc").unwrap();
    assert_eq!(wrap.wrap.len(), MAX_WRAP_ITEMS);
}

#[test]
fn test_wrap_token_over_four_mib_is_rejected() {
    let token = "A".repeat(MAX_WRAP_TOKEN_LENGTH + 1);

    let error = parse_kv_wrap_token_with_source(&token, "inline kv-enc").unwrap_err();

    assert!(
        error
            .to_string()
            .contains("exceeds maximum base64url length"),
        "got: {error}"
    );
}

#[test]
fn test_non_wrap_tokens_over_one_mib_are_rejected() {
    let token = "A".repeat(MAX_BASE64_TOKEN_LENGTH + 1);

    for result in [
        parse_kv_head_token_with_source(&token, "inline kv-enc").map(|_| ()),
        parse_kv_entry_token_with_source(&token, "inline kv-enc").map(|_| ()),
        parse_kv_signature_token(&token).map(|_| ()),
    ] {
        let error = result.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exceeds maximum base64url length"),
            "got: {error}"
        );
    }
}

type TokenParser = fn(&str) -> crate::Result<()>;

fn parse_head(token: &str) -> crate::Result<()> {
    parse_kv_head_token_with_source(token, "HEAD token").map(drop)
}

fn parse_wrap(token: &str) -> crate::Result<()> {
    parse_kv_wrap_token_with_source(token, "WRAP token").map(drop)
}

fn parse_entry(token: &str) -> crate::Result<()> {
    parse_kv_entry_token_with_source(token, "KV entry token").map(drop)
}

fn parse_signature(token: &str) -> crate::Result<()> {
    parse_kv_signature_token(token).map(drop)
}

fn kv_token_parsers() -> [(&'static str, TokenParser); 4] {
    [
        ("HEAD", parse_head),
        ("WRAP", parse_wrap),
        ("entry", parse_entry),
        ("SIG", parse_signature),
    ]
}

fn canonical_kv_token_values() -> [serde_json::Value; 4] {
    let key_kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";
    [
        serde_json::json!({
            "sid": "123e4567-e89b-12d3-a456-426614174000",
            "alg": {"aead": algorithm::AEAD_XCHACHA20_POLY1305},
            "created_at": "2026-01-14T00:00:00Z",
            "updated_at": "2026-01-14T00:00:00Z",
        }),
        // Two top-level members, so reordering them changes the encoding.
        serde_json::json!({
            "wrap": [{
                "rh": "alice@example.com",
                "kid": key_kid,
                "alg": algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305,
                "enc": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "ct": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            }],
            "removed_recipients": [{
                "rh": "bob@example.com",
                "kid": "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE",
                "removed_at": "2026-01-14T00:00:00Z",
            }],
        }),
        serde_json::json!({
            "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "ct": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "disclosed": false,
        }),
        serde_json::json!({
            "alg": algorithm::SIGNATURE_ED25519,
            "kid": key_kid,
            "signer_pub": build_dummy_public_key(key_kid),
            "mac": build_dummy_key_possession_proof(),
            "sig": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ",
        }),
    ]
}

/// Re-serialize a canonical token's JSON with the given function and encode it.
fn encode_reserialized(value: &serde_json::Value, reserialize: fn(&str) -> String) -> String {
    let canonical = String::from_utf8(crate::format::jcs::normalize_to_bytes(value).unwrap());
    encode_base64url_nopad(reserialize(&canonical.unwrap()).as_bytes())
}

fn insert_space_after_first_brace(json: &str) -> String {
    format!("{{ {}", &json[1..])
}

fn reverse_members(json: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    let object = value.as_object().unwrap();
    let mut members: Vec<String> = object
        .iter()
        .map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap(), v))
        .collect();
    members.reverse();
    format!("{{{}}}", members.join(","))
}

#[test]
fn test_parse_kv_tokens_accept_canonical_json() {
    let values = canonical_kv_token_values();
    for ((name, parse), value) in kv_token_parsers().into_iter().zip(values.iter()) {
        let token = encode_reserialized(value, str::to_string);
        assert!(parse(&token).is_ok(), "{name} token should be accepted");
    }
}

type Reserializer = fn(&str) -> String;

#[test]
fn test_parse_kv_tokens_reject_non_canonical_json() {
    let reserializers: [(&str, Reserializer); 2] = [
        ("whitespace", insert_space_after_first_brace),
        ("reordered members", reverse_members),
    ];
    let values = canonical_kv_token_values();
    for (scene, reserialize) in reserializers {
        for ((name, parse), value) in kv_token_parsers().into_iter().zip(values.iter()) {
            let token = encode_reserialized(value, reserialize);
            let error = parse(&token).unwrap_err();
            assert_eq!(error.kind(), crate::ErrorKind::Schema, "{scene}: {name}");
            assert!(
                error.format_user_message().contains("canonical"),
                "{scene}: {name}"
            );
        }
    }
}

/// The larger budget belongs to the trust store alone; other documents keep the
/// one sized for a single artifact.
#[test]
fn test_parse_documents_besides_trust_store_keep_the_artifact_element_limit() {
    let content = serde_json::json!({ "padding": vec![0; MAX_JSON_ELEMENTS] }).to_string();

    let errors = [
        parse_file_enc_str(&content, "file-enc").unwrap_err(),
        parse_public_key_str(&content, "public key").unwrap_err(),
    ];

    for error in errors {
        let message = error.to_string();
        assert!(
            message.contains(&format!("> {MAX_JSON_ELEMENTS})")),
            "{message}"
        );
    }
}

/// A member name comes from whoever wrote the document, so an error that quotes
/// it spells its line breaks out instead of letting it add a line.
#[test]
fn test_parse_errors_spell_out_line_breaks_in_a_quoted_member_name() {
    let mut unexpected = build_file_enc_document();
    unexpected["protected"]["x\nReason: forged"] = serde_json::json!(1);
    let duplicate = r#"{"x\nReason: forged": 1, "x\nReason: forged": 2}"#;

    for document in [unexpected.to_string(), duplicate.to_string()] {
        let error = parse_file_enc_str(&document, "inline file-enc").unwrap_err();
        let message = error.format_user_message();

        assert!(message.contains("x\\nReason: forged"), "got: {message}");
        assert!(!message.contains("\nReason: forged"), "got: {message}");
    }
}
