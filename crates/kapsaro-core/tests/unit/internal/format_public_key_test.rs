// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::feature::envelope::binding;
use crate::feature::key::protection::binding as private_key_binding;
use crate::format::kem_key::encode_kem_public_key;
use crate::format::public_key::{build_attestation_body_bytes, AttestationBodyInput};
use crate::model::public_key::{IdentityKeys, JwkKemPublicKey, JwkOkpPublicKey, JwkSigPublicKey};
use crate::model::wire::{algorithm, context as wire_context, format, jwk};
use crate::test_utils::ALICE_MEMBER_HANDLE;
use uuid::Uuid;

const X25519_PUBLIC_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ED25519_PUBLIC_KEY: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

#[test]
fn test_context_wire_strings_use_short_readable_values() {
    assert_eq!(
        wire_context::AAD_KV_ENTRY_PAYLOAD_V1,
        "kapsaro:aad:kv:entry-payload@1"
    );
    assert_eq!(
        wire_context::HPKE_INFO_KV_WRAP_V1,
        "kapsaro:hpke-info:kv:wrap@1"
    );
    assert_eq!(
        wire_context::HPKE_INFO_FILE_WRAP_V1,
        "kapsaro:hpke-info:file:wrap@1"
    );
    assert_eq!(
        wire_context::HKDF_INFO_PRIVATE_KEY_SSHSIG_V1,
        "kapsaro:hkdf-info:private-key:sshsig@1"
    );
    assert_eq!(
        wire_context::HKDF_INFO_PRIVATE_KEY_PASSWORD_V1,
        "kapsaro:hkdf-info:private-key:password@1"
    );
    assert_eq!(wire_context::HKDF_SALT_FILE_V1, "kapsaro:hkdf-salt:file@1");
    assert_eq!(wire_context::HKDF_SALT_KV_V1, "kapsaro:hkdf-salt:kv@1");
    assert_eq!(
        wire_context::HKDF_INFO_FILE_CONTENT_KEY_V1,
        "kapsaro:hkdf-info:file:content-key@1"
    );
    assert_eq!(
        wire_context::HKDF_INFO_FILE_MAC_KEY_V1,
        "kapsaro:hkdf-info:file:mac-key@1"
    );
    assert_eq!(
        wire_context::HKDF_INFO_KV_CEK_V1,
        "kapsaro:hkdf-info:kv:cek@1"
    );
    assert_eq!(
        wire_context::HKDF_INFO_KV_MAC_KEY_V1,
        "kapsaro:hkdf-info:kv:mac-key@1"
    );
    assert_eq!(
        wire_context::MAC_DOMAIN_KEY_POSSESSION_V1,
        "kapsaro:mac:key-possession@1"
    );
    assert_eq!(
        wire_context::SIG_DOMAIN_ARTIFACT_SIGNATURE_V1,
        "kapsaro:sig:artifact-signature@1"
    );
    assert_eq!(
        wire_context::SSHSIG_MESSAGE_PREFIX_PRIVATE_KEY_PROTECTION_V1,
        "kapsaro:sshsig:private-key:protection@1"
    );
    assert_eq!(
        wire_context::SSHSIG_MESSAGE_PUBLIC_KEY_ATTESTATION_V1,
        "kapsaro:sshsig:public-key:attestation@1"
    );
    assert_eq!(
        wire_context::SSHSIG_MESSAGE_DETERMINISM_CHECK_V1,
        b"kapsaro:sshsig:determinism-check@1"
    );
    assert_eq!(
        wire_context::HASH_DOMAIN_RECIPIENT_SET_V1,
        "kapsaro:hash:recipient-set@1"
    );
}

/// Test HPKE info for kv-file (WRAP line) - v9 format.
#[test]
fn test_hpke_info_kv_file() {
    let sid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
    let kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD";

    let info = binding::build_kv_wrap_info(&sid, kid).unwrap();

    // Should be valid UTF-8 JSON
    let info_str = std::str::from_utf8(info.as_bytes()).unwrap();

    // Should parse as JSON
    let parsed: serde_json::Value = serde_json::from_str(info_str).unwrap();

    // Should have required fields
    assert_eq!(parsed["p"], wire_context::HPKE_INFO_KV_WRAP_V1);
    assert_eq!(parsed["sid"], sid.to_string());
    assert_eq!(parsed["kid"], kid);
}

#[test]
fn test_public_key_attestation_body_uses_context_golden_bytes() {
    let keys = IdentityKeys {
        kem: JwkKemPublicKey::Okp(jwk_public_key(jwk::CURVE_X25519, X25519_PUBLIC_KEY)),
        sig: JwkSigPublicKey::Okp(jwk_public_key(jwk::CURVE_ED25519, ED25519_PUBLIC_KEY)),
    };
    let input = AttestationBodyInput {
        subject_handle: ALICE_MEMBER_HANDLE,
        keys: &keys,
        binding_claims: None,
        created_at: None,
        expires_at: "2027-01-15T00:00:00Z",
    };

    let body = build_attestation_body_bytes(&input).unwrap();

    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        concat!(
            r#"{"expires_at":"2027-01-15T00:00:00Z","#,
            r#""keys":{"kem":{"crv":"X25519","kty":"OKP","#,
            r#""x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"#,
            r#""sig":{"crv":"Ed25519","kty":"OKP","#,
            r#""x":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}},"#,
            r#""p":"kapsaro:sshsig:public-key:attestation@1","#,
            r#""subject_handle":"alice@example.com"}"#
        )
    );
}

#[test]
fn test_public_key_attestation_body_carries_the_akp_kem_key() {
    let (_, public) = generate_keypair(KemKeyKind::XWing).unwrap();
    let keys = IdentityKeys {
        kem: encode_kem_public_key(&public),
        sig: JwkSigPublicKey::Okp(jwk_public_key(jwk::CURVE_ED25519, ED25519_PUBLIC_KEY)),
    };
    let input = AttestationBodyInput {
        subject_handle: ALICE_MEMBER_HANDLE,
        keys: &keys,
        binding_claims: None,
        created_at: None,
        expires_at: "2027-01-15T00:00:00Z",
    };

    let body = build_attestation_body_bytes(&input).unwrap();

    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body["keys"]["kem"],
        serde_json::to_value(&keys.kem).unwrap()
    );
    assert_eq!(body["keys"]["kem"]["kty"], "AKP");
    assert_eq!(body["keys"]["kem"]["alg"], "MLKEM768-X25519");
    assert_eq!(body["keys"]["kem"]["pub"].as_str().unwrap().len(), 1622);
}

/// Test HPKE info for file-enc - v7 format.
#[test]
fn test_hpke_info_file() {
    let sid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
    let kid = "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GE";

    let info = binding::build_file_wrap_info(&sid, kid).unwrap();

    // Should be valid UTF-8 JSON
    let info_str = std::str::from_utf8(info.as_bytes()).unwrap();

    // Should parse as JSON
    let parsed: serde_json::Value = serde_json::from_str(info_str).unwrap();

    // Should have required fields
    assert_eq!(parsed["p"], wire_context::HPKE_INFO_FILE_WRAP_V1);
    assert_eq!(parsed["sid"], sid.to_string());
    assert_eq!(parsed["kid"], kid);
}

/// Test CEK info for kv-enc - v9 format.
#[test]
fn test_cek_info_kv() {
    let sid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
    let key = "MY_KEY";
    let nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    let info = binding::build_kv_cek_info(&sid, key, nonce).unwrap();
    let info_str = std::str::from_utf8(info.as_bytes()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(info_str).unwrap();

    assert_eq!(parsed["p"], wire_context::HKDF_INFO_KV_CEK_V1);
    assert_eq!(parsed["sid"], sid.to_string());
    assert_eq!(parsed["k"], key);
    assert_eq!(parsed["nonce"], nonce);
}

/// Test payload AAD for kv-enc - v9 format.
#[test]
fn test_aad_payload_kv() {
    let sid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
    let key = "MY_KEY";

    let aad = binding::build_kv_entry_aad(&sid, key).unwrap();

    // Should be valid UTF-8 JSON
    let aad_str = std::str::from_utf8(aad.as_bytes()).unwrap();

    // Should parse as JSON
    let parsed: serde_json::Value = serde_json::from_str(aad_str).unwrap();

    // Should have required fields
    assert_eq!(parsed["p"], wire_context::AAD_KV_ENTRY_PAYLOAD_V1);
    assert_eq!(parsed["sid"], sid.to_string());
    assert_eq!(parsed["k"], key);
    // Nonce is used only in CEK derivation info.
    assert!(parsed.get("salt").is_none());
}

/// Test payload AAD for file-enc - v7 format (envelope: JCS of payload.protected).
#[test]
fn test_aad_file_payload() {
    use crate::model::file_enc::{FileEncAlgorithm, FilePayloadHeader};

    let sid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
    let payload_protected = FilePayloadHeader {
        format: format::FILE_PAYLOAD_V1.to_string(),
        sid,
        alg: FileEncAlgorithm {
            aead: algorithm::AEAD_XCHACHA20_POLY1305.to_string(),
        },
    };

    let aad = binding::build_file_payload_aad(&payload_protected).unwrap();

    // Should be valid UTF-8 JSON
    let aad_str = std::str::from_utf8(aad.as_bytes()).unwrap();

    // Should parse as JSON
    let parsed: serde_json::Value = serde_json::from_str(aad_str).unwrap();

    // Should have required fields from payload.protected
    assert_eq!(parsed["format"], format::FILE_PAYLOAD_V1);
    assert_eq!(parsed["sid"], sid.to_string());
    assert_eq!(parsed["alg"]["aead"], algorithm::AEAD_XCHACHA20_POLY1305);
}

/// Test AAD for PrivateKey encryption - v3 format (envelope: JCS of protected)
#[test]
fn test_aad_private_key() {
    use crate::model::private_key::{PrivateKeyAlgorithm, PrivateKeyProtected};

    let protected = PrivateKeyProtected {
        format: format::PRIVATE_KEY_V1.to_string(),
        subject_handle: ALICE_MEMBER_HANDLE.to_string(),
        kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
        alg: PrivateKeyAlgorithm::SshSig {
            fpr: "SHA256:ABCDEFGH123456789".to_string(),
            ikm_salt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            hkdf_salt: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
            aead: algorithm::AEAD_XCHACHA20_POLY1305.to_string(),
        },
        created_at: "2025-01-01T00:00:00Z".to_string(),
        expires_at: "2027-01-15T00:00:00Z".to_string(),
    };

    let aad = private_key_binding::build_private_key_aad(&protected).unwrap();

    // Should be valid UTF-8 JSON
    let aad_str = std::str::from_utf8(aad.as_bytes()).unwrap();

    // Should parse as JSON
    let parsed: serde_json::Value = serde_json::from_str(aad_str).unwrap();

    // Should have required fields from protected
    assert_eq!(parsed["format"], format::PRIVATE_KEY_V1);
    assert_eq!(parsed["subject_handle"], ALICE_MEMBER_HANDLE);
    assert_eq!(parsed["kid"], "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD");
    assert_eq!(parsed["alg"]["fpr"], "SHA256:ABCDEFGH123456789");
    assert_eq!(parsed["expires_at"], "2027-01-15T00:00:00Z");
}

fn jwk_public_key(curve: &str, x: &str) -> JwkOkpPublicKey {
    JwkOkpPublicKey {
        kty: "OKP".to_string(),
        crv: curve.to_string(),
        x: x.to_string(),
    }
}
