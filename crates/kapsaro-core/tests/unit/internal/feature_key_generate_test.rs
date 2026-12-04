// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for feature/key/generate module.
//!
//! Tests for untested functions:
//! - build_private_key_plaintext (tested indirectly via keygen_test)
//! - save_and_activate (tested via public save_key_pair_atomic + set_active_kid)
//! - build_public_key with github_account

use crate::crypto::kem::{
    generate_keypair, KemKeyKind, KemSecretKey, X25519SecretKey, XWingSecretKey,
};
use crate::crypto::sign::SigKeyKind;
use crate::feature::key::generate::KeyGenerationOptions;
use crate::feature::key::material::{
    build_identity_keys, build_private_key_plaintext, generate_keypairs, KeypairMaterial,
};
use crate::feature::key::public_key_document::{build_public_key, PublicKeyDocumentParams};
use crate::feature::key::ssh_binding::SshBindingContext;
use crate::format::codec::base64_public::decode_base64url_nopad;
use crate::format::kid::derive_public_key_kid;
use crate::format::sig_key::decode_sig_public_key;
use crate::io::keystore::access::KeystoreAccess;
use crate::io::keystore::signer::load_signer_public_key;
use crate::io::ssh::backend::SignatureBackend;
use crate::io::ssh::protocol::constants::ATTESTATION_METHOD_SSH_SIGN;
use crate::io::ssh::protocol::types::Ed25519RawSignature;
use crate::model::identity::MemberHandle;
use crate::model::private_key::JwkSigPrivateKey;
use crate::model::private_key::{JwkKemPrivateKey, JwkOkpPrivateKey};
use crate::model::public_key::JwkSigPublicKey;
use crate::model::public_key::{
    Attestation, BindingClaims, GithubAccount, IdentityKeys, JwkKemPublicKey, JwkOkpPublicKey,
};
use crate::model::ssh::SshDeterminismStatus;
use crate::model::wire::jwk::{
    ALGORITHM_MLKEM768_X25519, CURVE_ED25519, CURVE_X25519, KEY_TYPE_AKP, KEY_TYPE_OKP,
};
use crate::test_support::storage::keystore::active::load_active_kid;
use crate::test_support::storage::keystore::storage::{list_kids, save_key_pair_atomic};
use crate::test_utils::keygen_helpers::build_ed25519_signing_key;
use crate::test_utils::ALICE_MEMBER_HANDLE;
use crate::test_utils::{keygen_test, setup_test_keystore_from_fixtures};
use tempfile::TempDir;
use zeroize::ZeroizeOnDrop;

fn okp_private(key: &JwkKemPrivateKey) -> &JwkOkpPrivateKey {
    match key {
        JwkKemPrivateKey::Okp(okp) => okp,
        JwkKemPrivateKey::Akp(_) => panic!("expected an OKP KEM key"),
    }
}

fn okp_sig_private(key: &JwkSigPrivateKey) -> &JwkOkpPrivateKey {
    match key {
        JwkSigPrivateKey::Okp(okp) => okp,
        JwkSigPrivateKey::Akp(_) => panic!("expected an OKP signing key"),
    }
}

fn okp_sig_public(key: &JwkSigPublicKey) -> &JwkOkpPublicKey {
    match key {
        JwkSigPublicKey::Okp(okp) => okp,
        JwkSigPublicKey::Akp(_) => panic!("expected an OKP signing key"),
    }
}

fn okp_public(key: &JwkKemPublicKey) -> &JwkOkpPublicKey {
    match key {
        JwkKemPublicKey::Okp(okp) => okp,
        JwkKemPublicKey::Akp(_) => panic!("expected an OKP KEM key"),
    }
}

// ============================================================================
// build_private_key_plaintext tests (indirect via keygen_test)
// ============================================================================

#[test]
fn test_build_private_key_plaintext_fields() {
    let ssh_temp = tempfile::TempDir::new().unwrap();
    let (ssh_priv, _ssh_pub_path, ssh_pub_content) =
        crate::test_utils::generate_temp_ssh_keypair_in_dir(&ssh_temp);
    let (plaintext, _public_key) =
        keygen_test(ALICE_MEMBER_HANDLE, &ssh_priv, &ssh_pub_content).unwrap();

    // Verify KEM key fields
    let kem = okp_private(&plaintext.keys.kem);
    assert_eq!(kem.kty, KEY_TYPE_OKP);
    assert_eq!(kem.crv, CURVE_X25519);
    assert!(!kem.x.is_empty(), "kem.x must be non-empty");
    assert!(!kem.d.is_empty(), "kem.d must be non-empty");

    // Verify signing key fields
    let sig = okp_sig_private(&plaintext.keys.sig);
    assert_eq!(sig.kty, "OKP");
    assert_eq!(sig.crv, CURVE_ED25519);
    assert!(!sig.x.is_empty(), "sig.x must be non-empty");
    assert!(!sig.d.is_empty(), "sig.d must be non-empty");
}

#[test]
fn test_build_private_key_plaintext_base64url_encoded() {
    let ssh_temp = tempfile::TempDir::new().unwrap();
    let (ssh_priv, _ssh_pub_path, ssh_pub_content) =
        crate::test_utils::generate_temp_ssh_keypair_in_dir(&ssh_temp);
    let (plaintext, _public_key) =
        keygen_test(ALICE_MEMBER_HANDLE, &ssh_priv, &ssh_pub_content).unwrap();

    // All x and d fields must be valid base64url
    let kem = okp_private(&plaintext.keys.kem);
    let kem_x = decode_base64url_nopad(&kem.x, "kem.x");
    assert!(kem_x.is_ok(), "kem.x must be valid base64url");
    assert_eq!(kem_x.unwrap().len(), 32, "X25519 public key is 32 bytes");

    let kem_d = decode_base64url_nopad(&kem.d, "kem.d");
    assert!(kem_d.is_ok(), "kem.d must be valid base64url");
    assert_eq!(kem_d.unwrap().len(), 32, "X25519 secret key is 32 bytes");

    let sig = okp_sig_private(&plaintext.keys.sig);
    let sig_x = decode_base64url_nopad(&sig.x, "sig.x");
    assert!(sig_x.is_ok(), "sig.x must be valid base64url");
    assert_eq!(sig_x.unwrap().len(), 32, "Ed25519 public key is 32 bytes");

    let sig_d = decode_base64url_nopad(&sig.d, "sig.d");
    assert!(sig_d.is_ok(), "sig.d must be valid base64url");
    assert_eq!(sig_d.unwrap().len(), 32, "Ed25519 secret key is 32 bytes");
}

#[test]
fn test_build_private_key_plaintext_key_consistency() {
    let ssh_temp = tempfile::TempDir::new().unwrap();
    let (ssh_priv, _ssh_pub_path, ssh_pub_content) =
        crate::test_utils::generate_temp_ssh_keypair_in_dir(&ssh_temp);
    let (plaintext, public_key) =
        keygen_test(ALICE_MEMBER_HANDLE, &ssh_priv, &ssh_pub_content).unwrap();

    // The public key's x field in kem should match the private key's x field in kem
    assert_eq!(
        okp_private(&plaintext.keys.kem).x,
        okp_public(&public_key.protected.keys.kem).x,
        "KEM public key in private and public key documents must match"
    );

    // The public key's x field in sig should match the private key's x field in sig
    assert_eq!(
        okp_sig_private(&plaintext.keys.sig).x,
        okp_sig_public(&public_key.protected.keys.sig).x,
        "Signing public key in private and public key documents must match"
    );
}

// ============================================================================
// build_public_key with/without github_account
// ============================================================================

fn build_protected_without_kid_value(
    public_key: &crate::model::public_key::PublicKey,
) -> serde_json::Value {
    let mut value = serde_json::to_value(&public_key.protected).unwrap();
    value
        .as_object_mut()
        .expect("public key protected must be a JSON object")
        .remove("kid");
    value
}

fn generate_test_key_statement() -> (IdentityKeys, Attestation, KeypairMaterial) {
    let keypairs =
        generate_keypairs(KemKeyKind::X25519, crate::crypto::sign::SigKeyKind::Ed25519).unwrap();
    let keys = build_identity_keys(&keypairs.kem_pk, &keypairs.sig_pk).unwrap();
    let attestation = Attestation {
        method: ATTESTATION_METHOD_SSH_SIGN.to_string(),
        pub_: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE".to_string(),
        sig: "dummy".to_string(),
    };
    (keys, attestation, keypairs)
}

#[test]
fn test_build_public_key_with_github_account() {
    let (keys, attestation, keypairs) = generate_test_key_statement();

    let github_account = GithubAccount {
        id: 12345,
        login: "testuser".to_string(),
    };
    let binding_claims = Some(BindingClaims {
        github_account: Some(github_account),
    });

    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle: ALICE_MEMBER_HANDLE,
        keys,
        binding_claims,
        attestation,
        created_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        sig_sk: &keypairs.sig_sk,
    })
    .unwrap();

    let binding = public_key.protected.binding_claims.as_ref();
    assert!(binding.is_some(), "binding_claims must be present");

    let github = binding.unwrap().github_account.as_ref();
    assert!(github.is_some(), "github_account must be present");
    assert_eq!(github.unwrap().id, 12345);
    assert_eq!(github.unwrap().login, "testuser");
    assert_eq!(
        public_key.protected.kid,
        derive_public_key_kid(&build_protected_without_kid_value(&public_key)).unwrap()
    );
}

#[test]
fn test_build_public_key_without_github_account() {
    let (keys, attestation, keypairs) = generate_test_key_statement();

    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle: ALICE_MEMBER_HANDLE,
        keys,
        binding_claims: None,
        attestation,
        created_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        sig_sk: &keypairs.sig_sk,
    })
    .unwrap();

    assert!(
        public_key.protected.binding_claims.is_none(),
        "binding_claims must be None when no github_account"
    );
    assert_eq!(
        public_key.protected.kid,
        derive_public_key_kid(&build_protected_without_kid_value(&public_key)).unwrap()
    );
}

#[test]
fn test_build_public_key_self_signature_valid_base64url() {
    let (keys, attestation, keypairs) = generate_test_key_statement();

    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle: ALICE_MEMBER_HANDLE,
        keys,
        binding_claims: None,
        attestation,
        created_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        sig_sk: &keypairs.sig_sk,
    })
    .unwrap();

    assert!(
        !public_key.signature.is_empty(),
        "signature must be non-empty"
    );

    // Signature should be valid base64url
    let decoded = decode_base64url_nopad(&public_key.signature, "signature");
    assert!(decoded.is_ok(), "signature must be valid base64url");

    // Ed25519 signature is 64 bytes
    assert_eq!(decoded.unwrap().len(), 64, "Ed25519 signature is 64 bytes");
}

#[test]
fn test_build_public_key_changes_kid_when_github_account_changes() {
    let (keys_with_claim, attestation_with_claim, keypairs_with_claim) =
        generate_test_key_statement();
    let with_claim = build_public_key(&PublicKeyDocumentParams {
        member_handle: ALICE_MEMBER_HANDLE,
        keys: keys_with_claim,
        binding_claims: Some(BindingClaims {
            github_account: Some(GithubAccount {
                id: 12345,
                login: "testuser".to_string(),
            }),
        }),
        attestation: attestation_with_claim,
        created_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        sig_sk: &keypairs_with_claim.sig_sk,
    })
    .unwrap();
    let (keys_without_claim, attestation_without_claim, keypairs_without_claim) =
        generate_test_key_statement();
    let without_claim = build_public_key(&PublicKeyDocumentParams {
        member_handle: ALICE_MEMBER_HANDLE,
        keys: keys_without_claim,
        binding_claims: None,
        attestation: attestation_without_claim,
        created_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        sig_sk: &keypairs_without_claim.sig_sk,
    })
    .unwrap();

    assert_ne!(with_claim.protected.kid, without_claim.protected.kid);
}

#[test]
fn test_derive_key_from_ssh_preserves_ssh_backend_errors() {
    struct FailingBackend;

    impl SignatureBackend for FailingBackend {
        fn sign_sshsig(
            &self,
            _namespace: &str,
            _ssh_pubkey: &str,
            _challenge_bytes: &[u8],
        ) -> kapsaro_core::Result<Ed25519RawSignature> {
            Err(kapsaro_core::Error::build_ssh_error(
                "ssh-keygen -Y sign failed: synthetic backend failure".to_string(),
            ))
        }
    }

    let result = crate::feature::key::protection::key_derivation::derive_key_from_ssh(
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &crate::crypto::types::primitives::HkdfSalt::new([7u8; 32]),
        &FailingBackend,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@example.com",
    );

    let error = match result {
        Ok(_) => panic!("ssh backend errors must propagate"),
        Err(error) => error,
    };
    let error_message = error.to_string();
    assert!(
        error_message.contains("synthetic backend failure"),
        "original SSH error should be preserved: {}",
        error_message
    );
    assert!(
        !error_message.contains("W_SSH_NONDETERMINISTIC"),
        "backend failures must not be reclassified as non-deterministic: {}",
        error_message
    );
}

#[test]
fn test_derive_key_from_ssh_maps_non_deterministic_error() {
    use std::cell::Cell;

    struct NonDeterministicBackend {
        counter: Cell<u8>,
    }

    impl SignatureBackend for NonDeterministicBackend {
        fn sign_sshsig(
            &self,
            _namespace: &str,
            _ssh_pubkey: &str,
            _challenge_bytes: &[u8],
        ) -> kapsaro_core::Result<Ed25519RawSignature> {
            let mut bytes = [0u8; 64];
            bytes[0] = self.counter.get();
            self.counter.set(bytes[0] + 1);
            Ok(Ed25519RawSignature::new(bytes))
        }
    }

    let result = crate::feature::key::protection::key_derivation::derive_key_from_ssh(
        "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD",
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        &crate::crypto::types::primitives::HkdfSalt::new([9u8; 32]),
        &NonDeterministicBackend {
            counter: Cell::new(0),
        },
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@example.com",
    );

    let error = match result {
        Ok(_) => panic!("non-deterministic signatures must fail"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("W_SSH_NONDETERMINISTIC"),
        "non-deterministic failures should map to warning code: {}",
        error
    );
}

// ============================================================================
// save_and_activate tests (via public functions)
// ============================================================================

#[test]
fn test_save_and_activate_activates() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");
    let ssh_pub_content = std::fs::read_to_string(temp_dir.path().join(".ssh/test_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();
    let ssh_priv = temp_dir.path().join(".ssh/test_ed25519");

    // Generate a new key pair
    let (plaintext, public_key) =
        keygen_test(ALICE_MEMBER_HANDLE, &ssh_priv, &ssh_pub_content).unwrap();
    let new_kid = &public_key.protected.kid;
    let private_key = crate::test_utils::build_test_private_key(
        &plaintext,
        ALICE_MEMBER_HANDLE,
        new_kid,
        &ssh_priv,
        &ssh_pub_content,
    )
    .unwrap();

    // Simulate save_and_activate with no_activate=false
    save_key_pair_atomic(
        &keystore_root,
        ALICE_MEMBER_HANDLE,
        new_kid,
        &private_key,
        &public_key,
    )
    .unwrap();
    // no_activate=false means we DO activate
    crate::test_support::storage::keystore::active::set_active_kid(
        ALICE_MEMBER_HANDLE,
        new_kid,
        &keystore_root,
    )
    .unwrap();

    let active = load_active_kid(ALICE_MEMBER_HANDLE, &keystore_root).unwrap();
    assert_eq!(
        active.as_deref(),
        Some(new_kid.as_str()),
        "Key should be active after save_and_activate with no_activate=false"
    );
}

#[test]
fn test_save_and_activate_no_activate() {
    let temp_dir = crate::test_utils::local_state_temp_dir();
    let keystore_root = temp_dir.path().join("keys");
    crate::test_utils::ensure_local_state_dir(&keystore_root);

    let (ssh_priv, _ssh_pub_path, ssh_pub_content) =
        crate::test_utils::generate_temp_ssh_keypair_in_dir(&temp_dir);

    // Generate a new key pair
    let (plaintext, public_key) =
        keygen_test(ALICE_MEMBER_HANDLE, &ssh_priv, &ssh_pub_content).unwrap();
    let new_kid = &public_key.protected.kid;
    let private_key = crate::test_utils::build_test_private_key(
        &plaintext,
        ALICE_MEMBER_HANDLE,
        new_kid,
        &ssh_priv,
        &ssh_pub_content,
    )
    .unwrap();

    // Simulate save_and_activate with no_activate=true
    // Only save, do NOT set active
    save_key_pair_atomic(
        &keystore_root,
        ALICE_MEMBER_HANDLE,
        new_kid,
        &private_key,
        &public_key,
    )
    .unwrap();

    // Key files should exist
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    assert!(kids.contains(&new_kid.to_string()), "Key should be saved");

    // But no active kid should be set
    let active = load_active_kid(ALICE_MEMBER_HANDLE, &keystore_root).unwrap();
    assert!(
        active.is_none(),
        "No key should be active after save_and_activate with no_activate=true"
    );
}

// ============================================================================
// Tests merged from services_keys_test.rs
// ============================================================================

#[test]
fn test_generate_keypairs() {
    let keypairs =
        generate_keypairs(KemKeyKind::X25519, crate::crypto::sign::SigKeyKind::Ed25519).unwrap();
    assert_eq!(keypairs.kem_pk.kind(), KemKeyKind::X25519);
    assert_eq!(keypairs.kem_pk.as_slice().len(), 32);
    assert_eq!(keypairs.sig_pk.as_slice().len(), 32);
}

#[test]
fn test_generate_keypairs_composite_signing_key() {
    let keypairs = generate_keypairs(KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519).unwrap();
    assert_eq!(keypairs.sig_pk.kind(), SigKeyKind::MlDsa65Ed25519);
    assert_eq!(keypairs.sig_pk.as_slice().len(), 1984);
    assert_eq!(keypairs.sig_seed.as_bytes().len(), 64);
    assert_eq!(keypairs.sig_sk.public_key(), &keypairs.sig_pk);
}

#[test]
fn test_generate_keypairs_xwing() {
    let keypairs =
        generate_keypairs(KemKeyKind::XWing, crate::crypto::sign::SigKeyKind::Ed25519).unwrap();
    assert_eq!(keypairs.kem_sk.kind(), KemKeyKind::XWing);
    assert_eq!(keypairs.kem_pk.kind(), KemKeyKind::XWing);
    assert_eq!(keypairs.kem_pk.as_slice().len(), 1216);
}

#[test]
fn test_generated_key_material_zeroize_on_drop_contract() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    assert_zeroize_on_drop::<X25519SecretKey>();
    assert_zeroize_on_drop::<XWingSecretKey>();
    assert_zeroize_on_drop::<KemSecretKey>();
    assert_zeroize_on_drop::<KeypairMaterial>();
}

#[test]
fn test_build_identity_keys() {
    let (_, kem_pk) = generate_keypair(KemKeyKind::X25519).unwrap();
    let sig_sk = build_ed25519_signing_key([2u8; 32]);

    let identity_keys = build_identity_keys(&kem_pk, sig_sk.public_key()).unwrap();

    assert_eq!(okp_public(&identity_keys.kem).crv, CURVE_X25519);
    assert_eq!(identity_keys.sig.scheme_name(), CURVE_ED25519);
    assert_eq!(
        decode_sig_public_key(&identity_keys.sig).unwrap(),
        *sig_sk.public_key()
    );
}

#[test]
fn test_build_identity_keys_xwing() {
    let (_, kem_pk) = generate_keypair(KemKeyKind::XWing).unwrap();
    let sig_sk = build_ed25519_signing_key([2u8; 32]);

    let identity_keys = build_identity_keys(&kem_pk, sig_sk.public_key()).unwrap();

    let JwkKemPublicKey::Akp(akp) = &identity_keys.kem else {
        panic!("expected an AKP KEM key");
    };
    assert_eq!(akp.kty, KEY_TYPE_AKP);
    assert_eq!(akp.alg, ALGORITHM_MLKEM768_X25519);
    assert_eq!(akp.pub_.len(), 1622);
}

#[test]
fn test_build_private_key_plaintext_xwing_matches_public_key() {
    let keypairs =
        generate_keypairs(KemKeyKind::XWing, crate::crypto::sign::SigKeyKind::Ed25519).unwrap();

    let plaintext =
        build_private_key_plaintext(&keypairs.kem_sk, &keypairs.sig_seed, &keypairs.sig_pk)
            .unwrap();
    let keys = build_identity_keys(&keypairs.kem_pk, &keypairs.sig_pk).unwrap();

    let (JwkKemPrivateKey::Akp(private), JwkKemPublicKey::Akp(public)) =
        (&plaintext.keys.kem, &keys.kem)
    else {
        panic!("expected AKP KEM keys");
    };
    assert_eq!(private.pub_, public.pub_);
    assert_eq!(private.priv_.len(), 43);
}

#[test]
fn test_kid_derivation_follows_the_akp_kem_key() {
    let keypairs =
        generate_keypairs(KemKeyKind::XWing, crate::crypto::sign::SigKeyKind::Ed25519).unwrap();
    let attestation = Attestation {
        method: ATTESTATION_METHOD_SSH_SIGN.to_string(),
        pub_: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE".to_string(),
        sig: "dummy".to_string(),
    };
    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle: ALICE_MEMBER_HANDLE,
        keys: build_identity_keys(&keypairs.kem_pk, &keypairs.sig_pk).unwrap(),
        binding_claims: None,
        attestation,
        created_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        sig_sk: &keypairs.sig_sk,
    })
    .unwrap();

    let value = build_protected_without_kid_value(&public_key);
    assert_eq!(value["keys"]["kem"]["kty"], "AKP");
    assert_eq!(value["keys"]["kem"]["alg"], "MLKEM768-X25519");
    assert_eq!(
        public_key.protected.kid,
        derive_public_key_kid(&value).unwrap()
    );
}

#[test]
fn test_build_public_key() {
    let (_temp_dir, keypairs) = {
        let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
        let keypairs =
            generate_keypairs(KemKeyKind::X25519, crate::crypto::sign::SigKeyKind::Ed25519)
                .unwrap();
        (temp_dir, keypairs)
    };
    let keys = build_identity_keys(&keypairs.kem_pk, &keypairs.sig_pk).unwrap();
    let attestation = Attestation {
        method: ATTESTATION_METHOD_SSH_SIGN.to_string(),
        pub_: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE".to_string(),
        sig: "dummy".to_string(),
    };

    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle: ALICE_MEMBER_HANDLE,
        keys,
        binding_claims: None,
        attestation,
        created_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        sig_sk: &keypairs.sig_sk,
    })
    .unwrap();

    assert_eq!(public_key.protected.subject_handle, ALICE_MEMBER_HANDLE);
    assert_eq!(
        public_key.protected.kid,
        derive_public_key_kid(&build_protected_without_kid_value(&public_key)).unwrap()
    );
    assert!(!public_key.signature.is_empty());
}

#[test]
fn test_load_signer_public_key() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");
    let keystore_access = KeystoreAccess::open(keystore_root).unwrap();
    let member_handle = MemberHandle::try_from(ALICE_MEMBER_HANDLE).unwrap();
    let kid = keystore_access.resolve_kid(&member_handle, None).unwrap();
    let pub_key_source =
        crate::io::keystore::public_key_source::KeystorePublicKeySource::new(keystore_access);

    let result = load_signer_public_key(&pub_key_source, &member_handle, &kid).unwrap();

    assert_eq!(result.protected.subject_handle, ALICE_MEMBER_HANDLE);
    assert_eq!(result.protected.kid, kid.as_str());
}

#[test]
fn test_generate_key_rejects_skipped_determinism() {
    let ssh_temp = TempDir::new().unwrap();
    let (ssh_priv, _ssh_pub_path, ssh_pub_content) =
        crate::test_utils::generate_temp_ssh_keypair_in_dir(&ssh_temp);

    let ssh_keygen =
        crate::io::ssh::external::keygen::DefaultSshKeygen::new("ssh-keygen".to_string(), None);
    let descriptor =
        crate::io::ssh::protocol::key_descriptor::SshKeyDescriptor::from_path(ssh_priv);
    let backend: Box<dyn SignatureBackend> =
        Box::new(crate::io::ssh::backend::ssh_keygen::SshKeygenBackend::new(
            Box::new(ssh_keygen),
            descriptor,
        ));
    let fingerprint =
        crate::io::ssh::protocol::fingerprint::build_sha256_fingerprint(ssh_pub_content.trim())
            .unwrap();

    let ssh_binding = SshBindingContext {
        public_key: ssh_pub_content.trim().to_string(),
        fingerprint,
        backend,
        determinism: SshDeterminismStatus::Skipped,
    };

    let now = time::OffsetDateTime::now_utc();
    let created_at = crate::support::time::format_timestamp_rfc3339(now).unwrap();
    let expires_at =
        crate::support::time::format_timestamp_rfc3339(now + time::Duration::days(365)).unwrap();

    let result = crate::feature::key::generate::generate_key(KeyGenerationOptions {
        member_handle: ALICE_MEMBER_HANDLE.to_string(),
        created_at,
        expires_at,
        github_account: None,
        kem_kind: KemKeyKind::XWing,
        sig_kind: SigKeyKind::Ed25519,
        ssh_binding,
    });

    let err_msg = match result {
        Ok(_) => panic!("generate_key must reject Skipped determinism"),
        Err(e) => e.to_string(),
    };
    assert!(
        err_msg.contains("determinism check was not performed"),
        "Error should mention missing determinism check, got: {}",
        err_msg
    );
}
