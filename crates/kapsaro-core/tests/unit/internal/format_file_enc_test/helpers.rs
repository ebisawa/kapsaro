// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::crypto::kem::{
    derive_public_key_from_secret, KemPublicKey, KemSecretKey, X25519PublicKey, X25519SecretKey,
};
use crate::crypto::sign::SigningKey;
use crate::feature::context::crypto::decode_kem_secret_key;
use crate::feature::decrypt::file::decrypt_file_payload;
use crate::feature::envelope::binding::build_file_wrap_info;
use crate::feature::envelope::key_possession::verify_file_key_possession;
use crate::feature::envelope::unwrap::unwrap_master_key;
use crate::feature::envelope::wrap_set::WrapSet;
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::model::file_enc::VerifiedFileEncDocument;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::private_key::{IdentityKeysPrivate, JwkOkpPrivateKey, PrivateKeyPlaintext};
use crate::model::public_key::{
    Attestation, IdentityKeys, JwkOkpPublicKey, PublicKey, PublicKeyProtected, VerifiedRecipientKey,
};
use crate::model::verification::{SignatureVerificationProof, VerifyingKeySource};
use crate::test_utils::keygen_helpers::build_ed25519_signing_key;
use crate::test_utils::keygen_helpers::{build_verified_private_key, build_verified_recipient_key};

pub(super) fn b64url(data: &[u8]) -> String {
    encode_base64url_nopad(data)
}

/// Decrypt a document that was wrapped to a seeded X25519 key.
///
/// No keystore holds these keys, so no crypto context can be built for them. The
/// wrap is located and opened here, and everything after the unwrap is the same
/// sequence the context-aware path runs.
pub(super) fn decrypt_file_document_for_test(
    file_enc_doc: &crate::model::file_enc::FileEncDocument,
    member_handle: &str,
    kid: &str,
    private_key: &PrivateKeyPlaintext,
    signer_kid: &str,
) -> zeroize::Zeroizing<Vec<u8>> {
    let proof = SignatureVerificationProof::new_with_signer_public_key(
        member_handle.to_string(),
        signer_kid.to_string(),
        file_enc_doc.signature.signer_pub.clone(),
        VerifyingKeySource::SignerPubEmbedded,
        Vec::new(),
    );
    let verified_doc = VerifiedFileEncDocument::new(file_enc_doc.clone(), proof);
    let decrypted_key = build_verified_private_key(private_key, member_handle, kid, "SHA256:test");
    let kem_secret_key = decode_kem_secret_key(&decrypted_key).unwrap();

    let protected = &verified_doc.document().protected;
    let wrap_set = WrapSet::parse(&protected.wrap, "Document").unwrap();
    let master_key = unwrap_master_key(
        wrap_set
            .find_by_kid_for_member(
                &Kid::new(kid).unwrap(),
                &MemberHandle::new(member_handle).unwrap(),
            )
            .unwrap(),
        &protected.sid,
        &kem_secret_key,
        build_file_wrap_info,
        "decrypt_file_document_for_test",
    )
    .unwrap();

    let possession = verify_file_key_possession(&verified_doc, master_key).unwrap();
    decrypt_file_payload(
        possession.document(),
        possession.content_key(),
        "decrypt_file_document_for_test",
    )
    .unwrap()
}

pub(super) fn generate_x25519_keypair(seed: [u8; 32]) -> (X25519SecretKey, X25519PublicKey) {
    let mut clamped = seed;
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;

    let secret = KemSecretKey::X25519(X25519SecretKey::from_bytes(clamped));
    let KemPublicKey::X25519(public) = derive_public_key_from_secret(&secret).unwrap() else {
        panic!("an X25519 secret key must derive an X25519 public key");
    };
    let KemSecretKey::X25519(secret) = secret else {
        unreachable!();
    };

    (secret, public)
}

pub(super) fn generate_ed25519_keypair(seed: [u8; 32]) -> SigningKey {
    build_ed25519_signing_key(seed)
}

pub(super) fn recipients_and_members(
    recipients_with_keys: &[(String, PublicKey)],
) -> (Vec<String>, Vec<VerifiedRecipientKey>) {
    let recipient_handles = recipients_with_keys
        .iter()
        .map(|(id, _)| id.clone())
        .collect();
    let members = recipients_with_keys
        .iter()
        .map(|(_, pk)| build_verified_recipient_key(pk.clone()))
        .collect();
    (recipient_handles, members)
}

pub(super) fn build_test_public_key(member_handle: &str, kid: &str, kem_pub: &str) -> PublicKey {
    PublicKey {
        protected: PublicKeyProtected {
            format: crate::model::wire::format::PUBLIC_KEY_V1.to_string(),
            subject_handle: member_handle.to_string(),
            kid: kid.to_string(),
            keys: IdentityKeys {
                kem: crate::model::public_key::JwkKemPublicKey::Okp(JwkOkpPublicKey {
                    kty: "OKP".to_string(),
                    crv: crate::model::wire::jwk::CURVE_X25519.to_string(),
                    x: kem_pub.to_string(),
                }),
                sig: crate::model::public_key::JwkSigPublicKey::Okp(JwkOkpPublicKey {
                    kty: "OKP".to_string(),
                    crv: crate::model::wire::jwk::CURVE_ED25519.to_string(),
                    x: "dummy_sig_pub".to_string(),
                }),
            },
            attestation: Attestation {
                method: crate::io::ssh::protocol::constants::ATTESTATION_METHOD_SSH_SIGN
                    .to_string(),
                pub_: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE".to_string(),
                sig: "dummy".to_string(),
            },
            binding_claims: None,
            expires_at: "2030-01-01T00:00:00Z".to_string(),
            created_at: Some("2025-01-01T00:00:00Z".to_string()),
        },
        signature: "dummy".to_string(),
    }
}

pub(super) fn build_test_private_key(
    sk: &X25519SecretKey,
    pk: &X25519PublicKey,
) -> PrivateKeyPlaintext {
    let sk_b64 = b64url(sk.as_bytes());
    let pk_b64 = b64url(pk.as_bytes());

    PrivateKeyPlaintext {
        keys: IdentityKeysPrivate {
            kem: crate::model::private_key::JwkKemPrivateKey::Okp(JwkOkpPrivateKey {
                kty: "OKP".to_string(),
                crv: crate::model::wire::jwk::CURVE_X25519.to_string(),
                x: pk_b64,
                d: sk_b64,
            }),
            sig: crate::model::private_key::JwkSigPrivateKey::Okp(JwkOkpPrivateKey {
                kty: "OKP".to_string(),
                crv: crate::model::wire::jwk::CURVE_ED25519.to_string(),
                x: "dummy_sig_pub".to_string(),
                d: "dummy_sig_priv".to_string(),
            }),
        },
    }
}
