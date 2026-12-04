// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Minimal helpers for CLI internal unit tests.
//! These helpers avoid pulling the full integration-test fixture module into the library test target.

use kapsaro_core::api::inspect::{
    ArtifactSignatureMetadata, AttestationMetadata, IdentityKeysMetadata, JwkPublicKeyMetadata,
    KemPublicKeyMetadata, SigPublicKeyMetadata, SignerPublicKeyMetadata,
    SignerPublicKeyProtectedMetadata,
};
use kapsaro_core::test_support::domain::identity::MemberHandle;
// The integration binary imports the shared guard through its own facade.
#[allow(unused_imports)]
pub(crate) use kapsaro_test_support::guards::EnvGuard;

pub(crate) struct StdoutColorGuard {
    previous: bool,
}

impl StdoutColorGuard {
    pub(crate) fn new(enabled: bool) -> Self {
        let previous = console::colors_enabled();
        console::set_colors_enabled(enabled);
        Self { previous }
    }
}

impl Drop for StdoutColorGuard {
    fn drop(&mut self) {
        console::set_colors_enabled(self.previous);
    }
}

pub(crate) fn member_handle(value: impl Into<String>) -> MemberHandle {
    MemberHandle::try_from(value.into()).expect("test member_handle must be valid")
}

/// Signature metadata of an artifact signed with the composite or the Ed25519 algorithm.
pub(crate) fn build_signature_metadata(hybrid_signed: bool) -> ArtifactSignatureMetadata {
    let okp = || JwkPublicKeyMetadata {
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x: "AAAA".to_string(),
    };
    ArtifactSignatureMetadata {
        alg: if hybrid_signed {
            "mldsa65-ed25519-sha512"
        } else {
            "eddsa-ed25519"
        }
        .to_string(),
        hybrid_signed,
        kid: "KAD1AAAA1111BBBB2222CCCC3333DDDD".to_string(),
        mac: "hmac-sha256:AAAA".to_string(),
        mac_algorithm: "hmac-sha256".to_string(),
        signer_public_key: SignerPublicKeyMetadata {
            protected: SignerPublicKeyProtectedMetadata {
                format: "kapsaro:format:public-key@1".to_string(),
                subject_handle: "alice@example.com".to_string(),
                kid: "KAD1AAAA1111BBBB2222CCCC3333DDDD".to_string(),
                keys: IdentityKeysMetadata {
                    kem: KemPublicKeyMetadata::Okp(okp()),
                    sig: SigPublicKeyMetadata::Okp(okp()),
                },
                binding_claims: None,
                attestation: AttestationMetadata {
                    method: "ssh-sign".to_string(),
                    public_key: "ssh-ed25519 AAAA".to_string(),
                    signature: "AAAA".to_string(),
                },
                expires_at: "2027-01-14T00:00:00Z".to_string(),
                created_at: None,
            },
            signature: "AAAA".to_string(),
        },
        signer_handle: "alice@example.com".to_string(),
        attestation_method: "ssh-sign".to_string(),
        attestation_public_key: "ssh-ed25519 AAAA".to_string(),
        sig: "AAAA".to_string(),
    }
}
