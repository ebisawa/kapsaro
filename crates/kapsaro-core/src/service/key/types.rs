// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Result types returned by the key service operations.
//! Keeps caller-facing result data separate from reusable feature key generation data.

use crate::feature::key::generate::{KemKeyKind, SigKeyKind};
use crate::feature::key::portable_export::PortableExportOutput;
use crate::format::kem_key::detect_kem_public_key_kind;
use crate::format::sig_key::sig_public_key_kind;
use crate::model::public_key::{JwkKemPublicKey, JwkSigPublicKey, PublicKey};
use crate::model::ssh::SshDeterminismStatus;
use crate::support::secret::SecretString;
use crate::Result;

pub use crate::service::online::OnlineVerificationStatus;

/// Which algorithms a generated identity key pair uses for KEM and signing.
///
/// The two algorithms are chosen together so that a member never ends up with
/// a post-quantum key on one side and a traditional key on the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityKeyKind {
    /// X-Wing (MLKEM768-X25519) KEM key and ML-DSA-65 + Ed25519 composite signing key.
    Hybrid,
    /// X25519 KEM key and Ed25519 signing key.
    Traditional,
}

impl IdentityKeyKind {
    /// JWK identifier of the KEM key this kind generates.
    pub fn kem_algorithm(self) -> &'static str {
        self.kem_kind().wire_name()
    }

    /// JWK identifier of the signing key this kind generates.
    pub fn sig_algorithm(self) -> &'static str {
        self.sig_kind().wire_name()
    }

    pub(crate) fn kem_kind(self) -> KemKeyKind {
        match self {
            Self::Hybrid => KemKeyKind::XWing,
            Self::Traditional => KemKeyKind::X25519,
        }
    }

    pub(crate) fn sig_kind(self) -> SigKeyKind {
        match self {
            Self::Hybrid => SigKeyKind::MlDsa65Ed25519,
            Self::Traditional => SigKeyKind::Ed25519,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KeyGenerationResult {
    pub member_handle: String,
    pub kid: String,
    pub expires_at: String,
    pub activated: bool,
    pub key_kind: IdentityKeyKind,
    pub ssh_fingerprint: String,
    pub ssh_determinism: SshDeterminismStatus,
    pub github_verification: OnlineVerificationStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingKeyDocument {
    PublicJson,
}

impl MissingKeyDocument {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicJson => "public.json",
        }
    }
}

/// The KEM suite of a stored key, as its public key document names it.
///
/// Read off the JWK identifiers without decoding the key bytes, so a key whose
/// material is damaged is still named by the suite it states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemAlgorithm {
    /// X-Wing (MLKEM768-X25519), the post-quantum hybrid.
    XWing,
    /// X25519.
    X25519,
}

impl KemAlgorithm {
    /// JWK identifier of the suite: the AKP algorithm or the OKP curve.
    pub fn name(self) -> &'static str {
        self.kind().wire_name()
    }

    /// Whether the suite is the post-quantum hybrid.
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::XWing)
    }

    pub(crate) fn detect(jwk: &JwkKemPublicKey) -> Result<Self> {
        Ok(match detect_kem_public_key_kind(jwk)? {
            KemKeyKind::XWing => Self::XWing,
            KemKeyKind::X25519 => Self::X25519,
        })
    }

    fn kind(self) -> KemKeyKind {
        match self {
            Self::XWing => KemKeyKind::XWing,
            Self::X25519 => KemKeyKind::X25519,
        }
    }
}

/// The signature scheme of a stored key, as its public key document names it.
///
/// Read off the JWK identifiers without decoding the key bytes, like
/// [`KemAlgorithm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// ML-DSA-65 + Ed25519 composite, the post-quantum hybrid.
    MlDsa65Ed25519,
    /// Ed25519.
    Ed25519,
}

impl SignatureAlgorithm {
    /// JWK identifier of the scheme: the AKP algorithm or the OKP curve.
    pub fn name(self) -> &'static str {
        self.kind().wire_name()
    }

    /// Whether the scheme is the post-quantum hybrid.
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::MlDsa65Ed25519)
    }

    pub(crate) fn detect(jwk: &JwkSigPublicKey) -> Result<Self> {
        Ok(match sig_public_key_kind(jwk)? {
            SigKeyKind::MlDsa65Ed25519 => Self::MlDsa65Ed25519,
            SigKeyKind::Ed25519 => Self::Ed25519,
        })
    }

    fn kind(self) -> SigKeyKind {
        match self {
            Self::MlDsa65Ed25519 => SigKeyKind::MlDsa65Ed25519,
            Self::Ed25519 => SigKeyKind::Ed25519,
        }
    }
}

/// The KEM and signature algorithms a stored key pair uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyAlgorithms {
    pub kem: KemAlgorithm,
    pub sig: SignatureAlgorithm,
}

impl KeyAlgorithms {
    /// A key is post-quantum only when both its KEM and its signing key are hybrid.
    pub fn is_post_quantum(self) -> bool {
        self.kem.is_hybrid() && self.sig.is_hybrid()
    }
}

#[derive(Debug, Clone)]
pub enum KeyInfo {
    Complete {
        kid: String,
        member_handle: String,
        /// Absent when the stored public key omits the optional `created_at`.
        created_at: Option<String>,
        expires_at: String,
        active: bool,
        format: String,
        algorithms: KeyAlgorithms,
    },
    Incomplete {
        kid: String,
        member_handle: String,
        active: bool,
        missing_document: MissingKeyDocument,
    },
}

pub struct KeyListResult {
    pub entries: Vec<(String, Vec<KeyInfo>)>,
    pub total_keys: usize,
}

#[derive(Debug, Clone)]
pub struct KeyActivateResult {
    pub member_handle: String,
    pub kid: String,
    /// Key the stored local trust store signature names, when there is a store.
    /// A value other than `kid` means the store still depends on that key.
    pub trust_store_signer_kid: Option<String>,
    /// Why the stored local trust store could not be read, when it could not.
    pub trust_store_warning: Option<String>,
}

#[derive(Debug, Clone)]
pub struct KeyRemoveResult {
    pub member_handle: String,
    pub kid: String,
    pub was_active: bool,
    /// Key that took over the local trust store signature before the removal.
    pub resigned_trust_store_kid: Option<String>,
    /// What the removal cost the local trust store, when it cost anything.
    pub trust_store_warning: Option<String>,
}

pub struct KeyExportResult {
    pub member_handle: String,
    pub kid: String,
    pub public_key: PublicKey,
}

pub struct KeyExportPrivateResult {
    pub member_handle: String,
    pub kid: String,
    pub encoded_key: SecretString,
    pub password_warning: Option<String>,
}

impl From<PortableExportOutput> for KeyExportPrivateResult {
    fn from(output: PortableExportOutput) -> Self {
        Self {
            member_handle: output.member_handle,
            kid: output.kid,
            encoded_key: output.encoded_key,
            password_warning: output.password_warning,
        }
    }
}
