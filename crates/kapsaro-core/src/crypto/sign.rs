// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Kind-aware signature facade.
//!
//! Dispatches key derivation, signing, and verification over the supported
//! signature schemes; each scheme's raw-byte operations live in a submodule.

pub(crate) mod composite;
pub(crate) mod ed25519;

use crate::crypto::build_crypto_operation_error;
use crate::crypto::rng::generate_secret_array;
use crate::model::wire::jwk;
use crate::Result;
use composite::{derive_composite_key, sign_composite, verify_composite, CompositeSigningKey};
use ed25519::{sign_ed25519_bytes, verify_ed25519_bytes};
use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Size in bytes of an Ed25519 seed.
pub const ED25519_SEED_SIZE: usize = 32;
/// Size in bytes of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_SIZE: usize = 32;
/// Size in bytes of an Ed25519 signature.
pub const ED25519_SIGNATURE_SIZE: usize = 64;
/// Size in bytes of an ML-DSA-65 seed.
pub const MLDSA65_SEED_SIZE: usize = 32;
/// Size in bytes of an ML-DSA-65 public key.
pub const MLDSA65_PUBLIC_KEY_SIZE: usize = 1952;
/// Size in bytes of an ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_SIZE: usize = 3309;
/// Size in bytes of a composite seed: the ML-DSA-65 seed then the Ed25519 seed.
pub const COMPOSITE_SEED_SIZE: usize = MLDSA65_SEED_SIZE + ED25519_SEED_SIZE;
/// Size in bytes of a composite public key: the ML-DSA-65 key then the Ed25519 key.
pub const COMPOSITE_PUBLIC_KEY_SIZE: usize = MLDSA65_PUBLIC_KEY_SIZE + ED25519_PUBLIC_KEY_SIZE;
/// Size in bytes of a composite signature: the ML-DSA-65 part then the Ed25519 part.
pub const COMPOSITE_SIGNATURE_SIZE: usize = MLDSA65_SIGNATURE_SIZE + ED25519_SIGNATURE_SIZE;

/// Signature scheme selector for key generation and derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigKeyKind {
    MlDsa65Ed25519,
    Ed25519,
}

impl SigKeyKind {
    /// The scheme name shown to users and used in key documents.
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::MlDsa65Ed25519 => jwk::ALGORITHM_MLDSA65_ED25519_SHA512,
            Self::Ed25519 => jwk::CURVE_ED25519,
        }
    }
}

/// Private seed of a signing key (secret).
#[derive(ZeroizeOnDrop)]
pub enum SigningKeySeed {
    Ed25519(Zeroizing<[u8; ED25519_SEED_SIZE]>),
    MlDsa65Ed25519(Zeroizing<[u8; COMPOSITE_SEED_SIZE]>),
}

impl SigningKeySeed {
    pub fn kind(&self) -> SigKeyKind {
        match self {
            Self::Ed25519(_) => SigKeyKind::Ed25519,
            Self::MlDsa65Ed25519(_) => SigKeyKind::MlDsa65Ed25519,
        }
    }

    pub fn from_ed25519_zeroizing(bytes: Zeroizing<[u8; ED25519_SEED_SIZE]>) -> Self {
        Self::Ed25519(bytes)
    }

    pub fn from_composite_zeroizing(bytes: Zeroizing<[u8; COMPOSITE_SEED_SIZE]>) -> Self {
        Self::MlDsa65Ed25519(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(bytes) => bytes.as_slice(),
            Self::MlDsa65Ed25519(bytes) => bytes.as_slice(),
        }
    }
}

impl fmt::Debug for SigningKeySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeySeed")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

/// Public signature key as encoded bytes; parsing happens at verification.
#[derive(Clone)]
pub enum SigPublicKey {
    Ed25519([u8; ED25519_PUBLIC_KEY_SIZE]),
    MlDsa65Ed25519(Box<[u8; COMPOSITE_PUBLIC_KEY_SIZE]>),
}

impl SigPublicKey {
    pub fn kind(&self) -> SigKeyKind {
        match self {
            Self::Ed25519(_) => SigKeyKind::Ed25519,
            Self::MlDsa65Ed25519(_) => SigKeyKind::MlDsa65Ed25519,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Ed25519(bytes) => bytes.as_slice(),
            Self::MlDsa65Ed25519(bytes) => bytes.as_slice(),
        }
    }

    /// Create a public key of the given kind from exactly its encoded length.
    pub fn from_slice(kind: SigKeyKind, bytes: &[u8]) -> Result<Self> {
        let invalid_length =
            |_| build_crypto_operation_error("Invalid signature public key length");
        match kind {
            SigKeyKind::Ed25519 => Ok(Self::Ed25519(bytes.try_into().map_err(invalid_length)?)),
            SigKeyKind::MlDsa65Ed25519 => {
                let array: &[u8; COMPOSITE_PUBLIC_KEY_SIZE] =
                    bytes.try_into().map_err(invalid_length)?;
                Ok(Self::MlDsa65Ed25519(Box::new(*array)))
            }
        }
    }

    /// Reject a key whose components cannot be parsed as public keys or are weak.
    ///
    /// `from_slice` checks lengths only; this parses the Ed25519 point, which is
    /// the only component with an invalid encoding (any 1952 bytes decode as an
    /// ML-DSA-65 key), and rejects a small-order Ed25519 point so that such a key
    /// is refused when it is decoded rather than at the first verification.
    pub fn validate_encoding(&self) -> Result<()> {
        let ed25519_bytes: &[u8; ED25519_PUBLIC_KEY_SIZE] = match self {
            Self::Ed25519(bytes) => bytes,
            Self::MlDsa65Ed25519(bytes) => bytes[MLDSA65_PUBLIC_KEY_SIZE..]
                .try_into()
                .map_err(|_| build_crypto_operation_error("Invalid signature public key length"))?,
        };
        let invalid_key = || build_crypto_operation_error("Invalid Ed25519 public key");
        let verifying_key =
            Ed25519VerifyingKey::from_bytes(ed25519_bytes).map_err(|_| invalid_key())?;
        if verifying_key.is_weak() {
            return Err(invalid_key());
        }
        Ok(())
    }

    /// Compare kind in the open and key bytes in constant time.
    pub fn ct_matches(&self, other: &Self) -> bool {
        self.kind() == other.kind() && bool::from(self.as_slice().ct_eq(other.as_slice()))
    }
}

impl PartialEq for SigPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_matches(other)
    }
}

impl Eq for SigPublicKey {}

impl fmt::Debug for SigPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigPublicKey")
            .field("kind", &self.kind())
            .field("len", &self.as_slice().len())
            .finish()
    }
}

/// Encoded signature of either supported scheme.
#[derive(Clone, PartialEq, Eq)]
pub enum SignatureBytes {
    Ed25519([u8; ED25519_SIGNATURE_SIZE]),
    MlDsa65Ed25519(Box<[u8; COMPOSITE_SIGNATURE_SIZE]>),
}

impl SignatureBytes {
    pub fn kind(&self) -> SigKeyKind {
        match self {
            Self::Ed25519(_) => SigKeyKind::Ed25519,
            Self::MlDsa65Ed25519(_) => SigKeyKind::MlDsa65Ed25519,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Ed25519(bytes) => bytes.as_slice(),
            Self::MlDsa65Ed25519(bytes) => bytes.as_slice(),
        }
    }

    /// Create a signature of the given kind from exactly its encoded length.
    pub fn from_slice(kind: SigKeyKind, bytes: &[u8]) -> Result<Self> {
        let invalid_length = |_| build_crypto_operation_error("Invalid signature length");
        match kind {
            SigKeyKind::Ed25519 => Ok(Self::Ed25519(bytes.try_into().map_err(invalid_length)?)),
            SigKeyKind::MlDsa65Ed25519 => {
                let array: &[u8; COMPOSITE_SIGNATURE_SIZE] =
                    bytes.try_into().map_err(invalid_length)?;
                Ok(Self::MlDsa65Ed25519(Box::new(*array)))
            }
        }
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignatureBytes")
            .field("kind", &self.kind())
            .field("len", &self.as_slice().len())
            .finish()
    }
}

enum SigningKeyMaterial {
    Ed25519(Ed25519SigningKey),
    MlDsa65Ed25519(CompositeSigningKey),
}

/// Signing key of either supported scheme (secret).
pub struct SigningKey {
    material: SigningKeyMaterial,
    public_key: SigPublicKey,
}

// Each variant's key type zeroizes its own memory on drop.
impl ZeroizeOnDrop for SigningKey {}

impl SigningKey {
    pub fn kind(&self) -> SigKeyKind {
        self.public_key.kind()
    }

    pub fn public_key(&self) -> &SigPublicKey {
        &self.public_key
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

/// Generate a fresh signing seed from OS randomness.
pub fn generate_signing_key_seed(kind: SigKeyKind) -> Result<SigningKeySeed> {
    match kind {
        SigKeyKind::Ed25519 => Ok(SigningKeySeed::Ed25519(generate_secret_array()?)),
        SigKeyKind::MlDsa65Ed25519 => Ok(SigningKeySeed::MlDsa65Ed25519(generate_secret_array()?)),
    }
}

/// Deterministically derive the signing key and its public key from a seed.
pub fn derive_signing_key(seed: &SigningKeySeed) -> Result<SigningKey> {
    match seed {
        SigningKeySeed::Ed25519(bytes) => {
            let key = Ed25519SigningKey::from_bytes(bytes);
            let public_key = SigPublicKey::Ed25519(key.verifying_key().to_bytes());
            Ok(SigningKey {
                material: SigningKeyMaterial::Ed25519(key),
                public_key,
            })
        }
        SigningKeySeed::MlDsa65Ed25519(bytes) => {
            let (key, public_key) = derive_composite_key(bytes)?;
            Ok(SigningKey {
                material: SigningKeyMaterial::MlDsa65Ed25519(key),
                public_key: SigPublicKey::MlDsa65Ed25519(public_key),
            })
        }
    }
}

/// Sign bytes with the scheme of the given key.
pub fn sign_detached_bytes(message: &[u8], key: &SigningKey) -> Result<SignatureBytes> {
    match &key.material {
        SigningKeyMaterial::Ed25519(signing_key) => Ok(SignatureBytes::Ed25519(
            sign_ed25519_bytes(message, signing_key)?,
        )),
        SigningKeyMaterial::MlDsa65Ed25519(signing_key) => Ok(SignatureBytes::MlDsa65Ed25519(
            sign_composite(signing_key, &[], message)?,
        )),
    }
}

/// Verify a signature; the key and signature must be of the same kind.
pub fn verify_detached_signature(
    message: &[u8],
    key: &SigPublicKey,
    signature: &SignatureBytes,
) -> Result<()> {
    match (key, signature) {
        (SigPublicKey::Ed25519(key_bytes), SignatureBytes::Ed25519(signature_bytes)) => {
            let verifying_key = Ed25519VerifyingKey::from_bytes(key_bytes)
                .map_err(|_| build_crypto_operation_error("Signature verification failed"))?;
            verify_ed25519_bytes(message, &verifying_key, signature_bytes)
        }
        (
            SigPublicKey::MlDsa65Ed25519(key_bytes),
            SignatureBytes::MlDsa65Ed25519(signature_bytes),
        ) => verify_composite(key_bytes, &[], message, signature_bytes),
        _ => Err(build_crypto_operation_error(
            "Signature kind does not match the public key kind",
        )),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/internal/crypto_sign_test.rs"]
mod crypto_sign_test;
