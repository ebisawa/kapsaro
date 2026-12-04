// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! PrivateKey v7 model.
//!
//! SSH Ed25519 encrypted private key storage for kapsaro.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// PrivateKey v7 document (encrypted).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrivateKey {
    /// Protected header (used for AAD construction)
    pub protected: PrivateKeyProtected,

    /// Encrypted key material
    pub encrypted: PrivateKeyEncData,
}

/// Protected header (AAD source)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrivateKeyProtected {
    /// Format identifier: "kapsaro:format:private-key@1"
    pub format: String,

    /// Subject handle asserted by this key statement.
    pub subject_handle: String,

    /// Statement ID (canonical Crockford Base32, 32 characters)
    pub kid: String,

    /// Algorithm configuration
    pub alg: PrivateKeyAlgorithm,

    /// Creation timestamp (RFC 3339)
    pub created_at: String,

    /// Expiration timestamp (RFC 3339)
    pub expires_at: String,
}

/// Algorithm configuration (tagged by KDF method)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kdf")]
#[serde(deny_unknown_fields)]
pub enum PrivateKeyAlgorithm {
    /// SSH-signature-based key derivation
    #[serde(rename = "sshsig-ed25519-hkdf-sha256")]
    SshSig {
        fpr: String,
        ikm_salt: String,
        hkdf_salt: String,
        aead: String,
    },
    /// Argon2id password-based key derivation
    #[serde(rename = "argon2id-m64t3p4-hkdf-sha256")]
    Argon2id {
        ikm_salt: String,
        hkdf_salt: String,
        aead: String,
    },
}

impl PrivateKeyAlgorithm {
    /// IKM salt value.
    pub fn ikm_salt(&self) -> &str {
        match self {
            Self::SshSig { ikm_salt, .. } | Self::Argon2id { ikm_salt, .. } => ikm_salt,
        }
    }

    /// HKDF salt value.
    pub fn hkdf_salt(&self) -> &str {
        match self {
            Self::SshSig { hkdf_salt, .. } | Self::Argon2id { hkdf_salt, .. } => hkdf_salt,
        }
    }

    /// AEAD algorithm identifier (common to all variants)
    /// Only the `cli-test-support` test harness reads this back; crate code
    /// writes the identifier and validates it through the schema.
    #[cfg_attr(not(feature = "cli-test-support"), allow(dead_code))]
    pub fn aead(&self) -> &str {
        match self {
            Self::SshSig { aead, .. } | Self::Argon2id { aead, .. } => aead,
        }
    }
}

/// Encrypted key material
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrivateKeyEncData {
    /// Nonce (base64url, 24 bytes)
    pub nonce: String,

    /// Ciphertext (base64url)
    pub ct: String,
}

/// Plaintext key material (inside encrypted.ct).
#[derive(Serialize, Deserialize, PartialEq, Zeroize)]
#[zeroize(drop)]
#[serde(deny_unknown_fields)]
pub struct PrivateKeyPlaintext {
    /// Keys (KEM + Sig key pairs)
    pub keys: IdentityKeysPrivate,
}

/// Identity Keys Private (KEM + Sig with private components)
#[derive(Serialize, Deserialize, PartialEq, Zeroize)]
#[zeroize(drop)]
#[serde(deny_unknown_fields)]
pub struct IdentityKeysPrivate {
    /// KEM key pair (X25519 or X-Wing).
    pub kem: JwkKemPrivateKey,
    /// Sig key pair (Ed25519 or the ML-DSA-65 and Ed25519 composite).
    pub sig: JwkSigPrivateKey,
}

/// KEM private key in either supported JWK form.
///
/// The two forms have disjoint field sets and each rejects unknown fields, so
/// an object that mixes fields of both forms matches neither variant. Every
/// variant zeroizes its secret on drop.
#[derive(Debug, Serialize, Deserialize, PartialEq, Zeroize)]
#[serde(untagged)]
pub enum JwkKemPrivateKey {
    /// X25519 key pair (`kty = "OKP"`, `crv = "X25519"`).
    Okp(JwkOkpPrivateKey),
    /// X-Wing key pair (`kty = "AKP"`, `alg = "MLKEM768-X25519"`).
    Akp(JwkAkpPrivateKey),
}

/// Signing private key in either supported JWK form.
///
/// The two forms have disjoint field sets and each rejects unknown fields, so
/// an object that mixes fields of both forms matches neither variant. Every
/// variant zeroizes its secret on drop.
#[derive(Debug, Serialize, Deserialize, PartialEq, Zeroize)]
#[serde(untagged)]
pub enum JwkSigPrivateKey {
    /// Ed25519 key pair (`kty = "OKP"`, `crv = "Ed25519"`).
    Okp(JwkOkpPrivateKey),
    /// Composite key pair (`kty = "AKP"`, `alg = "MLDSA65-Ed25519-SHA512"`).
    Akp(JwkAkpPrivateKey),
}

/// JWK/AKP private key for the X-Wing hybrid KEM and the composite signature.
///
/// `priv` is the seed (32 bytes for X-Wing; the 32-byte ML-DSA seed followed by
/// the 32-byte Ed25519 seed for the composite signature); `pub` is kept for
/// PublicKey reconstruction.
#[derive(Serialize, Deserialize, PartialEq, Zeroize)]
#[zeroize(drop)]
#[serde(deny_unknown_fields)]
pub struct JwkAkpPrivateKey {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub pub_: String,
    #[serde(rename = "priv")]
    pub priv_: String,
}

impl std::fmt::Debug for JwkAkpPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwkAkpPrivateKey")
            .field("kty", &self.kty)
            .field("alg", &self.alg)
            .field("pub", &self.pub_)
            .field("priv", &"[REDACTED]")
            .finish()
    }
}

/// JWK/OKP private key (RFC 7517 / RFC 8037).
///
/// Kapsaro v3 plaintext key material uses:
/// - `crv = "X25519"` for KEM
/// - `crv = "Ed25519"` for signatures
///
/// It also includes public component `x` for PublicKey reconstruction.
#[derive(Serialize, Deserialize, PartialEq, Zeroize)]
#[zeroize(drop)]
#[serde(deny_unknown_fields)]
pub struct JwkOkpPrivateKey {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub d: String,
}

impl std::fmt::Debug for JwkOkpPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwkOkpPrivateKey")
            .field("kty", &self.kty)
            .field("crv", &self.crv)
            .field("x", &self.x)
            .field("d", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for PrivateKeyPlaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKeyPlaintext")
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for IdentityKeysPrivate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeysPrivate")
            .field("kem", &"[REDACTED]")
            .field("sig", &"[REDACTED]")
            .finish()
    }
}

impl PrivateKey {
    /// Create a new PrivateKey with the given parameters
    /// Crate code builds the document through the encryption feature, so only
    /// the `cli-test-support` test harness calls this constructor.
    #[cfg_attr(not(feature = "cli-test-support"), allow(dead_code))]
    pub fn new(protected: PrivateKeyProtected, encrypted: PrivateKeyEncData) -> Self {
        Self {
            protected,
            encrypted,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/internal/model_private_key_algorithm_test.rs"]
mod model_private_key_algorithm_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/model_private_key_test.rs"]
mod model_private_key_test;
