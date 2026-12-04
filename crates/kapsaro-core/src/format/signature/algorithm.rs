// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Signature algorithm identifier carried by `signature.alg`.
//! Binds each identifier to its signing key kind and fixed signature length.

use crate::crypto::build_crypto_error;
use crate::crypto::sign::{
    SigKeyKind, SignatureBytes, COMPOSITE_SIGNATURE_SIZE, ED25519_SIGNATURE_SIZE,
};
use crate::format::codec::base64_public::decode_base64url_nopad_array;
use crate::format::sig_key::sig_public_key_kind;
use crate::model::public_key::PublicKey;
use crate::model::wire::algorithm;
use crate::support::kid::format_kid_half_display_lossy;
use crate::{Error, Result};

/// Rule code of a signature whose algorithm differs from the kind of its signing key.
const SIG_ALG_MISMATCH_RULE: &str = "E_SIG_ALG_MISMATCH";

/// Signature algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigAlg {
    /// Ed25519 signature (`eddsa-ed25519`).
    Ed25519,
    /// ML-DSA-65 and Ed25519 composite signature (`mldsa65-ed25519-sha512`).
    MlDsa65Ed25519,
}

impl SigAlg {
    /// Parse the wire identifier of a signature algorithm.
    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value {
            algorithm::SIGNATURE_ED25519 => Ok(Self::Ed25519),
            algorithm::SIGNATURE_MLDSA65_ED25519_SHA512 => Ok(Self::MlDsa65Ed25519),
            _ => Err(build_crypto_error(
                "Unsupported signature algorithm",
                format!(
                    "{} (expected: {} or {})",
                    value,
                    algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
                    algorithm::SIGNATURE_ED25519
                ),
            )),
        }
    }

    /// The algorithm a signing key of the given kind signs with.
    pub(crate) fn from_kind(kind: SigKeyKind) -> Self {
        match kind {
            SigKeyKind::Ed25519 => Self::Ed25519,
            SigKeyKind::MlDsa65Ed25519 => Self::MlDsa65Ed25519,
        }
    }

    /// The signing key kind this algorithm is bound to.
    pub(crate) fn kind(self) -> SigKeyKind {
        match self {
            Self::Ed25519 => SigKeyKind::Ed25519,
            Self::MlDsa65Ed25519 => SigKeyKind::MlDsa65Ed25519,
        }
    }

    /// Whether the algorithm is the post-quantum composite signature.
    pub(crate) fn is_hybrid(self) -> bool {
        self == Self::MlDsa65Ed25519
    }

    /// Wire identifier written to `signature.alg`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => algorithm::SIGNATURE_ED25519,
            Self::MlDsa65Ed25519 => algorithm::SIGNATURE_MLDSA65_ED25519_SHA512,
        }
    }

    /// Decode a signature string with the fixed length of this algorithm.
    pub(crate) fn decode_sig(self, encoded: &str) -> Result<SignatureBytes> {
        match self {
            Self::Ed25519 => {
                let bytes =
                    decode_base64url_nopad_array::<ED25519_SIGNATURE_SIZE>(encoded, "signature")?;
                SignatureBytes::from_slice(self.kind(), &bytes)
            }
            Self::MlDsa65Ed25519 => {
                let bytes =
                    decode_base64url_nopad_array::<COMPOSITE_SIGNATURE_SIZE>(encoded, "signature")?;
                SignatureBytes::from_slice(self.kind(), &bytes)
            }
        }
    }

    /// Require the signing key to be of the kind this algorithm is bound to.
    ///
    /// Returns the algorithm so that a caller can continue with it once the
    /// binding holds.
    pub(crate) fn enforce_key_kind(self, key_kind: SigKeyKind, kid: &str) -> Result<Self> {
        if self.kind() == key_kind {
            return Ok(self);
        }
        Err(Error::build_verification_error(
            SIG_ALG_MISMATCH_RULE.to_string(),
            format!(
                "Signature algorithm {} does not match the {} signing key (kid: {})",
                self.as_str(),
                key_kind.wire_name(),
                format_kid_half_display_lossy(kid)
            ),
        ))
    }
}

/// Parse `signature.alg` and require it to match the signing key of its signer.
///
/// The algorithm identifier is parsed first, so an unsupported identifier is
/// reported as such whatever the signer's key. The kind is then read from the
/// identifiers of `keys.sig` alone, so the check can run before the signer's own
/// signatures are verified. Every verification
/// path that reads a signature against a signer statement goes through this.
pub(crate) fn enforce_signature_alg_for_signer(alg: &str, signer: &PublicKey) -> Result<SigAlg> {
    let parsed = SigAlg::parse(alg)?;
    let key_kind = sig_public_key_kind(&signer.protected.keys.sig)?;
    parsed.enforce_key_kind(key_kind, &signer.protected.kid)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/format_signature_algorithm_test.rs"]
mod format_signature_algorithm_test;
