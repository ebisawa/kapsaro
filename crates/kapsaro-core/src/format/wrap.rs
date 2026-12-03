// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Wire-level wrap item validation.
//! Checks shared file-enc and kv-enc wrap structure before domain processing.

use crate::crypto::kem::{KemKeyKind, X25519_ENC_SIZE, XWING_ENC_SIZE};
use crate::crypto::types::data::Enc;
use crate::format::codec::base64_public::decode_base64url_nopad_array;
use crate::model::common::WrapItem;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::wire::algorithm;
use crate::support::kid::format_kid_half_display_lossy;
use crate::support::limits::validate_wrap_count;
use crate::{Error, Result};
use std::collections::HashSet;

/// Rule code of a wrap whose suite differs from the KEM key it addresses.
const WRAP_ALG_MISMATCH_RULE: &str = "E_WRAP_ALG_MISMATCH";

/// HPKE suite identifier carried by `wrap_item.alg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WrapAlg {
    /// DHKEM(X25519, HKDF-SHA256) with HKDF-SHA256 and ChaCha20-Poly1305.
    X25519,
    /// X-Wing (MLKEM768-X25519) with HKDF-SHA256 and ChaCha20-Poly1305.
    XWing,
}

impl WrapAlg {
    /// Parse the wire identifier of a wrap item algorithm.
    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value {
            algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305 => Ok(Self::X25519),
            algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305 => Ok(Self::XWing),
            _ => Err(Error::build_crypto_error(format!(
                "Unsupported HPKE algorithm: {} (expected: {} or {})",
                value,
                algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305,
                algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305
            ))),
        }
    }

    /// The suite that wraps for a recipient key of the given kind.
    pub(crate) fn from_kind(kind: KemKeyKind) -> Self {
        match kind {
            KemKeyKind::X25519 => Self::X25519,
            KemKeyKind::XWing => Self::XWing,
        }
    }

    /// The KEM key kind this suite is bound to.
    pub(crate) fn kind(self) -> KemKeyKind {
        match self {
            Self::X25519 => KemKeyKind::X25519,
            Self::XWing => KemKeyKind::XWing,
        }
    }

    /// The error for a wrap of this suite that addresses a key of another kind.
    pub(crate) fn build_mismatch_error(self, key_kind: KemKeyKind, kid: &str) -> Error {
        Error::build_verification_error(
            WRAP_ALG_MISMATCH_RULE.to_string(),
            format!(
                "Wrap algorithm {} does not match the {} KEM key (kid: {})",
                self.as_str(),
                key_kind.wire_name(),
                format_kid_half_display_lossy(kid)
            ),
        )
    }

    /// Wire identifier written to `wrap_item.alg`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::X25519 => algorithm::HPKE_X25519_HKDF_SHA256_CHACHA20_POLY1305,
            Self::XWing => algorithm::HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305,
        }
    }

    /// Decode `wrap_item.enc` with the fixed length of this suite.
    pub(crate) fn decode_enc(self, enc: &str) -> Result<Enc> {
        let bytes = match self {
            Self::X25519 => decode_base64url_nopad_array::<X25519_ENC_SIZE>(enc, "enc")?.to_vec(),
            Self::XWing => decode_base64url_nopad_array::<XWING_ENC_SIZE>(enc, "enc")?.to_vec(),
        };
        Ok(Enc::from(bytes))
    }
}

/// Validate wrap items against shared structural constraints.
pub(crate) fn validate_wrap_items(wrap_items: &[WrapItem], context: &str) -> Result<()> {
    validate_wrap_count(wrap_items.len(), context)?;

    let mut seen_recipient_handles = HashSet::new();
    for item in wrap_items {
        validate_unique_recipient_handle(item, context, &mut seen_recipient_handles)?;
        validate_wrap_item(item)?;
    }

    Ok(())
}

fn validate_unique_recipient_handle<'a>(
    item: &'a WrapItem,
    context: &str,
    seen_recipient_handles: &mut HashSet<&'a str>,
) -> Result<()> {
    if seen_recipient_handles.insert(item.recipient_handle.as_str()) {
        return Ok(());
    }

    Err(Error::build_verification_error(
        "E_DUPLICATE_RECIPIENT_HANDLE".to_string(),
        format!(
            "{} contains duplicate rh '{}' in wrap",
            context, item.recipient_handle
        ),
    ))
}

/// Check one stored wrap entry against what the wire format allows.
///
/// The key id is read as the canonical form a stored document carries: the kid
/// names the recipient key the entry is bound to and is covered by the
/// signature, so accepting a display form would let the entry be read under a
/// name its own bytes never carried.
fn validate_wrap_item(item: &WrapItem) -> Result<()> {
    let _ = MemberHandle::try_from(item.recipient_handle.clone())?;
    let _ = Kid::from_canonical(item.kid.clone())?;
    let _ = WrapAlg::parse(&item.alg)?.decode_enc(&item.enc)?;
    let _ = decode_base64url_nopad_array::<48>(&item.ct, "ct")?;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/internal/format_wrap_test.rs"]
mod format_wrap_test;
