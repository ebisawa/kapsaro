// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! HPKE suite assessment of an artifact's wraps.
//! Decides when a write needs a mixed-suite warning or a master key rotation advice.

use crate::crypto::kem::KemKeyKind;
use crate::format::content::EncContent;
use crate::format::kem_key::kem_public_key_kind;
use crate::format::wrap::WrapAlg;
use crate::model::common::WrapItem;
use crate::model::public_key::{PublicKey, VerifiedRecipientKey};
use crate::Result;

/// The recipients of one artifact together with the suite each is wrapped under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WrapSuiteSet {
    entries: Vec<(String, WrapAlg)>,
}

impl WrapSuiteSet {
    pub(crate) fn new(entries: Vec<(String, WrapAlg)>) -> Self {
        Self { entries }
    }

    /// Read the suites off wrap items already stored in an artifact.
    pub(crate) fn from_wrap_items(items: &[WrapItem]) -> Result<Self> {
        let entries = items
            .iter()
            .map(|item| Ok((item.recipient_handle.clone(), WrapAlg::parse(&item.alg)?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::new(entries))
    }

    /// Read the suites off the wraps of a stored artifact.
    pub(crate) fn from_content(content: &EncContent) -> Result<Self> {
        match content {
            EncContent::FileEnc(file) => Self::from_wrap_items(&file.parse()?.protected.wrap),
            EncContent::KvEnc(kv) => Self::from_wrap_items(&kv.parse()?.wrap().wrap),
        }
    }

    /// The suites wraps built for these recipients will carry.
    pub(crate) fn from_recipients(recipients: &[VerifiedRecipientKey]) -> Result<Self> {
        Self::from_public_keys(recipients.iter().map(VerifiedRecipientKey::document))
    }

    /// The suites wraps built for the holders of these keys will carry.
    pub(crate) fn from_public_keys<'a>(keys: impl Iterator<Item = &'a PublicKey>) -> Result<Self> {
        let entries = keys
            .map(|public_key| {
                let kind = kem_public_key_kind(&public_key.protected.keys.kem)?;
                Ok((
                    public_key.protected.subject_handle.clone(),
                    WrapAlg::from_kind(kind),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self::new(entries))
    }

    /// Whether every wrap uses the X-Wing suite.
    pub(crate) fn is_fully_hybrid(&self) -> bool {
        !self.entries.is_empty() && self.entries.iter().all(|(_, alg)| *alg == WrapAlg::XWing)
    }

    /// Handles of the recipients wrapped under X25519, in wrap order.
    pub(crate) fn x25519_recipients(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, alg)| alg.kind() == KemKeyKind::X25519)
            .map(|(handle, _)| handle.clone())
            .collect()
    }

    fn has_x25519(&self) -> bool {
        self.entries.iter().any(|(_, alg)| *alg == WrapAlg::X25519)
    }

    fn has_xwing(&self) -> bool {
        self.entries.iter().any(|(_, alg)| *alg == WrapAlg::XWing)
    }
}

/// Whether a write keeps the master key the artifact already had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MasterKeyContinuity {
    Kept,
    Rotated,
}

/// A write that leaves X25519 recipients on an artifact that also has X-Wing recipients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixedSuiteWarning {
    pub x25519_recipients: Vec<String>,
    /// X25519 wraps were added to a fully hybrid artifact under the same master key.
    pub history_exposure: bool,
}

/// What a write tells its caller about the suites of its output.
///
/// Every operation that writes an artifact returns one, so a caller can word
/// the warnings itself or show the ones the library words
/// (`warnings` and `rotation_note`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteNotice {
    pub mixed: Option<MixedSuiteWarning>,
    /// The artifact became fully hybrid but earlier versions still hold the master key under X25519.
    pub rotation_advised: bool,
}

/// Assess a write from the suites before it (absent for a new artifact) and after it.
pub(crate) fn assess_wrap_suites(
    before: Option<&WrapSuiteSet>,
    after: &WrapSuiteSet,
    master_key: MasterKeyContinuity,
) -> SuiteNotice {
    let kept = master_key == MasterKeyContinuity::Kept;
    let before_hybrid = before.is_some_and(WrapSuiteSet::is_fully_hybrid);
    let before_had_x25519 = before.is_some_and(WrapSuiteSet::has_x25519);
    let mixed = (!after.is_fully_hybrid() && after.has_xwing()).then(|| MixedSuiteWarning {
        x25519_recipients: after.x25519_recipients(),
        history_exposure: kept && before_hybrid && after.has_x25519(),
    });
    SuiteNotice {
        mixed,
        rotation_advised: kept && before_had_x25519 && after.is_fully_hybrid(),
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_envelope_suite_test.rs"]
mod feature_envelope_suite_test;
