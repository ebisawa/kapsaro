// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Signing key kinds held by a set of members.
//! Tells which members still sign with Ed25519 and whether every member holds a composite key.

use crate::crypto::sign::SigKeyKind;
use crate::format::sig_key::sig_public_key_kind;
use crate::model::public_key::PublicKey;
use crate::Result;

/// The members of one set together with the kind of signing key each holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigKindSet {
    entries: Vec<(String, SigKeyKind)>,
}

impl SigKindSet {
    /// Read the kinds off the signing keys of these members, judged by their key identifiers.
    pub(crate) fn from_public_keys<'a>(keys: impl Iterator<Item = &'a PublicKey>) -> Result<Self> {
        let entries = keys
            .map(|public_key| {
                let kind = sig_public_key_kind(&public_key.protected.keys.sig)?;
                Ok((public_key.protected.subject_handle.clone(), kind))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { entries })
    }

    /// Whether every member holds a composite signing key.
    pub(crate) fn is_fully_hybrid(&self) -> bool {
        !self.entries.is_empty()
            && self
                .entries
                .iter()
                .all(|(_, kind)| *kind == SigKeyKind::MlDsa65Ed25519)
    }

    /// Handles of the members holding an Ed25519 signing key, in member order.
    pub(crate) fn ed25519_members(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, kind)| *kind == SigKeyKind::Ed25519)
            .map(|(handle, _)| handle.clone())
            .collect()
    }
}
