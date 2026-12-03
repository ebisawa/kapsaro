// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Consistency between wrap algorithms and the KEM keys of the recipients they address.
//! Lets a reader refuse a wrap item whose suite its recipient's current key cannot open.

use std::collections::BTreeMap;

use crate::format::kem_key::kem_public_key_kind;
use crate::format::wrap::WrapAlg;
use crate::model::common::WrapItem;
use crate::model::public_key::PublicKey;
use crate::Result;

/// The suite one wrap item declares for the key it addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WrapAlgEntry {
    kid: String,
    alg: WrapAlg,
}

/// Read the suite each wrap item declares.
pub(crate) fn collect_wrap_algs(wrap_items: &[WrapItem]) -> Result<Vec<WrapAlgEntry>> {
    wrap_items
        .iter()
        .map(|item| {
            Ok(WrapAlgEntry {
                kid: item.kid.clone(),
                alg: WrapAlg::parse(&item.alg)?,
            })
        })
        .collect()
}

/// Refuse the first wrap item whose suite differs from the KEM key of the
/// active member its kid resolves to. Kids that resolve to no active member
/// are left to the recipient checks that handle them.
pub(crate) fn enforce_wrap_algs_match_members(
    entries: &[WrapAlgEntry],
    active_members_by_kid: &BTreeMap<String, PublicKey>,
) -> Result<()> {
    for entry in entries {
        let Some(member) = active_members_by_kid.get(&entry.kid) else {
            continue;
        };
        let key_kind = kem_public_key_kind(&member.protected.keys.kem)?;
        if entry.alg.kind() != key_kind {
            return Err(entry.alg.build_mismatch_error(key_kind, &entry.kid));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../../tests/unit/internal/feature_trust_recipient_wrap_alg_test.rs"]
mod feature_trust_recipient_wrap_alg_test;
