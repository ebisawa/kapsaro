// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Notice for a rewrap that replaces recipient keys while keeping the content key.
//! Builds the advice text that points at the content key rotation command.

use std::path::Path;

use crate::feature::envelope::suite::SuiteNotice;
use crate::feature::rewrap::rewrap_replaced_key_handles;
use crate::model::common::WrapItem;
use crate::model::public_key::VerifiedRecipientKey;
use crate::service::artifact::verified::EncArtifactKind;
use crate::support::path::format_finding_path;
use crate::support::shell::format_option_command;

/// Recipients whose key was replaced under the same handle in a rewrap that kept the content key.
///
/// Whoever holds a replaced private key and an earlier version of the artifact
/// can read entries added later, because the content key did not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReplacementNotice {
    pub replaced_recipients: Vec<String>,
}

impl KeyReplacementNotice {
    /// The notice for a rewrap of an artifact of `kind`, when it owes one.
    ///
    /// Only KV artifacts can gain entries after a rewrap. Advice that the
    /// suite notice already gives for the same command is not repeated.
    pub(crate) fn assess(
        kind: EncArtifactKind,
        current_wrap: &[WrapItem],
        target_members: &[VerifiedRecipientKey],
        rotate_key: bool,
        suite: &SuiteNotice,
    ) -> Option<Self> {
        if kind != EncArtifactKind::Kv || suite.rotation_advised {
            return None;
        }
        let replaced_recipients = rewrap_replaced_key_handles(
            current_wrap,
            target_members,
            kind.recipient_addition(),
            rotate_key,
        );
        (!replaced_recipients.is_empty()).then_some(Self {
            replaced_recipients,
        })
    }

    /// The advice to rotate the content key of the artifact at `path`.
    ///
    /// The suggested command names the absolute path as one quoted shell word.
    /// When no safe command exists the advice says so instead of showing one.
    pub fn note(&self, path: &Path) -> String {
        let shown = format_finding_path(path);
        let lead = format!(
            "Note: {shown} keeps its content key (MK) although the keys of these recipients were replaced: {}. Anyone who holds a replaced private key and an earlier version of this file from Git history can also read entries added from now on. If a replaced key may have leaked, ",
            self.replaced_recipients.join(", ")
        );
        match format_option_command("kapsaro rewrap --rotate-key", "--target", path) {
            Some(command) => format!("{lead}run: {command}"),
            None => format!(
                "{lead}run kapsaro rewrap --rotate-key with --target naming this file (no command is shown because the path holds bytes that are not valid UTF-8 or contains characters that cannot be displayed safely)"
            ),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_artifact_key_replacement_notice_test.rs"]
mod service_artifact_key_replacement_notice_test;
