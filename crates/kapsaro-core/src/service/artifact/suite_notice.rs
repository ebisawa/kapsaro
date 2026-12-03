// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Suite assessment of a write and the texts it produces for an artifact path.
//! Builds the mixed-suite warnings and the content-key rotation advice.

use std::path::Path;

pub use crate::feature::envelope::suite::{MixedSuiteWarning, SuiteNotice};

use crate::feature::envelope::suite::{assess_wrap_suites, MasterKeyContinuity, WrapSuiteSet};
use crate::model::public_key::VerifiedRecipientKey;
use crate::support::path::format_finding_path;
use crate::support::shell::format_option_command;
use crate::Result;

/// The notice for a document written for exactly these recipients.
///
/// `before` is the suites of the document being replaced, absent for a new one.
/// A write that keeps the content key of an existing document can still add
/// newly active members, so the history-exposure warning applies to it.
pub(crate) fn assess_recipient_suites(
    before: Option<&WrapSuiteSet>,
    recipients: &[VerifiedRecipientKey],
    master_key: MasterKeyContinuity,
) -> Result<SuiteNotice> {
    let after = WrapSuiteSet::from_recipients(recipients)?;
    Ok(assess_wrap_suites(before, &after, master_key))
}

/// The notice for a write that keeps the content key of `existing`, or makes a new one.
///
/// `existing` is the suites of the document being rewritten, absent for a new document.
pub(crate) fn assess_mutation_suites(
    existing: Option<&WrapSuiteSet>,
    recipients: &[VerifiedRecipientKey],
) -> Result<SuiteNotice> {
    let master_key = if existing.is_some() {
        MasterKeyContinuity::Kept
    } else {
        MasterKeyContinuity::Rotated
    };
    assess_recipient_suites(existing, recipients, master_key)
}

impl SuiteNotice {
    /// The warnings a write owes the operator for the suites of its output at `path`.
    ///
    /// The path is shown the way findings show paths, so a name carrying
    /// control characters cannot forge a line on a terminal.
    pub fn warnings(&self, path: &Path) -> Vec<String> {
        let path = format_finding_path(path);
        let mut warnings = Vec::new();
        if let Some(mixed) = &self.mixed {
            warnings.push(format!(
                "{} is not protected against future quantum attacks because these recipients still use X25519 keys: {}",
                path,
                mixed.x25519_recipients.join(", ")
            ));
        }
        if self.history_exposure {
            warnings.push(format!(
                "Adding X25519 recipients keeps the current content key, so earlier versions of {path} become decryptable through the new X25519 wraps."
            ));
        }
        warnings
    }

    /// The advice to rotate the content key of the artifact at `path`, when the notice carries it.
    ///
    /// The suggested command names the absolute path as one quoted shell word,
    /// so a file name chosen by someone else cannot extend what gets pasted.
    /// When no safe command exists the advice says so instead of showing one.
    pub fn rotation_note(&self, path: &Path) -> Option<String> {
        self.rotation_advised.then(|| {
            let shown = format_finding_path(path);
            let lead = format!(
                "Note: All recipients of {shown} now use hybrid post-quantum keys. Earlier versions in Git history still hold this content key under X25519 wraps; to replace it, "
            );
            match format_option_command("kapsaro rewrap --rotate-key", "--target", path) {
                Some(command) => format!("{lead}run: {command}"),
                None => format!(
                    "{lead}run kapsaro rewrap --rotate-key with --target naming this file (no command is shown because the path holds bytes that are not valid UTF-8 or contains characters that cannot be displayed safely)"
                ),
            }
        })
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_artifact_suite_notice_test.rs"]
mod service_artifact_suite_notice_test;
