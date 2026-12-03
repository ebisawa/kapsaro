// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Warning texts for artifacts whose wraps mix HPKE suites.
//! Turns a suite assessment into the lines a write shows before saving.

use std::path::Path;

pub use crate::feature::envelope::suite::{MixedSuiteWarning, SuiteNotice};

use crate::feature::envelope::suite::{assess_wrap_suites, MasterKeyContinuity, WrapSuiteSet};
use crate::model::public_key::VerifiedRecipientKey;
use crate::support::path::format_finding_path;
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

impl SuiteNotice {
    /// The warnings a write owes the operator for the suites of its output at `path`.
    ///
    /// The path is shown the way findings show paths, so a name carrying
    /// control characters cannot forge a line on a terminal.
    pub fn warnings(&self, path: &Path) -> Vec<String> {
        let Some(mixed) = &self.mixed else {
            return Vec::new();
        };
        let path = format_finding_path(path);
        let mut warnings = vec![format!(
            "{} is not protected against future quantum attacks because these recipients still use X25519 keys: {}",
            path,
            mixed.x25519_recipients.join(", ")
        )];
        if mixed.history_exposure {
            warnings.push(format!(
                "Adding X25519 recipients keeps the current content key, so earlier versions of {path} become decryptable through the new X25519 wraps."
            ));
        }
        warnings
    }

    /// The advice to rotate the content key of the artifact at `path`, when the notice carries it.
    ///
    /// The suggested command names the same path, so running it rotates the
    /// artifact the advice is about.
    pub fn rotation_note(&self, path: &Path) -> Option<String> {
        self.rotation_advised.then(|| {
            let path = format_finding_path(path);
            format!(
                "Note: All recipients of {path} now use hybrid post-quantum keys. Earlier versions in Git history still hold this content key under X25519 wraps; run 'kapsaro rewrap --rotate-key --target {path}' to replace it."
            )
        })
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_artifact_suite_notice_test.rs"]
mod service_artifact_suite_notice_test;
