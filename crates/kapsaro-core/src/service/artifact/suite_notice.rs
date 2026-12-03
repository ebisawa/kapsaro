// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Warning texts for artifacts whose wraps mix HPKE suites.
//! Turns a suite assessment into the lines a write shows before saving.

use std::path::Path;

use crate::feature::envelope::suite::{
    assess_wrap_suites, MasterKeyContinuity, SuiteAssessment, WrapSuiteSet,
};
use crate::model::public_key::VerifiedRecipientKey;
use crate::support::path::format_path_relative_to_cwd;

/// The warnings for a document written for exactly these recipients.
///
/// Only the mixed-suite warning can apply: a write that keeps the content key
/// of an existing document cannot add a recipient or drop the last X25519 wrap
/// without a rewrap, so no earlier version is reachable through the new wraps.
pub(crate) fn build_recipient_suite_warnings(
    recipients: &[VerifiedRecipientKey],
    path: &Path,
) -> Vec<String> {
    let after = WrapSuiteSet::from_recipients(recipients);
    let assessment = assess_wrap_suites(None, &after, MasterKeyContinuity::Rotated);
    build_suite_warnings(&assessment, path)
}

/// The warnings a write owes the operator for the suites of its output at `path`.
pub(crate) fn build_suite_warnings(assessment: &SuiteAssessment, path: &Path) -> Vec<String> {
    let Some(mixed) = &assessment.mixed else {
        return Vec::new();
    };
    let path = format_path_relative_to_cwd(path);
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

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_artifact_suite_notice_test.rs"]
mod service_artifact_suite_notice_test;
