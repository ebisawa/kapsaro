// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the warning texts a suite assessment produces for an artifact path.

use super::build_suite_warnings;
use crate::feature::envelope::suite::{MixedSuiteWarning, SuiteAssessment};
use std::path::Path;

fn assessment(mixed: Option<MixedSuiteWarning>) -> SuiteAssessment {
    SuiteAssessment {
        mixed,
        rotation_advised: false,
    }
}

#[test]
fn test_no_mixed_warning_produces_no_text() {
    assert!(
        build_suite_warnings(&assessment(None), Path::new("/nonexistent/app.kvenc")).is_empty()
    );
}

#[test]
fn test_mixed_warning_names_every_x25519_recipient() {
    let mixed = MixedSuiteWarning {
        x25519_recipients: vec!["bob@example.com".into(), "carol@example.com".into()],
        history_exposure: false,
    };
    let warnings = build_suite_warnings(
        &assessment(Some(mixed)),
        Path::new("/nonexistent/app.kvenc"),
    );
    assert_eq!(
        warnings,
        vec![
            "/nonexistent/app.kvenc is not protected against future quantum attacks because these recipients still use X25519 keys: bob@example.com, carol@example.com"
        ]
    );
}

#[test]
fn test_history_exposure_adds_the_second_sentence() {
    let mixed = MixedSuiteWarning {
        x25519_recipients: vec!["bob@example.com".into()],
        history_exposure: true,
    };
    let warnings = build_suite_warnings(
        &assessment(Some(mixed)),
        Path::new("/nonexistent/app.kvenc"),
    );
    assert_eq!(warnings.len(), 2);
    assert_eq!(
        warnings[1],
        "Adding X25519 recipients keeps the current content key, so earlier versions of /nonexistent/app.kvenc become decryptable through the new X25519 wraps."
    );
}
