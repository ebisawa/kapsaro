// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use serial_test::serial;

use super::format_rewrap_batch_outcome_lines;
use crate::cli::common::output::rewrap::{RewrapBatchView, RewrapFailureView, RewrapProcessedView};
use crate::cli::stderr_color_guard::StderrColorGuard;

#[test]
#[serial]
fn test_format_rewrap_batch_outcome_lines_keeps_long_paths_and_errors_inline() {
    let _guard = StderrColorGuard::new(false);
    let processed_path = format!(
        "secrets/{}/rotated-secret.file.enc",
        "very-long-directory-name/".repeat(5)
    );
    let failed_path = format!(
        "secrets/{}/failed-secret.file.enc",
        "another-very-long-directory-name/".repeat(5)
    );
    let error = format!(
        "signature verification failed after {}",
        "checking every candidate recipient key ".repeat(4)
    );
    let view = RewrapBatchView {
        processed_files: vec![RewrapProcessedView {
            path: processed_path,
            rotation_advised: false,
        }],
        failed_files: vec![RewrapFailureView {
            path: failed_path,
            error,
        }],
    };

    let lines = format_rewrap_batch_outcome_lines(&view);
    let rendered = lines.join("\n");

    assert!(rendered.contains("very-long-directory-name"));
    assert!(rendered.contains("another-very-long-directory-name"));
    assert!(rendered.contains("checking every candidate recipient key"));
    assert!(lines.iter().any(|line| line.starts_with("Rewrapped: ")));
    assert!(lines
        .iter()
        .any(|line| line.starts_with("Error processing ")));
    assert!(lines
        .iter()
        .any(|line| line == "Rewrapped 1 file(s) successfully, 1 error(s)"));
}

#[test]
#[serial]
fn test_format_rewrap_batch_outcome_lines_puts_the_rotation_note_after_its_file() {
    let _guard = StderrColorGuard::new(false);
    let view = RewrapBatchView {
        processed_files: vec![
            RewrapProcessedView {
                path: "app.kv".to_string(),
                rotation_advised: true,
            },
            RewrapProcessedView {
                path: "staging.kv".to_string(),
                rotation_advised: false,
            },
        ],
        failed_files: Vec::new(),
    };

    let lines = format_rewrap_batch_outcome_lines(&view);

    assert_eq!(lines[0], "Rewrapped: app.kv");
    assert_eq!(
        lines[1],
        "Note: All recipients of app.kv now use hybrid post-quantum keys. Earlier versions in Git history still hold this content key under X25519 wraps; run 'kapsaro rewrap --rotate-key' to replace it."
    );
    assert_eq!(lines[2], "Rewrapped: staging.kv");
}
