// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Rewrap command output helpers.

use crate::cli::common::output::json::rewrap::print_rewrap_batch_outcome as print_rewrap_batch_json;
use crate::cli::common::output::print_json_or_text;
use crate::cli::common::output::text::format_rotation_note;
use crate::cli::common::output::text::rewrap::print_rewrap_batch_outcome as print_rewrap_batch_text;
use crate::cli::common::presentation::format_path_relative_to_cwd;
use kapsaro_core::{Error, Result};
use std::path::PathBuf;

pub(crate) struct RewrapFileSuccess {
    pub(crate) output_path: PathBuf,
    pub(crate) rotation_advised: bool,
}

pub(crate) struct RewrapFileFailure {
    pub(crate) output_path: PathBuf,
    pub(crate) error_message: String,
}

pub(crate) struct RewrapBatchOutcome {
    pub(crate) processed_files: Vec<RewrapFileSuccess>,
    pub(crate) failed_files: Vec<RewrapFileFailure>,
}

pub(crate) struct RewrapFailureView {
    pub(crate) path: String,
    pub(crate) error: String,
}

pub(crate) struct RewrapProcessedView {
    pub(crate) path: String,
    pub(crate) rotation_advised: bool,
}

pub(crate) struct RewrapBatchView {
    pub(crate) processed_files: Vec<RewrapProcessedView>,
    pub(crate) failed_files: Vec<RewrapFailureView>,
}

pub(crate) fn print_rewrap_batch_outcome(
    outcome: &RewrapBatchOutcome,
    json_output: bool,
    quiet: bool,
) -> Result<()> {
    let view = RewrapBatchView {
        processed_files: outcome
            .processed_files
            .iter()
            .map(|file| RewrapProcessedView {
                path: format_path_relative_to_cwd(&file.output_path),
                rotation_advised: file.rotation_advised,
            })
            .collect(),
        failed_files: outcome
            .failed_files
            .iter()
            .map(|file| RewrapFailureView {
                path: format_path_relative_to_cwd(&file.output_path),
                error: file.error_message.clone(),
            })
            .collect(),
    };
    let text_is_printed = !json_output && (!quiet || !view.failed_files.is_empty());
    print_json_or_text(
        json_output,
        || print_rewrap_batch_json(&view),
        || {
            if text_is_printed {
                print_rewrap_batch_text(&view);
            }
        },
    )?;
    if !text_is_printed {
        print_rotation_notes(&view);
    }

    if !view.failed_files.is_empty() {
        return Err(Error::build_config_error(format!(
            "Failed to rewrap {} file(s). See errors above.",
            view.failed_files.len()
        )));
    }

    Ok(())
}

/// Print the rotation notes the text summary does not carry.
///
/// A note is advice, not progress: it reaches stderr under `--quiet` and
/// beside a JSON result on stdout.
fn print_rotation_notes(view: &RewrapBatchView) {
    for file in view
        .processed_files
        .iter()
        .filter(|file| file.rotation_advised)
    {
        eprintln!("{}", format_rotation_note(&file.path));
    }
}
