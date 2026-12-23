// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Resolves output paths and writes encrypted/decrypted file content for CLI commands.
//! Falls back to stdout when no path is given, and prints a relative-path notice unless quiet.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::cli::common::output::text::layout::escape_field;
use crate::cli::common::presentation::{format_path_for_text, format_path_relative_to_cwd};
use crate::cli::common::prompt::confirm_destructive_action;
use kapsaro_core::api::file::{save_decrypted_bytes, save_encrypted_text, FileOutputTarget};
use kapsaro_core::{Error, Result};

pub(crate) fn resolve_encrypted_output_path(
    explicit_out: Option<&PathBuf>,
    write_stdout: bool,
    input_path: Option<&Path>,
    from_stdin: bool,
) -> Result<Option<PathBuf>> {
    if write_stdout {
        return Ok(None);
    }

    if let Some(out) = explicit_out {
        return Ok(Some(out.clone()));
    }

    if from_stdin {
        return Err(Error::build_invalid_argument_error(
            "--stdin requires either --out or --stdout",
        ));
    }

    let input_path = input_path.ok_or_else(|| {
        Error::build_invalid_argument_error("INPUT is required unless --stdin is used")
    })?;
    build_default_encrypted_output_path(input_path).map(Some)
}

/// Place the artifact next to the invocation as `<cwd>/<input name>.encrypted`.
fn build_default_encrypted_output_path(input_path: &Path) -> Result<PathBuf> {
    let input_filename = extract_input_filename(input_path)?;
    let current_dir = std::env::current_dir().map_err(|e| {
        Error::build_io_error_with_source(format!("Failed to get current directory: {}", e), e)
    })?;
    Ok(current_dir.join(format!("{}.encrypted", input_filename)))
}

fn extract_input_filename(input_path: &Path) -> Result<&str> {
    let input_filename = input_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            Error::build_invalid_argument_error(format!(
                "Cannot derive filename from input path: {}",
                format_path_for_text(input_path)
            ))
        })?;
    if input_filename.chars().any(|c| c.is_control()) {
        return Err(Error::build_invalid_argument_error(format!(
            "Invalid input filename: {}",
            escape_field(input_filename)
        )));
    }
    Ok(input_filename)
}

pub(crate) fn confirm_encrypted_overwrite(path: &Path) -> Result<()> {
    let path = format_path_relative_to_cwd(path);
    confirm_destructive_action(
        false,
        &format!("Output {path:?} already exists. Overwrite?"),
        format!("Output {path:?} already exists. Choose a different path with --out."),
        "Encryption cancelled.",
    )?;
    Ok(())
}

pub(crate) fn save_encrypted_output(
    output_path: Option<&FileOutputTarget>,
    content: &str,
    quiet: bool,
) -> Result<()> {
    match output_path {
        Some(path) => {
            save_encrypted_text(path, content)?;
            print_output_notice("Encrypted to", path.path(), quiet);
        }
        None => print!("{}", content),
    }
    Ok(())
}

pub(crate) fn save_decrypted_output(
    output_path: Option<&FileOutputTarget>,
    plaintext_bytes: &[u8],
    quiet: bool,
) -> Result<()> {
    match output_path {
        Some(path) => {
            // Decrypted plaintext is secret material, so this restricts
            // permissions to the owner (0600) unlike the encrypted output path.
            save_decrypted_bytes(path, plaintext_bytes)?;
            print_output_notice("Decrypted to", path.path(), quiet);
        }
        None => {
            let stdout = io::stdout();
            let mut writer = stdout.lock();
            writer.write_all(plaintext_bytes)?;
            writer.flush()?;
        }
    }
    Ok(())
}

pub(crate) fn resolve_decrypted_output_path(
    explicit_out: Option<&PathBuf>,
    write_stdout: bool,
) -> Result<Option<PathBuf>> {
    if write_stdout {
        return Ok(None);
    }

    explicit_out
        .cloned()
        .map(Some)
        .ok_or_else(|| Error::build_invalid_argument_error("requires either --out or --stdout"))
}

fn print_output_notice(label: &str, output_path: &Path, quiet: bool) {
    if quiet {
        return;
    }
    for line in format_output_notice_lines(label, output_path) {
        eprintln!("{line}");
    }
}

fn format_output_notice_lines(label: &str, output_path: &Path) -> Vec<String> {
    let prefix = format!("{label}: ");
    let display_path = format_path_for_text(output_path);
    vec![format!("{prefix}{display_path}")]
}

#[cfg(test)]
#[path = "../../../../tests/unit/internal/cli_common_output_file_test.rs"]
mod cli_common_output_file_test;
