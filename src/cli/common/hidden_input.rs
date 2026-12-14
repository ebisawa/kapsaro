// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Hidden, confirmed single-line value prompt on the terminal attached to stdin.
//! Prompts go to stderr and typed bytes are never echoed.

mod line_editor;
mod terminal_mode;

use std::io::{self, Read, Write};

use kapsaro_core::api::secret::SecretString;
use kapsaro_core::{Error, Result};

use line_editor::{EditorStep, LineEditor};
use terminal_mode::TerminalModeGuard;

/// Prompt texts for the first entry and its confirmation.
pub(crate) struct HiddenPrompts {
    pub(crate) entry: &'static str,
    pub(crate) confirmation: &'static str,
}

/// Unbuffered reader over the stdin file descriptor, so typed bytes are not
/// copied into an intermediate buffer that is never zeroized.
struct StdinFd;

impl Read for StdinFd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        rustix::io::read(rustix::stdio::stdin(), buf).map_err(io::Error::from)
    }
}

/// Ask for a value twice on the terminal without echoing it.
pub(crate) fn prompt_hidden_value(prompts: &HiddenPrompts) -> Result<SecretString> {
    let _guard = TerminalModeGuard::try_new_on_stdin()?;
    prompt_confirmed_value(&mut StdinFd, &mut io::stderr().lock(), prompts)
}

/// Read the value and its confirmation from `input`, writing prompts to `output`.
fn prompt_confirmed_value<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    prompts: &HiddenPrompts,
) -> Result<SecretString> {
    let value = prompt_hidden_line(input, output, prompts.entry)?;
    if value.expose_secret().is_empty() {
        return Err(Error::build_invalid_argument_error(
            "Input must not be empty",
        ));
    }
    let confirmation = prompt_hidden_line(input, output, prompts.confirmation)?;
    if value.expose_secret() != confirmation.expose_secret() {
        return Err(Error::build_invalid_argument_error("Entries do not match"));
    }
    Ok(value)
}

fn prompt_hidden_line<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    prompt: &str,
) -> Result<SecretString> {
    print_output(output, prompt.as_bytes())?;
    let mut editor = LineEditor::new();
    let step = loop {
        let Some(byte) = load_input_byte(input)? else {
            break EditorStep::Cancelled;
        };
        match editor.push(byte)? {
            EditorStep::Continue => {}
            finished => break finished,
        }
    };
    print_output(output, b"\n")?;
    match step {
        EditorStep::Done(value) => Ok(value),
        _ => Err(Error::build_invalid_operation_error("Input cancelled")),
    }
}

fn load_input_byte<R: Read>(input: &mut R) -> Result<Option<u8>> {
    let mut byte = [0u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte[0])),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(Error::build_io_error_with_source(
                    "Failed to read user input",
                    e,
                ))
            }
        }
    }
}

fn print_output<W: Write>(output: &mut W, bytes: &[u8]) -> Result<()> {
    output
        .write_all(bytes)
        .and_then(|()| output.flush())
        .map_err(|e| Error::build_io_error_with_source("Failed to write prompt", e))
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/cli_common_hidden_input_test.rs"]
mod cli_common_hidden_input_test;
