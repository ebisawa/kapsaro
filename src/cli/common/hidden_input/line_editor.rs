// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Byte-at-a-time line editor for hidden terminal input.
//! Input is stored exactly as typed and nothing is echoed. Only Enter, Backspace/DEL,
//! Ctrl-C, and Ctrl-D on an empty buffer are interpreted; every other byte,
//! including other Ctrl-key input, is stored as its raw code.

use kapsaro_core::api::secret::SecretString;
use kapsaro_core::{Error, Result};
use zeroize::Zeroizing;

const CTRL_C: u8 = 0x03;
const CTRL_D: u8 = 0x04;
const BACKSPACE: u8 = 0x08;
const DELETE: u8 = 0x7f;

/// Initial buffer capacity; typical inputs never reallocate, which would leave an unzeroized copy behind.
const INITIAL_CAPACITY: usize = 1024;

/// Result of feeding one byte to the editor.
pub(crate) enum EditorStep {
    Continue,
    Done(SecretString),
    Cancelled,
}

/// Accumulates one line of input in zeroizing memory.
pub(crate) struct LineEditor {
    buffer: Zeroizing<Vec<u8>>,
}

impl LineEditor {
    pub(crate) fn new() -> Self {
        Self {
            buffer: Zeroizing::new(Vec::with_capacity(INITIAL_CAPACITY)),
        }
    }

    /// Feed one input byte and report whether the line is finished.
    pub(crate) fn push(&mut self, byte: u8) -> Result<EditorStep> {
        match byte {
            b'\r' | b'\n' => self.finish().map(EditorStep::Done),
            CTRL_C => Ok(EditorStep::Cancelled),
            // Ctrl-D cancels only an empty buffer; otherwise it is stored as a raw byte below.
            CTRL_D if self.buffer.is_empty() => Ok(EditorStep::Cancelled),
            BACKSPACE | DELETE => {
                self.delete_last_char();
                Ok(EditorStep::Continue)
            }
            b => {
                self.buffer.push(b);
                Ok(EditorStep::Continue)
            }
        }
    }

    fn delete_last_char(&mut self) {
        while let Some(last) = self.buffer.pop() {
            // Continuation bytes (0b10xxxxxx) belong to a character whose lead byte comes earlier.
            if last & 0xC0 != 0x80 {
                break;
            }
        }
    }

    fn finish(&mut self) -> Result<SecretString> {
        let bytes = Zeroizing::new(std::mem::take(&mut *self.buffer));
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::build_invalid_argument_error("Input is not valid UTF-8"))?;
        Ok(SecretString::new(text.to_string()))
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/internal/cli_common_hidden_input_line_editor_test.rs"]
mod cli_common_hidden_input_line_editor_test;
