// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Terminal mode guard for hidden input.
//! Turns off echo, line buffering and signal keys until dropped.

use std::os::fd::{AsFd, BorrowedFd};

use kapsaro_core::{Error, Result};
use rustix::termios::{self, InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios};

/// Holds a terminal in no-echo mode and restores the original mode on drop.
///
/// ISIG is cleared as well, so Ctrl-C arrives as an input byte instead of a
/// signal and the caller always reaches the drop that restores the terminal.
pub(crate) struct TerminalModeGuard<Fd: AsFd> {
    fd: Fd,
    original: Termios,
}

impl TerminalModeGuard<BorrowedFd<'static>> {
    /// Switch stdin to hidden-input mode.
    pub(crate) fn try_new_on_stdin() -> Result<Self> {
        Self::try_new(rustix::stdio::stdin())
    }
}

impl<Fd: AsFd> TerminalModeGuard<Fd> {
    pub(crate) fn try_new(fd: Fd) -> Result<Self> {
        let original = termios::tcgetattr(&fd).map_err(build_terminal_error)?;
        let mut hidden = original.clone();
        // IXON and IEXTEN are cleared too, so flow-control and extended keys reach the
        // line editor as raw bytes instead of being consumed by the terminal driver.
        hidden.local_modes &=
            !(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG | LocalModes::IEXTEN);
        hidden.input_modes &= !InputModes::IXON;
        hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
        hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
        termios::tcsetattr(&fd, OptionalActions::Flush, &hidden).map_err(build_terminal_error)?;
        Ok(Self { fd, original })
    }
}

impl<Fd: AsFd> Drop for TerminalModeGuard<Fd> {
    fn drop(&mut self) {
        // Nothing useful can be done if restoring fails while unwinding or exiting.
        let _ = termios::tcsetattr(&self.fd, OptionalActions::Flush, &self.original);
    }
}

fn build_terminal_error(errno: rustix::io::Errno) -> Error {
    Error::build_io_error_with_source("Failed to configure terminal input", errno.into())
}

#[cfg(test)]
#[path = "../../../../tests/unit/internal/cli_common_hidden_input_terminal_mode_test.rs"]
mod cli_common_hidden_input_terminal_mode_test;
