// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests that the terminal mode guard hides input and restores the original mode on a PTY.

use std::fs::{File, OpenOptions};
use std::os::fd::OwnedFd;

use super::TerminalModeGuard;
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, InputModes, LocalModes, SpecialCodeIndex, Termios};

/// Open a PTY pair; the master must stay alive while the slave is in use.
fn setup_pty_pair() -> (OwnedFd, File) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let path = ptsname(&master, Vec::new()).unwrap();
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path.to_str().unwrap())
        .unwrap();
    (master, slave)
}

fn load_terminal_mode(file: &File) -> Termios {
    tcgetattr(file).unwrap()
}

#[test]
fn test_guard_disables_echo_canonical_signal_and_flow_control_modes_while_held() {
    let (_master, slave) = setup_pty_pair();
    let hidden = LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG | LocalModes::IEXTEN;
    assert!(load_terminal_mode(&slave)
        .local_modes
        .contains(LocalModes::ECHO));

    let guard = TerminalModeGuard::try_new(slave.try_clone().unwrap()).unwrap();
    let during = load_terminal_mode(&slave);

    assert!(!during.local_modes.intersects(hidden));
    assert!(!during.input_modes.contains(InputModes::IXON));
    assert_eq!(during.special_codes[SpecialCodeIndex::VMIN], 1);
    assert_eq!(during.special_codes[SpecialCodeIndex::VTIME], 0);
    drop(guard);
}

#[test]
fn test_guard_restores_the_original_mode_on_drop() {
    let (_master, slave) = setup_pty_pair();
    let before = load_terminal_mode(&slave);

    drop(TerminalModeGuard::try_new(slave.try_clone().unwrap()).unwrap());

    let after = load_terminal_mode(&slave);
    assert_eq!(after.local_modes, before.local_modes);
    assert_eq!(after.input_modes, before.input_modes);
    assert_eq!(
        after.special_codes[SpecialCodeIndex::VMIN],
        before.special_codes[SpecialCodeIndex::VMIN]
    );
    assert_eq!(
        after.special_codes[SpecialCodeIndex::VTIME],
        before.special_codes[SpecialCodeIndex::VTIME]
    );
}
