// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Remove a reviewed file under the caller's lock.
//! Keep any unexpected replacement recoverable, including when the name is taken again.

use super::relative::{
    remove_file_at, rename_child_noreplace_unsynced_at, sync_directory_at,
    unique_write_staging_name, DirectoryFd, RemovedEntry,
};
use super::snapshot::RegularFileSnapshot;
use crate::{Error, Result};

#[must_use]
pub(crate) enum SnapshotRemoval {
    Changed,
    QuarantineFailed(Error),
    Unverified {
        reason: Mismatch,
        restoration: Restoration,
    },
    Unlink {
        quarantine: String,
        result: Result<RemovedEntry>,
    },
}

pub(crate) enum Mismatch {
    Replaced,
    Unreadable(Error),
}

pub(crate) enum Restoration {
    Restored,
    Unpersisted(Error),
    Failed { quarantine: String, error: Error },
}

/// A rename can race a replacement just as an unlink can. Recheck the moved
/// entry before unlinking it and never overwrite a new arrival during recovery.
pub(crate) fn remove_reviewed_file_at<D: DirectoryFd>(
    dir: &D,
    name: &str,
    reviewed: &RegularFileSnapshot,
) -> Result<SnapshotRemoval> {
    if !reviewed.still_holds(dir, name)? {
        return Ok(SnapshotRemoval::Changed);
    }
    let quarantine = unique_write_staging_name(name);
    run_pre_quarantine_hook();
    if let Err(error) = rename_child_noreplace_unsynced_at(dir, name, &quarantine) {
        return Ok(SnapshotRemoval::QuarantineFailed(error));
    }
    run_post_quarantine_hook();
    let reason = match reviewed.still_holds(dir, &quarantine) {
        Ok(true) => {
            return Ok(SnapshotRemoval::Unlink {
                result: remove_file_at(dir, &quarantine),
                quarantine,
            });
        }
        Ok(false) => Mismatch::Replaced,
        Err(error) => Mismatch::Unreadable(error),
    };
    let restoration = match rename_child_noreplace_unsynced_at(dir, &quarantine, name) {
        Err(error) => Restoration::Failed { quarantine, error },
        Ok(()) => match sync_directory_at(dir) {
            Ok(()) => Restoration::Restored,
            Err(error) => Restoration::Unpersisted(error),
        },
    };
    Ok(SnapshotRemoval::Unverified {
        reason,
        restoration,
    })
}

// Fault-injection seams. They bracket the rename that moves the confirmed
// document aside: the first runs once that document has been matched against
// its name, which is the window a concurrent replacement has to slip through,
// and the second runs once the rename has taken whatever stood there, which is
// the only point from which the name can be occupied again before the restore
// tries to give it back. Only a call point inside the production flow reaches
// either window, so the seams live here and compile out of production builds.
#[cfg(test)]
thread_local! {
    static PRE_QUARANTINE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static POST_QUARANTINE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_pre_quarantine_hook() {
    PRE_QUARANTINE_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(not(test))]
fn run_pre_quarantine_hook() {}

#[cfg(test)]
fn run_post_quarantine_hook() {
    POST_QUARANTINE_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(not(test))]
fn run_post_quarantine_hook() {}

#[cfg(test)]
pub(crate) fn set_pre_quarantine_hook(hook: impl FnOnce() + 'static) {
    PRE_QUARANTINE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(test)]
pub(crate) fn set_post_quarantine_hook(hook: impl FnOnce() + 'static) {
    POST_QUARANTINE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}
