// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! What each doctor area sums up to, as data a renderer words for itself.
//! The key and device areas describe local state once; members and secrets describe each workspace.

use std::path::PathBuf;

use super::catalog::CheckId;
use super::finding::{DoctorFinding, DoctorMemberKey};
use super::local::LocalReading;
use super::reader::{DoctorKeySource, MemberRoster, ReaderRole, WorkspaceView};
use super::types::{CheckOutcome, DoctorCheck};

/// The key the reader reads with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorKeySummary {
    pub source: DoctorKeySource,
    /// Absent when no owner could be named.
    pub member_handle: Option<String>,
    /// Absent when no key is active or the key could not be read.
    pub kid: Option<String>,
    pub expiry: Option<DoctorKeyExpiry>,
    /// Whether the active key is known but its files keep it from loading.
    pub unloadable: bool,
}

/// When the reader's key expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorKeyExpiry {
    pub expires_at: String,
    /// Whole days left, rounded down: zero while less than a day is left,
    /// and negative once the key has expired.
    pub days_remaining: i64,
}

/// The local state on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorDeviceSummary {
    /// The local state root, when it could be resolved.
    pub home: Option<PathBuf>,
    /// Whether every local state entry is reachable by its owner alone;
    /// absent when the permissions were not checked.
    pub owner_only: Option<bool>,
}

/// One opened workspace, with the reader's standing in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorWorkspaceSummary {
    /// The target the workspace is listed under in the report.
    pub workspace: usize,
    pub role: ReaderRole,
    pub members: MemberRoster,
    pub secrets: DoctorSecretsSummary,
}

/// The stores one workspace holds and who cannot read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorSecretsSummary {
    pub stores: usize,
    /// Stores that leave out some active members, with the members left out.
    pub unreadable: Vec<DoctorStoreReaders>,
    /// How many stores the reader can read, with the key from the
    /// environment in that mode and with their own key otherwise, whether
    /// or not they are a member.
    pub readable: usize,
}

/// One store and the active members who cannot read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorStoreReaders {
    pub store: String,
    pub members: Vec<DoctorMemberKey>,
}

/// Name the key the reader reads with: the one in KAPSARO_PRIVATE_KEY when
/// that is set, the owner's active key otherwise.
pub(super) fn build_key_summary(local: &LocalReading) -> DoctorKeySummary {
    DoctorKeySummary {
        source: local.source,
        member_handle: local.owner.clone(),
        kid: local.reader_kid.as_ref().ok().cloned(),
        expiry: local.expiry.clone(),
        unloadable: local.reader_kid.is_ok() && local.key_pair.is_err(),
    }
}

pub(super) fn summarize_workspace(view: &WorkspaceView) -> DoctorWorkspaceSummary {
    let unreadable = (view.stores.iter())
        .filter(|store| !store.left_out.is_empty())
        .map(|store| DoctorStoreReaders {
            store: store.name.clone(),
            members: store.left_out.clone(),
        })
        .collect();
    DoctorWorkspaceSummary {
        workspace: view.target,
        role: view.role,
        members: view.roster.clone(),
        secrets: DoctorSecretsSummary {
            stores: view.discovered,
            unreadable,
            readable: view.count_readable_stores(),
        },
    }
}

/// Read the device summary off device.files: owner-only when every entry it
/// reached is, unknown when it did not reach them all.
pub(super) fn summarize_device(
    home: Option<PathBuf>,
    checks: &[DoctorCheck],
) -> DoctorDeviceSummary {
    let files = checks
        .iter()
        .filter(|check| check.id == CheckId::DeviceFiles);
    let mut owner_only = Some(true);
    for check in files {
        match check.outcome {
            CheckOutcome::Finding(DoctorFinding::Issue(_)) => {
                return DoctorDeviceSummary {
                    home,
                    owner_only: Some(false),
                }
            }
            CheckOutcome::NotChecked | CheckOutcome::NotApplicable => owner_only = None,
            CheckOutcome::Ok | CheckOutcome::Finding(DoctorFinding::Note(_)) => {}
        }
    }
    DoctorDeviceSummary { home, owner_only }
}
