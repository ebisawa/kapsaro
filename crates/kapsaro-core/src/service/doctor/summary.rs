// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! What each doctor area sums up to, as data a renderer words for itself.
//! The key and device areas describe local state once; members and secrets describe each workspace.

use std::path::PathBuf;

use time::OffsetDateTime;

use super::ci::DoctorCiReadiness;
use super::finding::DoctorMemberKey;
use super::local_state::LocalStateDiagnostics;
use super::reader::{DoctorKeySource, MemberRoster, ReaderRole, WorkspaceView};
use super::types::{CheckOutcome, DoctorCheck};
use crate::feature::context::expiry::compute_days_remaining;

/// The key the reader reads with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorKeySummary {
    pub source: DoctorKeySource,
    /// Absent when no owner could be named.
    pub member_handle: Option<String>,
    /// Absent when no key is active or the key could not be read.
    pub kid: Option<String>,
    pub expiry: Option<DoctorKeyExpiry>,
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
    /// How many stores the reader can read: with the key from the environment
    /// in that mode, with their own key otherwise. A reader waiting to join
    /// reads none yet.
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
pub(super) fn build_key_summary(
    local: Option<&LocalStateDiagnostics>,
    ci: &DoctorCiReadiness,
) -> DoctorKeySummary {
    if let DoctorCiReadiness::Active { env_key, .. } = ci {
        let identity = env_key.as_ref().ok();
        return DoctorKeySummary {
            source: DoctorKeySource::Environment,
            member_handle: identity.map(|identity| identity.member_handle.clone()),
            kid: identity.map(|identity| identity.kid.clone()),
            expiry: identity.and_then(|identity| build_key_expiry(&identity.expires_at)),
        };
    }
    let active = local.and_then(|local| local.active_key.as_ref());
    let owner = local.and_then(|local| local.owner.as_ref());
    DoctorKeySummary {
        source: DoctorKeySource::Keystore,
        member_handle: owner.map(|owner| owner.as_str().to_string()),
        kid: active.map(|active| active.kid.clone()),
        expiry: (active.and_then(|active| active.expires_at.as_deref())).and_then(build_key_expiry),
    }
}

fn build_key_expiry(expires_at: &str) -> Option<DoctorKeyExpiry> {
    let days_remaining = compute_days_remaining(expires_at, OffsetDateTime::now_utc()).ok()?;
    Some(DoctorKeyExpiry {
        expires_at: expires_at.to_string(),
        days_remaining,
    })
}

pub(super) fn summarize_workspace(
    view: &WorkspaceView,
    reader: &DoctorKeySummary,
) -> DoctorWorkspaceSummary {
    let unreadable = view
        .stores
        .iter()
        .filter_map(|store| {
            let members: Vec<DoctorMemberKey> = (view.roster.active.iter())
                .filter(|member| !store.recipient_kids.contains(&member.key.kid))
                .map(|member| member.key.clone())
                .collect();
            (!members.is_empty()).then(|| DoctorStoreReaders {
                store: store.name.clone(),
                members,
            })
        })
        .collect();
    DoctorWorkspaceSummary {
        workspace: view.target,
        role: view.role,
        members: view.roster.clone(),
        secrets: DoctorSecretsSummary {
            stores: view.discovered,
            unreadable,
            readable: count_readable_stores(view, reader),
        },
    }
}

/// How many of the stores whose signature verified the reader can read.
fn count_readable_stores(view: &WorkspaceView, reader: &DoctorKeySummary) -> usize {
    let stores = view.stores.iter();
    match (view.role, reader.kid.as_deref()) {
        (ReaderRole::Ci, _) => stores.filter(|store| store.env_key_readable).count(),
        (ReaderRole::Incoming, _) | (_, None) => 0,
        (_, Some(kid)) => stores.filter(|store| store.is_readable_by(kid)).count(),
    }
}

/// Read the device summary off the local state permission checks.
pub(super) fn summarize_device(
    home: Option<PathBuf>,
    checks: &[DoctorCheck],
) -> DoctorDeviceSummary {
    let permissions = checks
        .iter()
        .filter(|check| check.id == "local_state.permissions");
    let mut owner_only = Some(true);
    for check in permissions {
        match check.outcome {
            CheckOutcome::Finding(_) => {
                return DoctorDeviceSummary {
                    home,
                    owner_only: Some(false),
                }
            }
            CheckOutcome::NotChecked => owner_only = None,
            CheckOutcome::Ok | CheckOutcome::NotApplicable => {}
        }
    }
    DoctorDeviceSummary { home, owner_only }
}
