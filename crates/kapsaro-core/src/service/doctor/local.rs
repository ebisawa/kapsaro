// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Runs the device.* and key.* checks once for the run, in the order their prerequisites need.
//! Hands the workspace checks the reader, their approvals and the settings it read.

use std::path::{Path, PathBuf};

use crate::io::keystore::access::KeystoreAccess;
use crate::model::identity::MemberHandle;
use crate::service::config::LocalStateSession;
use crate::service::trust::VerifiedLocalTrustStore;
use crate::Result;

use super::ci::{DoctorCiReadiness, DoctorStrictKeyChecking};
use super::device::{
    check_device_config, check_device_files, check_device_home, check_device_residue,
    check_device_runner, check_device_strict, check_device_trust_store, TrustStoreInput,
};
use super::key::{
    build_unused_keystore_checks, check_key_env, check_key_keystore, check_key_member,
    check_key_pair, check_reader_key_expiry, KeystoreInput,
};
use super::keyring::ReaderKeyring;
use super::reader::DoctorKeySource;
use super::summary::DoctorKeyExpiry;
use super::types::{Blockers, DoctorCheckLog, Gate};
use super::workspace::locate_nested_global;

/// What the local state checks need from the caller.
pub(super) struct LocalInput<'a> {
    pub(super) local_state: &'a Result<LocalStateSession>,
    pub(super) member_handle: &'a Result<Option<String>>,
    pub(super) ci: &'a DoctorCiReadiness,
    pub(super) strict: &'a DoctorStrictKeyChecking,
    /// The opened global workspaces. The local state checks do not walk the
    /// tree of one that lies inside the local state root; workspace.target
    /// reports that layout.
    pub(super) global_roots: Vec<&'a Path>,
}

/// What the local state checks read, for the workspace checks and the report.
pub(super) struct LocalReading {
    pub(super) home: Option<PathBuf>,
    pub(super) source: DoctorKeySource,
    /// The reader, when a handle, the keystore or the environment key names them.
    pub(super) owner: Option<String>,
    /// The kid the reader reads with, from key.member or key.env.
    pub(super) reader_kid: Gate<String>,
    /// Whether the reader's own key loaded, which commands that sign and
    /// every read need.
    pub(super) key_pair: Gate<()>,
    pub(super) expiry: Option<DoctorKeyExpiry>,
    /// The approvals device.trust_store verified; none when no record exists.
    pub(super) approvals: Gate<Option<VerifiedLocalTrustStore>>,
    /// Whether config.toml could be read, which a selection taken from it needs.
    pub(super) config: Gate<()>,
    pub(super) strict: DoctorStrictKeyChecking,
    /// The reader's keys as a read takes them, once the key they read with
    /// is known.
    pub(super) keyring: Gate<ReaderKeyring>,
}

/// What the key checks read, in either key mode.
struct KeyReading {
    owner: Option<MemberHandle>,
    /// The member whose trust store the reader reads with.
    trust_owner: Gate<MemberHandle>,
    access: Option<KeystoreAccess>,
    reader_kid: Gate<String>,
    /// key.pair's reading, whose failure explains a missing signer key.
    key_pair: Gate<()>,
    expires_at: Gate<String>,
    keyring: Gate<ReaderKeyring>,
}

pub(super) fn collect_local_state(log: &mut DoctorCheckLog, input: LocalInput<'_>) -> LocalReading {
    let home = check_device_home(log, input.local_state);
    let nested = collect_nested_globals(&input);
    let nested: Vec<&Path> = nested.iter().map(PathBuf::as_path).collect();
    check_device_files(log, &home, &nested);
    let config = check_device_config(log, &home);
    check_device_residue(log, &home, &nested);
    let key = match input.ci {
        DoctorCiReadiness::Inactive => {
            collect_keystore_key(log, &home, &config, input.member_handle)
        }
        DoctorCiReadiness::Active { .. } => collect_env_key(log, &home, input.ci),
    };
    let expiry = check_reader_key_expiry(log, &key.expires_at);
    let trust = TrustStoreInput {
        owner: key.trust_owner.clone(),
        keystore: key.access.as_ref(),
        key_pair: key.key_pair.clone(),
    };
    let approvals = check_device_trust_store(log, &home, trust);
    log.record(check_device_strict(input.strict));
    log.record(check_device_runner(matches!(
        input.ci,
        DoctorCiReadiness::Active { .. }
    )));
    LocalReading {
        home: input
            .local_state
            .as_ref()
            .ok()
            .map(|state| state.base_dir().to_path_buf()),
        source: input.ci.key_source(),
        owner: key.owner.map(MemberHandle::into_string),
        reader_kid: key.reader_kid,
        key_pair: key.key_pair,
        expiry,
        approvals,
        config,
        strict: input.strict.clone(),
        keyring: key.keyring,
    }
}

/// The global workspaces that lie inside the local state root, whose trees
/// the local state checks leave unwalked, each spelled below the root.
fn collect_nested_globals(input: &LocalInput<'_>) -> Vec<PathBuf> {
    let Ok(session) = input.local_state else {
        return Vec::new();
    };
    (input.global_roots.iter())
        .filter_map(|root| locate_nested_global(root, session.base_dir()))
        .collect()
}

fn collect_keystore_key(
    log: &mut DoctorCheckLog,
    home: &Gate<&LocalStateSession>,
    config: &Gate<()>,
    member_handle: &Result<Option<String>>,
) -> KeyReading {
    let input = KeystoreInput {
        home,
        config,
        member_handle,
    };
    let keystore = check_key_keystore(log, input);
    let active = check_key_member(log, &keystore);
    let pair = check_key_pair(log, &active, keystore.access.as_ref());
    let _ = check_key_env(log, &DoctorCiReadiness::Inactive);
    let signing = (pair.as_ref().ok()).map(|pair| pair.signing_public_key.clone());
    let keyring = match (&active, &keystore.access) {
        (Ok(active), Some(access)) => {
            let (owner, kid) = (active.owner.clone(), active.kid.to_string());
            ReaderKeyring::from_keystore(owner, kid, signing, access.clone())
                .map_err(|_| Blockers::none())
        }
        (Err(blockers), _) => Err(blockers.clone()),
        (Ok(_), None) => Err(Blockers::none()),
    };
    KeyReading {
        trust_owner: (keystore.gate.clone())
            .or_else(|blockers| keystore.owner.clone().ok_or(blockers)),
        owner: keystore.owner,
        access: keystore.access,
        reader_kid: active.map(|active| active.kid.into_string()),
        key_pair: pair.as_ref().map(drop).map_err(Clone::clone),
        expires_at: pair.map(|pair| pair.expires_at),
        keyring,
    }
}

/// The key from the environment names its own member; the keystore is opened
/// quietly, since verifying an existing trust store needs the signer's key.
/// A read with the environment key takes only that key for the reader's own,
/// whatever the keystore holds.
fn collect_env_key(
    log: &mut DoctorCheckLog,
    home: &Gate<&LocalStateSession>,
    ci: &DoctorCiReadiness,
) -> KeyReading {
    log.extend(build_unused_keystore_checks());
    let identity = check_key_env(log, ci);
    let access = (home.as_ref().ok())
        .and_then(|session| session.home())
        .and_then(|root| KeystoreAccess::open_from_anchored_home(root).ok());
    let trust_owner = identity
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|identity| {
            MemberHandle::try_from(identity.member_handle.as_str()).map_err(|_| Blockers::none())
        });
    let keyring = (identity.as_ref().map_err(Clone::clone)).and_then(|identity| {
        ReaderKeyring::from_environment(identity).map_err(|_| Blockers::none())
    });
    KeyReading {
        owner: trust_owner.as_ref().ok().cloned(),
        trust_owner,
        access,
        keyring,
        reader_kid: identity
            .as_ref()
            .map(|identity| identity.kid.clone())
            .map_err(Clone::clone),
        key_pair: identity.as_ref().map(drop).map_err(Clone::clone),
        expires_at: identity.map(|identity| identity.expires_at),
    }
}
