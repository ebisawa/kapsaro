// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! device.* checks: the local state root, its files, configuration, residue, trust store and settings.
//! The root is opened once by device.home, and every later check reads through what it opened.

pub(super) mod residue;

use std::path::Path;

use crate::error::codes::{
    LOCAL_KEYSTORE_MISSING_RECOVERY, LOCAL_STATE_ANCESTOR_OWNER_RULE,
    LOCAL_STATE_PATH_UNSAFE_RECOVERY, LOCAL_STATE_PERMISSIONS_RULE,
    TRUST_SIGNER_KEY_MISSING_RECOVERY,
};
use crate::io::keystore::access::KeystoreAccess;
use crate::io::keystore::paths::{get_keystore_root_from_base, is_private_key_file_path};
use crate::io::trust::paths::{get_trust_store_file_path, TRUST_DIR_NAME};
use crate::model::identity::MemberHandle;
use crate::service::config::LocalStateSession;
use crate::service::trust::store::load_verified_local_trust_store;
use crate::service::trust::VerifiedLocalTrustStore;
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::permission::{
    collect_local_state_tree_violations, walk_local_state_ancestry, LocalStateAncestryScan,
};
use crate::support::fs::relative::open_optional_child_dir;
use crate::support::fs::relative::DirectoryFd;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, ErrorKind};

use super::catalog::CheckId;
use super::ci::DoctorStrictKeyChecking;
use super::files::{
    build_ancestor_owner_check, build_local_file_check, collect_unusable_paths,
    find_unusable_entries,
};
use super::finding::{DeviceIssue, DoctorNoteKind, TrustStoreFault};
use super::format_one_line;
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};

const LOCAL_STATE: &str = "local state";

/// device.home: resolve and open the local state root.
///
/// A root that does not exist yet holds nothing to judge and is not a fault;
/// the checks that need a key say what is missing. A root that cannot be
/// resolved or opened safely stops every local state check after it.
pub(super) fn check_device_home<'a>(
    log: &mut DoctorCheckLog,
    local_state: &'a crate::Result<LocalStateSession>,
) -> Gate<&'a LocalStateSession> {
    let session = match local_state {
        Ok(session) => session,
        Err(error) => return log.record_gate(build_unresolvable_home_check(error), None),
    };
    let subject = DoctorSubject::Path(format_path_relative_to_cwd(session.base_dir()));
    let message = match session.home() {
        Some(_) => "Local state root is open",
        None => "Local state root does not exist yet",
    };
    log.record_gate(
        DoctorCheck::ok(CheckId::DeviceHome, subject, message),
        Some(session),
    )
}

/// A root that could not be resolved names the route out of an unsafe path
/// when the failure came from the filesystem.
fn build_unresolvable_home_check(error: &Error) -> DoctorCheck {
    let rule = match error.kind() {
        ErrorKind::Io | ErrorKind::InvalidOperation => error
            .recovery()
            .or_else(|| error.rule())
            .or(Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY)),
        _ => error.recovery().or_else(|| error.rule()),
    };
    DoctorCheck::issue(
        CheckId::DeviceHome,
        DeviceIssue::LocalStateUnresolvable,
        DoctorSubject::General(LOCAL_STATE.to_string()),
        "Local state root could not be resolved or opened",
    )
    .with_reason(error.format_user_message())
    .with_rule(rule)
}

/// device.files: judge every entry below the root and every directory above it.
///
/// The ancestry is inspected even when the root does not exist, because a
/// directory another user can write is why the root may be missing or wrong.
/// A global workspace nested inside the root is left to workspace.files, so
/// each entry is judged once.
pub(super) fn check_device_files(
    log: &mut DoctorCheckLog,
    home: &Gate<&LocalStateSession>,
    nested: &[&Path],
) {
    let session = match home {
        Ok(session) => *session,
        Err(blockers) => {
            let subject = DoctorSubject::General(LOCAL_STATE.to_string());
            let _: Gate<()> = log.record_blocked(CheckId::DeviceFiles, subject, blockers.clone());
            return;
        }
    };
    let base_dir = session.base_dir();
    let recorded = log.checks().len();
    log.extend(collect_ancestry_checks(base_dir));
    match session.home() {
        Some(root) => log.extend(collect_tree_checks(root, nested)),
        None => log.extend([DoctorCheck::not_applicable(
            CheckId::DeviceFiles,
            DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
            "Local state root does not exist yet, so it holds no entry",
        )]),
    }
    if log.checks().len() == recorded {
        log.extend([DoctorCheck::ok(
            CheckId::DeviceFiles,
            DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
            "Local state entries are owner-only",
        )]);
    }
}

fn collect_ancestry_checks(base_dir: &Path) -> Vec<DoctorCheck> {
    build_ancestry_checks(base_dir, walk_local_state_ancestry(base_dir))
}

/// The ancestors another user can write, those a third account owns, and
/// whatever the walk up to the root could not read.
pub(super) fn build_ancestry_checks(
    base_dir: &Path,
    scan: std::result::Result<LocalStateAncestryScan, String>,
) -> Vec<DoctorCheck> {
    let scan = match scan {
        Ok(scan) => scan,
        Err(reason) => {
            let subject = DoctorSubject::Path(format_path_relative_to_cwd(base_dir));
            let message = "Local state ancestry could not be resolved";
            return vec![
                DoctorCheck::not_checked(CheckId::DeviceFiles, subject, message)
                    .with_reason(reason)
                    .with_rule(Some(LOCAL_STATE_PERMISSIONS_RULE)),
            ];
        }
    };
    let mut checks: Vec<DoctorCheck> = (scan.violations.iter())
        .map(|violation| build_local_file_check(violation, false))
        .collect();
    match &scan.unreadable {
        // An ancestor the walk could not stat may be the one somebody else
        // owns, so the owners are not answered from the part it did reach.
        Some(reason) => checks.push(
            DoctorCheck::not_checked(
                CheckId::DeviceFiles,
                DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
                "Local state ancestor ownership was not checked",
            )
            .with_reason(reason.as_str())
            .with_rule(Some(LOCAL_STATE_ANCESTOR_OWNER_RULE)),
        ),
        None => checks.extend(
            (scan.owners.iter())
                .map(|owner| build_ancestor_owner_check(owner.path(), owner.owner())),
        ),
    }
    checks
}

/// Every entry below the root, graded; a private key file by the rule its
/// loader refuses it under.
fn collect_tree_checks(root: &AnchoredDir, nested: &[&Path]) -> Vec<DoctorCheck> {
    let keystore_root = get_keystore_root_from_base(root.path());
    let in_workspace = |path: &Path| nested.iter().any(|workspace| path.starts_with(workspace));
    (collect_local_state_tree_violations(root).iter())
        .filter(|violation| !in_workspace(violation.path()))
        .map(|violation| {
            let private_key = is_private_key_file_path(&keystore_root, violation.path());
            build_local_file_check(violation, private_key)
        })
        .collect()
}

/// device.config: whether config.toml reads as settings.
///
/// A missing file is the defaults. A file device.files found unsafe is not
/// read, and the area points at that finding instead.
pub(super) fn check_device_config(
    log: &mut DoctorCheckLog,
    home: &Gate<&LocalStateSession>,
) -> Gate<()> {
    let session = match home {
        Ok(session) => *session,
        Err(blockers) => {
            let subject = DoctorSubject::General("config.toml".to_string());
            return log.record_blocked(CheckId::DeviceConfig, subject, blockers.clone());
        }
    };
    let path = session.base_dir().join("config.toml");
    let shown = format_path_relative_to_cwd(&path);
    let unusable = find_unusable_entries(log.checks(), &path);
    if !unusable.is_empty() {
        let subject = DoctorSubject::Path(shown);
        return log.record_blocked(
            CheckId::DeviceConfig,
            subject,
            Blockers::from_indexes(unusable),
        );
    }
    let check = build_configuration_check(&path, session.load_config().map(drop));
    let usable = check.issue_kind().is_none().then_some(());
    log.record_gate(check, usable)
}

pub(super) fn build_configuration_check(path: &Path, loaded: crate::Result<()>) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    match loaded {
        Ok(()) => DoctorCheck::ok(
            CheckId::DeviceConfig,
            DoctorSubject::Path(shown),
            "Configuration can be read",
        ),
        Err(error) => DoctorCheck::issue(
            CheckId::DeviceConfig,
            DeviceIssue::ConfigInvalid {
                path: shown.clone(),
            },
            DoctorSubject::Path(shown),
            "Configuration could not be loaded",
        )
        .with_reason(format_one_line(error.format_user_message()))
        .with_rule(error.recovery().or_else(|| error.rule())),
    }
}

/// device.residue: entries an interrupted write left behind.
///
/// A root device.files found unusable is not searched: what lies below it is
/// whatever the account controlling it put there, so a name shaped like a
/// staged write is no unfinished write of the reader's to remove.
pub(super) fn check_device_residue(log: &mut DoctorCheckLog, home: &Gate<&LocalStateSession>) {
    let session = match home {
        Ok(session) => *session,
        Err(blockers) => {
            let subject = DoctorSubject::General(LOCAL_STATE.to_string());
            let _: Gate<()> = log.record_blocked(CheckId::DeviceResidue, subject, blockers.clone());
            return;
        }
    };
    let unusable_root = find_unusable_entries(log.checks(), session.base_dir());
    if !unusable_root.is_empty() {
        let subject = DoctorSubject::Path(format_path_relative_to_cwd(session.base_dir()));
        let blockers = Blockers::from_indexes(unusable_root);
        let _: Gate<()> = log.record_blocked(CheckId::DeviceResidue, subject, blockers);
        return;
    }
    match session.home() {
        Some(root) => {
            let unusable = collect_unusable_paths(log.checks());
            log.extend(residue::check_local_state_write_residue(root, &unusable))
        }
        None => log.extend([residue::build_no_residue_check(session.base_dir())]),
    }
}

/// What device.trust_store reads besides the opened root.
pub(super) struct TrustStoreInput<'a> {
    /// The member whose trust store the reader reads with.
    pub(super) owner: Gate<MemberHandle>,
    /// The keystore that holds the signer's public key, when one opened.
    pub(super) keystore: Option<&'a KeystoreAccess>,
    /// Whether key.pair, or key.env for a key from the environment, read the
    /// reader's key; the record is signed with it.
    pub(super) key_pair: Gate<()>,
}

/// device.trust_store: whether the reader's approval record verifies.
///
/// No record yet approves nobody, which is not a fault. The record is read
/// only once the reader's own key is, since it is that key's signature.
pub(super) fn check_device_trust_store(
    log: &mut DoctorCheckLog,
    home: &Gate<&LocalStateSession>,
    input: TrustStoreInput<'_>,
) -> Gate<Option<VerifiedLocalTrustStore>> {
    let subject = DoctorSubject::General("trust store".to_string());
    let (session, owner) = match (home, &input.key_pair, &input.owner) {
        (Err(blockers), _, _) | (_, Err(blockers), _) | (_, _, Err(blockers)) => {
            return log.record_blocked(CheckId::DeviceTrustStore, subject, blockers.clone())
        }
        (Ok(session), Ok(()), Ok(owner)) => (*session, owner),
    };
    let path = get_trust_store_file_path(session.base_dir(), owner);
    let unusable = find_unusable_entries(log.checks(), &path);
    if !unusable.is_empty() {
        let subject = DoctorSubject::Path(format_path_relative_to_cwd(&path));
        return log.record_blocked(
            CheckId::DeviceTrustStore,
            subject,
            Blockers::from_indexes(unusable),
        );
    }
    let Some(root) = session.home() else {
        return log.record_gate(build_missing_trust_store_check(&path), Some(None));
    };
    match load_trust_store(root, owner, input.keystore) {
        Ok(store) => {
            let check = match store {
                Some(_) => build_verified_trust_store_check(&path),
                None => build_missing_trust_store_check(&path),
            };
            log.record_gate(check, Some(store))
        }
        Err(error) => log.record_gate(build_trust_store_failure_check(&path, &error), None),
    }
}

fn load_trust_store(
    root: &AnchoredDir,
    owner: &MemberHandle,
    keystore: Option<&KeystoreAccess>,
) -> crate::Result<Option<VerifiedLocalTrustStore>> {
    let trust_dir = open_optional_child_dir(root, TRUST_DIR_NAME)?;
    let loaded =
        load_verified_local_trust_store(root, trust_dir.as_ref(), owner.clone(), keystore)?;
    Ok(loaded.map(|loaded| loaded.into_store()))
}

pub(super) fn build_trust_store_failure_check(path: &Path, error: &Error) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    DoctorCheck::issue(
        CheckId::DeviceTrustStore,
        DeviceIssue::TrustStoreUnverifiable {
            path: shown.clone(),
            fault: detect_trust_store_fault(error),
        },
        DoctorSubject::Path(shown),
        "Local trust store cannot be verified",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

/// Tell why the store could not be verified, by the recovery route the error
/// names; that namespace is attached as the route out of this very failure.
fn detect_trust_store_fault(error: &Error) -> TrustStoreFault {
    match error.recovery() {
        Some(LOCAL_KEYSTORE_MISSING_RECOVERY) => TrustStoreFault::KeystoreMissing,
        Some(TRUST_SIGNER_KEY_MISSING_RECOVERY) => TrustStoreFault::SignerKeyMissing,
        Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY) => TrustStoreFault::UnsafePath,
        _ => TrustStoreFault::Invalid,
    }
}

pub(super) fn build_verified_trust_store_check(path: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        CheckId::DeviceTrustStore,
        DoctorSubject::Path(format_path_relative_to_cwd(path)),
        "Local trust store is present and verified",
    )
}

/// No record approves nobody yet; members still to approve are each
/// workspace's approval issue, so the record itself is fine.
pub(super) fn build_missing_trust_store_check(path: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        CheckId::DeviceTrustStore,
        DoctorSubject::Path(format_path_relative_to_cwd(path)),
        "No local trust store yet, so no member is approved",
    )
}

/// device.strict: the value of KAPSARO_STRICT_KEY_CHECKING.
pub(super) fn check_device_strict(strict: &DoctorStrictKeyChecking) -> DoctorCheck {
    let subject = DoctorSubject::Environment("KAPSARO_STRICT_KEY_CHECKING".to_string());
    match strict {
        DoctorStrictKeyChecking::Enabled => {
            DoctorCheck::ok(CheckId::DeviceStrict, subject, "Strict key checking is on")
        }
        DoctorStrictKeyChecking::Disabled => DoctorCheck::note(
            CheckId::DeviceStrict,
            DoctorNoteKind::StrictKeyCheckingOff,
            subject,
            "Strict key checking is off, so reads do not ask to approve keys",
        ),
        DoctorStrictKeyChecking::Invalid(reason) => DoctorCheck::issue(
            CheckId::DeviceStrict,
            DeviceIssue::StrictKeyCheckingInvalid,
            subject,
            "Strict key checking is set to a value that cannot be read",
        )
        .with_reason(reason.as_str()),
    }
}

/// device.runner: whether the CI context is trusted cannot be proven from the
/// environment, so a runner is reminded to check it.
pub(super) fn check_device_runner(env_key_mode: bool) -> DoctorCheck {
    let subject = DoctorSubject::General("CI platform".to_string());
    if !env_key_mode {
        return DoctorCheck::not_applicable(
            CheckId::DeviceRunner,
            subject,
            "No key comes from KAPSARO_PRIVATE_KEY",
        );
    }
    DoctorCheck::note(
        CheckId::DeviceRunner,
        DoctorNoteKind::CiTrustUnproven,
        subject,
        "doctor cannot prove the CI runner, ref, or workflow is trusted",
    )
}
