// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Local keystore and trust store diagnostics for the doctor command.
//! Opens local state once and reuses that capability across every check.

pub(super) mod permissions;
pub(super) mod staging;

use std::path::Path;

use time::OffsetDateTime;

use crate::error::codes::{
    LOCAL_KEYSTORE_MISSING_RECOVERY, LOCAL_STATE_PATH_UNSAFE_RECOVERY,
    LOCAL_STATE_PRIVATE_KEY_EXPOSED_RECOVERY, TRUST_SIGNER_KEY_MISSING_RECOVERY,
};
use crate::feature::context::expiry::{check_key_expiry, KeyExpiryStatus};
use crate::feature::member::verification::derive_member_handle_from_path;
use crate::io::keystore::access::KeystoreAccess;
use crate::io::keystore::paths::{
    get_keystore_root_from_base, get_private_key_file_path_from_root,
    get_public_key_file_path_from_root,
};
use crate::io::trust::paths::{get_trust_store_dir, get_trust_store_file_path, TRUST_DIR_NAME};
use crate::io::workspace::members::{open_member_documents_at, MemberDocuments, MemberStatus};
use crate::model::identity::{Kid, MemberHandle};
use crate::model::public_key::PublicKey;
use crate::model::trust_store::{KnownKey, TrustStoreProtected};
use crate::service::config::LocalStateSession;
use crate::service::trust::store::load_verified_local_trust_store;
use crate::service::trust::VerifiedLocalTrustStore;
use crate::support::display::format_path_for_message;
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::relative::open_optional_child_dir;
use crate::support::kid::format_kid_half_display_lossy;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, ErrorKind, Result};
use tracing::debug;

use super::finding::{
    DeviceIssue, DoctorArea, DoctorMemberKey, KeyIssue, MemberIssue, TrustStoreFault,
};
use super::types::{DoctorCheck, DoctorSubject, LocalStateHome};

/// Where the reader's key comes from, which decides whether the keystore is diagnosed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeySource {
    Keystore,
    /// KAPSARO_PRIVATE_KEY supplies the key, so the keystore is not used.
    Environment,
}

pub(super) struct LocalStateDiagnostics {
    pub(super) approvals: ApprovalBasis,
    pub(super) checks: Vec<DoctorCheck>,
    pub(super) owner: Option<MemberHandle>,
    pub(super) keystore: Option<KeystoreAccess>,
    pub(super) home: LocalStateHome,
    /// The owner's active key, when one is configured.
    pub(super) active_key: Option<ActiveKeyFacts>,
}

/// The owner's active key as the keystore names it.
pub(super) struct ActiveKeyFacts {
    pub(super) kid: String,
    /// Absent when the public key could not be read.
    pub(super) expires_at: Option<String>,
}

/// The keystore checks for the owner and the active key they found.
struct MemberKeystoreDiagnosis {
    checks: Vec<DoctorCheck>,
    active_key: Option<ActiveKeyFacts>,
}

impl MemberKeystoreDiagnosis {
    fn without_key(checks: Vec<DoctorCheck>) -> Self {
        Self {
            checks,
            active_key: None,
        }
    }
}

/// What each workspace's active members are judged approved against.
pub(super) enum ApprovalBasis {
    /// The verified local trust store.
    Verified(Box<VerifiedLocalTrustStore>),
    /// No local trust store exists yet, so no member besides the owner is approved.
    NoTrustStore,
    /// No local trust store exists, and the key from the environment reads
    /// without one, so no approval of the active members is asked for.
    NotUsed,
    /// Approvals cannot be judged: no owner, or a store that could not be verified.
    Unavailable,
}

impl ApprovalBasis {
    /// The approved keys to judge the active members against, when they are judged.
    pub(super) fn known_keys(&self) -> Option<&[KnownKey]> {
        match self {
            Self::Verified(store) => Some(store.known_keys()),
            Self::NoTrustStore => Some(&[]),
            Self::NotUsed | Self::Unavailable => None,
        }
    }
}

impl LocalStateDiagnostics {
    /// Diagnostics that stopped before an owner could be named.
    fn without_owner(
        checks: Vec<DoctorCheck>,
        keystore: Option<KeystoreAccess>,
        home: LocalStateHome,
    ) -> Self {
        Self {
            approvals: ApprovalBasis::Unavailable,
            checks,
            owner: None,
            keystore,
            home,
            active_key: None,
        }
    }
}

/// Open the keystore root and report what the opening itself found.
///
/// The keystore is opened even when the key comes from the environment,
/// because verifying an existing trust store needs the owner's public key.
/// Only the report about the keystore changes: it is not in use.
fn check_keystore_layout(
    session: &LocalStateSession,
    keystore_root: &Path,
    key_source: KeySource,
) -> (Vec<DoctorCheck>, Option<KeystoreAccess>, LocalStateHome) {
    let mut checks = vec![build_paths_resolved_check(keystore_root)];
    let (root_check, access, home) = check_keystore_root(session, keystore_root);
    run_post_keystore_open_hook(access.as_ref());
    match key_source {
        KeySource::Keystore => {
            checks.push(root_check);
            checks.extend(
                access
                    .as_ref()
                    .and_then(|access| check_ignored_keystore_root_entries(keystore_root, access)),
            );
        }
        KeySource::Environment => {
            checks.push(build_unused_keystore_check("keystore.root", keystore_root));
        }
    }
    (checks, access, home)
}

pub(super) fn check_local_state(
    session: &LocalStateSession,
    member_handle: &Result<Option<String>>,
    key_source: KeySource,
) -> Result<LocalStateDiagnostics> {
    let base_dir = session.base_dir();
    let keystore_root = get_keystore_root_from_base(base_dir);
    log_local_state_start(base_dir, &keystore_root);

    let (mut checks, access, home) = check_keystore_layout(session, &keystore_root, key_source);
    checks.push(check_configuration(session));
    checks.extend(collect_home_scoped_checks(base_dir, &home));

    let owner = match resolve_diagnostic_owner(
        base_dir,
        &keystore_root,
        member_handle,
        key_source,
        access.as_ref(),
    ) {
        OwnerResolution::Resolved(owner) => owner,
        OwnerResolution::Unavailable(check) => {
            checks.push(*check);
            return Ok(LocalStateDiagnostics::without_owner(checks, access, home));
        }
    };
    log_resolved_owner(owner.as_str());
    let keystore =
        collect_member_keystore_checks(access.as_ref(), &owner, &keystore_root, key_source);
    checks.extend(keystore.checks);
    Ok(LocalStateDiagnostics {
        approvals: ApprovalBasis::Unavailable,
        checks,
        owner: Some(owner),
        keystore: access,
        home,
        active_key: keystore.active_key,
    })
}

fn check_configuration(session: &LocalStateSession) -> DoctorCheck {
    build_configuration_check(
        &session.base_dir().join("config.toml"),
        session.load_config().map(drop),
    )
}

pub(super) fn build_configuration_check(config_path: &Path, loaded: Result<()>) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(config_path);
    match loaded {
        Ok(()) => DoctorCheck::ok(
            "config.validation",
            DoctorArea::Device,
            DoctorSubject::Path(shown),
            "Configuration is valid",
        ),
        Err(error) => DoctorCheck::issue(
            "config.validation",
            DeviceIssue::ConfigInvalid {
                path: shown.clone(),
            },
            DoctorSubject::Path(shown),
            "Configuration could not be loaded",
        )
        .with_reason(error.format_user_message())
        .with_rule(error.recovery().or_else(|| error.rule())),
    }
}

/// Everything the local state root can be judged on without an owner, which
/// holds whether or not one turns out to be resolvable, so it is collected
/// before the owner is looked for.
fn collect_home_scoped_checks(base_dir: &Path, home: &LocalStateHome) -> Vec<DoctorCheck> {
    // The permission verdict and the ancestor-ownership finding are two
    // readings of the same directories, so the chain is walked once here and
    // handed to both.
    let ancestry = permissions::LocalStateAncestry::walk(base_dir);
    let mut checks = permissions::check_local_state_permissions(base_dir, home, &ancestry);
    checks.extend(permissions::check_local_state_ancestor_owner(
        base_dir, &ancestry,
    ));
    checks.extend(staging::check_local_state_write_residue(home));
    checks
}

/// Owner resolution result, where every failure becomes a reported check so the
/// remaining diagnostics still run.
enum OwnerResolution {
    Resolved(MemberHandle),
    Unavailable(Box<DoctorCheck>),
}

/// Name the diagnosed owner from the handle the caller resolved, or from the
/// keystore when it holds exactly one member.
///
/// The single-member fallback is a rule of the diagnosis itself: it has to read
/// the keystore directory this run already opened safely, so it cannot be done
/// by the caller. Every other source of the handle belongs to the caller, and a
/// key from the environment never falls back to the keystore.
fn resolve_diagnostic_owner(
    base_dir: &Path,
    keystore_root: &Path,
    member_handle: &Result<Option<String>>,
    key_source: KeySource,
    access: Option<&KeystoreAccess>,
) -> OwnerResolution {
    let given = match member_handle {
        Ok(given) => given.as_deref(),
        Err(_) => {
            return OwnerResolution::Unavailable(Box::new(build_unnamed_owner_check(
                base_dir,
                key_source,
                "the member handle setting could not be read",
            )))
        }
    };
    match (given, key_source, access) {
        (Some(handle), _, _) => match MemberHandle::try_from(handle) {
            Ok(owner) => OwnerResolution::Resolved(owner),
            Err(error) => OwnerResolution::Unavailable(Box::new(build_owner_failure_check(
                base_dir, key_source, &error,
            ))),
        },
        (None, KeySource::Environment, _) => OwnerResolution::Unavailable(Box::new(
            build_unused_keystore_check("keystore.member", keystore_root),
        )),
        (None, KeySource::Keystore, None) => {
            OwnerResolution::Unavailable(Box::new(build_unnamed_owner_check(
                base_dir,
                key_source,
                "there is no keystore to name the owner from",
            )))
        }
        (None, KeySource::Keystore, Some(access)) => {
            select_keystore_owner(base_dir, keystore_root, access)
        }
    }
}

/// Take the keystore's only member as the owner.
///
/// An empty keystore holds no key to read with. Several members leave the
/// owner to the caller, so the member checks cannot say which key to judge.
fn select_keystore_owner(
    base_dir: &Path,
    keystore_root: &Path,
    access: &KeystoreAccess,
) -> OwnerResolution {
    let members = match access.list_members() {
        Ok(members) => members,
        Err(error) if is_unsafe_local_state_error(&error) => {
            return OwnerResolution::Unavailable(Box::new(
                build_uninspectable_keystore_member_check(keystore_root, None, &error),
            ))
        }
        Err(error) => {
            return OwnerResolution::Unavailable(Box::new(build_owner_failure_check(
                base_dir,
                KeySource::Keystore,
                &error,
            )))
        }
    };
    match members.as_slice() {
        [owner] => OwnerResolution::Resolved(owner.clone()),
        [] => OwnerResolution::Unavailable(Box::new(build_empty_keystore_check(keystore_root))),
        _ => OwnerResolution::Unavailable(Box::new(build_unnamed_owner_check(
            base_dir,
            KeySource::Keystore,
            "several members hold keys here; pass --member-handle to choose one",
        ))),
    }
}

/// Report a member namespace the doctor could not inspect as a check and keep
/// going, so the checks after it still run.
///
/// Only the namespace being absent is left to [`check_member_keystore`] to
/// report on its own. Every other failure — an unreadable member directory, a
/// lock the doctor could not take, any I/O error opening what is there — is
/// reported here rather than ending the whole diagnosis, because a keystore
/// doctor cannot inspect is exactly the condition it exists to report.
fn collect_member_keystore_checks(
    access: Option<&KeystoreAccess>,
    owner: &MemberHandle,
    keystore_root: &Path,
    key_source: KeySource,
) -> MemberKeystoreDiagnosis {
    let access = match (key_source, access) {
        (KeySource::Environment, _) => {
            let unused = build_unused_keystore_check("keystore.member", keystore_root);
            return MemberKeystoreDiagnosis::without_key(vec![unused]);
        }
        (KeySource::Keystore, None) => return MemberKeystoreDiagnosis::without_key(Vec::new()),
        (KeySource::Keystore, Some(access)) => access,
    };
    check_member_keystore(access, owner).unwrap_or_else(|error| {
        MemberKeystoreDiagnosis::without_key(vec![build_uninspectable_keystore_member_check(
            keystore_root,
            Some(owner),
            &error,
        )])
    })
}

// Test-only seam: runs right after the keystore is opened so a test can swap
// paths underneath and prove the checks stay bound to the opened directory.
// Compiled out of production builds.
#[cfg(test)]
thread_local! {
    static POST_KEYSTORE_OPEN_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_post_keystore_open_hook(access: Option<&KeystoreAccess>) {
    if access.is_some() {
        POST_KEYSTORE_OPEN_HOOK.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }
}

#[cfg(not(test))]
fn run_post_keystore_open_hook(_access: Option<&KeystoreAccess>) {}

#[cfg(test)]
pub(crate) fn set_post_keystore_open_hook(hook: impl FnOnce() + 'static) {
    POST_KEYSTORE_OPEN_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

fn log_local_state_start(base_dir: &Path, keystore_root: &Path) {
    debug!(
        "[DOCTOR] local state: start home={}, keystore_root={}",
        format_path_relative_to_cwd(base_dir),
        format_path_relative_to_cwd(keystore_root)
    );
}

pub(super) fn build_paths_resolved_check(keystore_root: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        "config.paths",
        DoctorArea::Device,
        DoctorSubject::Path(format_path_relative_to_cwd(keystore_root)),
        "Local state paths resolved",
    )
}

/// A keystore check that does not apply because the key comes from the environment.
pub(super) fn build_unused_keystore_check(id: &'static str, keystore_root: &Path) -> DoctorCheck {
    DoctorCheck::not_applicable(
        id,
        DoctorArea::Key,
        DoctorSubject::Path(format_path_relative_to_cwd(keystore_root)),
        "The key comes from KAPSARO_PRIVATE_KEY, so the keystore is not used",
    )
}

fn check_keystore_root(
    session: &LocalStateSession,
    keystore_root: &Path,
) -> (DoctorCheck, Option<KeystoreAccess>, LocalStateHome) {
    // The probe opens the local state root, so a root that cannot be opened is
    // named by its own path rather than by the keystore under it.
    let home = match session.home() {
        Some(home) => home,
        None => {
            return (
                build_missing_keystore_root_check(session.base_dir()),
                None,
                LocalStateHome::Missing,
            )
        }
    };
    let (check, access) = check_opened_keystore_root(home, keystore_root);
    (check, access, LocalStateHome::Opened(home.clone()))
}

/// Open the keystore under an already verified local state root.
fn check_opened_keystore_root(
    home: &AnchoredDir,
    keystore_root: &Path,
) -> (DoctorCheck, Option<KeystoreAccess>) {
    match KeystoreAccess::open_from_anchored_home(home) {
        Ok(access) => (
            build_present_keystore_root_check(keystore_root),
            Some(access),
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            (build_missing_keystore_root_check(keystore_root), None)
        }
        Err(error) => (
            build_unsafe_keystore_root_check(keystore_root, error.format_user_message()),
            None,
        ),
    }
}

pub(super) fn build_present_keystore_root_check(keystore_root: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        "keystore.root",
        DoctorArea::Key,
        DoctorSubject::Path(format_path_relative_to_cwd(keystore_root)),
        "Keystore root is present",
    )
}

/// No keystore means no key to read or write with.
pub(super) fn build_missing_keystore_root_check(path: &Path) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    DoctorCheck::issue(
        "keystore.root",
        KeyIssue::NoKeystore {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Keystore root does not exist",
    )
}

pub(super) fn build_unsafe_keystore_root_check(keystore_root: &Path, reason: &str) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(keystore_root);
    DoctorCheck::issue(
        "keystore.root",
        KeyIssue::KeystoreRootUnsafe {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Keystore root cannot be opened safely",
    )
    .with_reason(reason)
    .with_rule(Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY))
}

/// Report entries that member enumeration ignores.
/// An unsafe entry is the condition most worth reporting, so a failure to
/// enumerate becomes a check of its own rather than being dropped.
fn check_ignored_keystore_root_entries(
    keystore_root: &Path,
    access: &KeystoreAccess,
) -> Option<DoctorCheck> {
    let entries = match access.list_ignored_root_entries() {
        Ok(entries) => entries,
        Err(error) => {
            return Some(build_uninspectable_keystore_member_check(
                keystore_root,
                None,
                &error,
            ));
        }
    };
    if entries.is_empty() {
        return None;
    }
    Some(build_ignored_entries_check(
        access.root(),
        escape_ignored_entry_names(&entries),
    ))
}

pub(super) fn build_ignored_entries_check(keystore_root: &Path, names: Vec<String>) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(keystore_root);
    DoctorCheck::issue(
        "keystore.member",
        KeyIssue::UnexpectedKeystoreEntries {
            path: shown.clone(),
            entries: names.clone(),
        },
        DoctorSubject::Path(shown),
        "Unexpected entries in the keystore directory",
    )
    .with_reason_names(names)
}

/// Prepare the ignored entry names for display.
///
/// An entry name comes from the filesystem, so whoever can write the keystore
/// directory chooses it. Each name is escaped on its own, which keeps a newline
/// or a bidirectional override inside one name instead of letting it forge or
/// reorder the reported line. The names are kept apart from here on, so a name
/// holding the separator a reader sees is still one name to a consumer.
fn escape_ignored_entry_names(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| format_path_for_message(entry))
        .collect()
}

fn is_unsafe_local_state_error(error: &Error) -> bool {
    error.recovery() == Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY)
}

/// The one code a check reports for a failure that may carry two.
///
/// A check exists to be acted on, so the route out of the failure is what it
/// names when there is one. A failure with no route named falls back to the
/// rule it was refused under, which at least says what was checked.
fn reportable_code(error: &Error) -> Option<&str> {
    error.recovery().or_else(|| error.rule())
}

/// Report a member namespace that could not be inspected, whatever the cause.
///
/// This covers every failure the keystore member namespace can turn up, not
/// just an unsafe path: a missing owner name falls back to the keystore root
/// as the subject, and the reason and rule are always read back from `error`
/// rather than assumed from why the caller reached here.
pub(super) fn build_uninspectable_keystore_member_check(
    keystore_root: &Path,
    owner: Option<&MemberHandle>,
    error: &Error,
) -> DoctorCheck {
    let subject = owner.map_or_else(
        || DoctorSubject::Path(format_path_relative_to_cwd(keystore_root)),
        |owner| DoctorSubject::Member(owner.to_string()),
    );
    DoctorCheck::issue(
        "keystore.member",
        KeyIssue::KeystoreMemberUninspectable {
            member: owner.map(ToString::to_string),
        },
        subject,
        "Keystore member namespace cannot be inspected safely",
    )
    .with_reason(error.format_user_message())
    .with_rule(reportable_code(error))
}

/// Report an owner the handle or the keystore could not name, which leaves the
/// reader without a key, unless the key comes from the environment.
pub(super) fn build_owner_failure_check(
    base_dir: &Path,
    key_source: KeySource,
    error: &Error,
) -> DoctorCheck {
    match key_source {
        KeySource::Environment => build_unused_keystore_check("keystore.member", base_dir),
        KeySource::Keystore => DoctorCheck::issue(
            "keystore.member",
            KeyIssue::OwnerUnresolvable,
            DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
            "Member handle could not be resolved",
        )
        .with_reason(error.format_user_message())
        .with_rule(reportable_code(error)),
    }
}

/// Report an owner that went unnamed for a reason another check already
/// carries, or that several keys leave to the caller.
pub(super) fn build_unnamed_owner_check(
    base_dir: &Path,
    key_source: KeySource,
    reason: &str,
) -> DoctorCheck {
    match key_source {
        KeySource::Environment => build_unused_keystore_check("keystore.member", base_dir),
        KeySource::Keystore => DoctorCheck::not_checked(
            "keystore.member",
            DoctorArea::Key,
            DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
            "Member handle could not be resolved",
        )
        .with_reason(reason),
    }
}

pub(super) fn build_empty_keystore_check(keystore_root: &Path) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(keystore_root);
    DoctorCheck::issue(
        "keystore.member",
        KeyIssue::EmptyKeystore {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Keystore holds no member key",
    )
}

fn log_unresolved_owner() {
    debug!("[DOCTOR] local state: member owner unresolved");
}

fn log_resolved_owner(owner: &str) {
    debug!("[DOCTOR] local state: member owner={owner}");
}

pub(super) fn check_trust_store(
    base_dir: &Path,
    local: &mut LocalStateDiagnostics,
    key_source: KeySource,
) -> Vec<DoctorCheck> {
    let Some(owner) = local.owner.as_ref() else {
        log_unresolved_owner();
        return vec![check_unresolved_trust_store_owner(base_dir, key_source)];
    };

    let path = get_trust_store_file_path(base_dir, owner);
    log_trust_store_path(&path, owner.as_str());
    match load_trust_store_state(&path, &local.home, local.keystore.as_ref(), owner.as_str()) {
        TrustStoreCheck::Loaded(store) => {
            local.approvals = ApprovalBasis::Verified(Box::new(store));
            vec![check_verified_trust_store(&path)]
        }
        TrustStoreCheck::Missing => {
            local.approvals = match key_source {
                KeySource::Keystore => ApprovalBasis::NoTrustStore,
                KeySource::Environment => ApprovalBasis::NotUsed,
            };
            vec![check_missing_trust_store(&path)]
        }
        TrustStoreCheck::Finding(check) => vec![check],
    }
}

/// A trust store with no owner to name it cannot be looked up. That is the
/// normal state of environment-variable key mode, and otherwise follows from
/// whatever kept the owner unnamed.
pub(super) fn check_unresolved_trust_store_owner(
    base_dir: &Path,
    key_source: KeySource,
) -> DoctorCheck {
    let subject = DoctorSubject::Path(format_path_relative_to_cwd(&get_trust_store_dir(base_dir)));
    match key_source {
        KeySource::Environment => DoctorCheck::not_applicable(
            "trust_store.present",
            DoctorArea::Device,
            subject,
            "Local trust store is not used without an owner in environment-variable key mode",
        ),
        KeySource::Keystore => DoctorCheck::not_checked(
            "trust_store.present",
            DoctorArea::Device,
            subject,
            "Local trust store owner could not be resolved",
        ),
    }
}

fn log_trust_store_path(path: &Path, owner: &str) {
    debug!(
        "[DOCTOR] trust store: inspect path={}, owner={}",
        format_path_relative_to_cwd(path),
        owner
    );
}

/// A store that does not exist yet approves nobody but the owner. Members the
/// owner has not approved are reported per workspace as approval issues, so
/// the store itself is only not in use.
pub(super) fn check_missing_trust_store(path: &Path) -> DoctorCheck {
    DoctorCheck::not_applicable(
        "trust_store.present",
        DoctorArea::Device,
        DoctorSubject::Path(format_path_relative_to_cwd(path)),
        "Local trust store does not exist yet",
    )
}

enum TrustStoreCheck {
    Loaded(VerifiedLocalTrustStore),
    Missing,
    Finding(DoctorCheck),
}

fn load_trust_store_state(
    path: &Path,
    home: &LocalStateHome,
    keystore: Option<&KeystoreAccess>,
    owner: &str,
) -> TrustStoreCheck {
    let base = match home {
        LocalStateHome::Opened(base) => base,
        LocalStateHome::Missing => return TrustStoreCheck::Missing,
    };
    let loaded = MemberHandle::try_from(owner).and_then(|owner| {
        let trust_dir = open_optional_child_dir(base, TRUST_DIR_NAME)?;
        load_verified_local_trust_store(base, trust_dir.as_ref(), owner, keystore)
    });
    match loaded {
        Ok(Some(loaded)) => {
            log_trust_store_state(loaded.protected());
            TrustStoreCheck::Loaded(loaded.into_store())
        }
        Ok(None) => TrustStoreCheck::Missing,
        Err(error) => TrustStoreCheck::Finding(build_trust_store_failure_check(path, &error)),
    }
}

/// Turn a trust store load failure into the check that names its cause.
pub(super) fn build_trust_store_failure_check(path: &Path, error: &Error) -> DoctorCheck {
    let (fault, message) = detect_trust_store_fault(error);
    let shown = format_path_relative_to_cwd(path);
    DoctorCheck::issue(
        "trust_store.integrity",
        DeviceIssue::TrustStoreUnverifiable {
            path: shown.clone(),
            fault,
        },
        DoctorSubject::Path(shown),
        message,
    )
    .with_reason(error.format_user_message())
    .with_rule(reportable_code(error))
}

/// Tell why the store could not be verified.
///
/// The recovery route is what each condition is recognised by. It is a
/// namespace of its own, so a code read here was attached as the route out of
/// this failure and cannot be a validation rule that happens to share its name.
fn detect_trust_store_fault(error: &Error) -> (TrustStoreFault, &'static str) {
    match error.recovery() {
        Some(LOCAL_KEYSTORE_MISSING_RECOVERY) => (
            TrustStoreFault::KeystoreMissing,
            "Local trust store cannot be verified without the local keystore",
        ),
        Some(TRUST_SIGNER_KEY_MISSING_RECOVERY) => (
            TrustStoreFault::SignerKeyMissing,
            "Local trust store signer key is unavailable",
        ),
        Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY) => (
            TrustStoreFault::UnsafePath,
            "Local trust store state is unavailable",
        ),
        _ => (TrustStoreFault::Invalid, "Local trust store is invalid"),
    }
}

fn log_trust_store_state(protected: &TrustStoreProtected) {
    debug!(
        "[DOCTOR] trust store: loaded known_keys={}, recipient_sets={}",
        protected.known_keys.len(),
        protected.recipient_sets.len()
    );
}

pub(super) fn check_verified_trust_store(path: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        "trust_store.present",
        DoctorArea::Device,
        DoctorSubject::Path(format_path_relative_to_cwd(path)),
        "Local trust store is present and verified",
    )
}

fn check_member_keystore(
    access: &KeystoreAccess,
    member_handle: &MemberHandle,
) -> Result<MemberKeystoreDiagnosis> {
    let mut checks = Vec::new();
    // The namespace is opened under the handle rather than looked for in a
    // listing of the keystore root. The open refuses a symlink or a file
    // standing where the member directory belongs and says so, while a listing
    // that keeps directories alone answers that the member is simply absent and
    // leaves the entry somebody else placed there unreported.
    if access.open_member(member_handle)?.is_none() {
        checks.push(check_missing_member_keystore(member_handle.as_str()));
        return Ok(MemberKeystoreDiagnosis::without_key(checks));
    }
    checks.push(check_existing_member_keystore(member_handle.as_str()));

    let active_kid = match check_active_kid(access, member_handle)? {
        ActiveKidCheck::Configured(kid) => kid,
        ActiveKidCheck::Finding(check) => {
            checks.push(*check);
            return Ok(MemberKeystoreDiagnosis::without_key(checks));
        }
    };
    log_active_kid(member_handle.as_str(), active_kid.as_str());

    checks.push(check_configured_active_kid(active_kid.as_str()));
    checks.push(check_private_key(access, member_handle, &active_kid));
    let (expiry, expires_at) = check_public_key_expiry(access, member_handle, &active_kid);
    checks.push(expiry);
    Ok(MemberKeystoreDiagnosis {
        checks,
        active_key: Some(ActiveKeyFacts {
            kid: active_kid.as_str().to_string(),
            expires_at,
        }),
    })
}

enum ActiveKidCheck {
    Configured(Kid),
    Finding(Box<DoctorCheck>),
}

pub(super) fn check_missing_member_keystore(member_handle: &str) -> DoctorCheck {
    DoctorCheck::issue(
        "keystore.member",
        KeyIssue::NoMemberKey {
            member: member_handle.to_string(),
        },
        DoctorSubject::Member(member_handle.to_string()),
        "No key directory exists for member handle",
    )
}

pub(super) fn check_existing_member_keystore(member_handle: &str) -> DoctorCheck {
    DoctorCheck::ok(
        "keystore.member",
        DoctorArea::Key,
        DoctorSubject::Member(member_handle.to_string()),
        "Member key directory exists",
    )
}

fn check_active_kid(
    access: &KeystoreAccess,
    member_handle: &MemberHandle,
) -> Result<ActiveKidCheck> {
    match access.load_active_kid(member_handle) {
        Ok(Some(kid)) => Ok(ActiveKidCheck::Configured(kid)),
        Ok(None) => Ok(ActiveKidCheck::Finding(Box::new(check_missing_active_kid(
            member_handle.as_str(),
        )))),
        Err(error) if is_unsafe_local_state_error(&error) => Err(error),
        Err(error) => Ok(ActiveKidCheck::Finding(Box::new(
            check_unreadable_active_kid(member_handle.as_str(), error.format_user_message()),
        ))),
    }
}

pub(super) fn check_missing_active_kid(member_handle: &str) -> DoctorCheck {
    DoctorCheck::issue(
        "keystore.active_key",
        KeyIssue::NoActiveKey {
            member: member_handle.to_string(),
        },
        DoctorSubject::Member(member_handle.to_string()),
        "No active key is configured",
    )
}

/// An active key marker that cannot be read leaves no key known to be active,
/// so nothing can be decrypted until it is repaired.
pub(super) fn check_unreadable_active_kid(member_handle: &str, reason: &str) -> DoctorCheck {
    DoctorCheck::issue(
        "keystore.active_key",
        KeyIssue::ActiveKeySettingUnreadable {
            member: member_handle.to_string(),
        },
        DoctorSubject::Member(member_handle.to_string()),
        "Active key could not be read",
    )
    .with_reason(reason)
}

fn log_active_kid(member_handle: &str, active_kid: &str) {
    debug!(
        "[DOCTOR] local state: inspect active key member_handle={}, kid={}",
        member_handle,
        format_kid_half_display_lossy(active_kid)
    );
}

pub(super) fn check_configured_active_kid(active_kid: &str) -> DoctorCheck {
    DoctorCheck::ok(
        "keystore.active_key",
        DoctorArea::Key,
        DoctorSubject::General(active_kid.to_string()),
        "Active key is configured",
    )
}

fn check_private_key(
    access: &KeystoreAccess,
    member_handle: &MemberHandle,
    kid: &Kid,
) -> DoctorCheck {
    let path = get_private_key_file_path_from_root(access.root(), member_handle, kid);
    match access.load_private_key(member_handle, kid) {
        Ok(_) => build_loadable_private_key_check(&path),
        Err(error) => build_unloadable_private_key_check(&path, &error),
    }
}

pub(super) fn build_loadable_private_key_check(path: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        "keystore.private_key",
        DoctorArea::Key,
        DoctorSubject::Path(format_path_relative_to_cwd(path)),
        "Active private key can be loaded",
    )
}

/// Report a private key the command could not read, telling an exposed key
/// apart from one that is missing or broken.
///
/// A key others can reach is refused rather than handed out, yet the key itself
/// is present and intact, so it is named as such rather than as a lost key.
/// A link standing where the key document belongs is an unsafe path and keeps
/// its own rule, so it is not mistaken for an exposed key.
pub(super) fn build_unloadable_private_key_check(path: &Path, error: &Error) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    let (kind, message) = if error.recovery() == Some(LOCAL_STATE_PRIVATE_KEY_EXPOSED_RECOVERY) {
        (
            KeyIssue::PrivateKeyExposed {
                path: path.to_path_buf(),
            },
            "Active private key is reachable by other users and was not read",
        )
    } else {
        (
            KeyIssue::PrivateKeyUnloadable {
                path: shown.clone(),
            },
            "Active private key cannot be loaded",
        )
    };
    DoctorCheck::issue(
        "keystore.private_key",
        kind,
        DoctorSubject::Path(shown),
        message,
    )
    .with_reason(error.format_user_message())
    .with_rule(reportable_code(error))
}

/// Grade the active key's expiry, and say when it expires when that can be read.
fn check_public_key_expiry(
    access: &KeystoreAccess,
    member_handle: &MemberHandle,
    kid: &Kid,
) -> (DoctorCheck, Option<String>) {
    let path = get_public_key_file_path_from_root(access.root(), member_handle, kid);
    let loaded = access.load_public_key(member_handle, kid);
    let expires_at =
        (loaded.as_ref().ok()).map(|public_key| public_key.protected.expires_at.clone());
    let result = loaded.and_then(|public_key| {
        check_key_expiry(&public_key.protected.expires_at, OffsetDateTime::now_utc())
    });
    (build_public_key_expiry_check(&path, result), expires_at)
}

/// Grade the active key's expiry; an expiry that cannot be read is as bad as a
/// past one, because write-path commands refuse the key either way.
pub(super) fn build_public_key_expiry_check(
    path: &Path,
    result: Result<KeyExpiryStatus>,
) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    let subject = DoctorSubject::Path(shown.clone());
    let (reason, kind, message) = match result {
        Ok(KeyExpiryStatus::Valid) => {
            let message = "Active local key has sufficient validity";
            return DoctorCheck::ok("keystore.expiry", DoctorArea::Key, subject, message);
        }
        Ok(KeyExpiryStatus::ExpiringSoon {
            expires_at,
            days_remaining,
        }) => (
            format!("expires_at: {expires_at}; days remaining: {days_remaining}"),
            KeyIssue::ActiveKeyExpiring {
                expires_at,
                days_remaining,
            },
            "Active local key expiry is near",
        ),
        Ok(KeyExpiryStatus::Expired { expires_at }) => (
            format!("expires_at: {expires_at}"),
            KeyIssue::ActiveKeyExpired { expires_at },
            "Active local key is expired",
        ),
        Err(error) => {
            return DoctorCheck::issue(
                "keystore.expiry",
                KeyIssue::ActiveKeyExpiryUnknown { path: shown },
                subject,
                "Active local key expiry could not be checked",
            )
            .with_reason(error.format_user_message())
            .with_rule(reportable_code(&error))
        }
    };
    DoctorCheck::issue("keystore.expiry", kind, subject, message).with_reason(reason)
}

/// Report which active members the local trust store has approved.
///
/// The member set is read through the descriptor this run bound to, so the
/// members judged here are the ones the diagnosis started with even if the
/// workspace path is repointed while it runs.
///
/// Every document is read on its own. Reading the whole set at once would end
/// the diagnosis at the first document that will not parse, and the report
/// gathered up to that point — the keystore, the permissions, the members —
/// would be dropped for a single error naming one file.
pub(super) fn check_active_member_approvals(
    workspace: &AnchoredDir,
    owner: &str,
    known_keys: &[KnownKey],
) -> Result<Vec<DoctorCheck>> {
    let documents = open_member_documents_at(workspace, MemberStatus::Active)?;
    let mut checks = Vec::new();
    for name in documents.names() {
        checks.extend(check_member_document_approval(
            &documents, name, owner, known_keys,
        ));
    }
    Ok(checks)
}

/// Judge one active member document against the approval cache.
///
/// A document that will not load is reported as an approval that went
/// unchecked. The document itself is already a failure of the member file
/// checks, so naming it a second time would say one broken file twice.
fn check_member_document_approval(
    documents: &MemberDocuments,
    name: &str,
    owner: &str,
    known_keys: &[KnownKey],
) -> Option<DoctorCheck> {
    let path = documents.document_path(name);
    let member = match documents.load(name) {
        Ok(member) => member,
        Err(error) => {
            return Some(build_unchecked_member_approval(&path, &error));
        }
    };
    if member.protected.subject_handle == owner {
        return None;
    }
    Some(check_active_member_approval(&member, known_keys))
}

/// The approvals of a reader still waiting to join, which the active members
/// accept rather than the other way round; they are judged once the reader joins.
pub(super) fn build_incoming_reader_approval_check() -> DoctorCheck {
    DoctorCheck::not_applicable(
        "trust_store.active_approval",
        DoctorArea::Members,
        DoctorSubject::General("members/active".to_string()),
        "Active member approvals are judged once the reader has joined",
    )
}

pub(super) fn build_unchecked_member_approval(path: &Path, error: &Error) -> DoctorCheck {
    DoctorCheck::not_checked(
        "trust_store.active_approval",
        DoctorArea::Members,
        DoctorSubject::Member(derive_member_handle_from_path(path)),
        "Active member approval was not checked",
    )
    .with_reason(error.format_user_message())
}

pub(super) fn check_active_member_approval(
    member: &PublicKey,
    known_keys: &[KnownKey],
) -> DoctorCheck {
    let key = DoctorMemberKey {
        member_handle: member.protected.subject_handle.clone(),
        kid: member.protected.kid.clone(),
    };
    let subject = DoctorSubject::Member(key.member_handle.clone());
    let known = known_keys
        .iter()
        .any(|known| known.kid == key.kid && known.subject_handle == key.member_handle);
    if known {
        return DoctorCheck::ok(
            "trust_store.active_approval",
            DoctorArea::Members,
            subject,
            "Active member key is approved",
        );
    }
    DoctorCheck::issue(
        "trust_store.active_approval",
        MemberIssue::NotApproved { members: vec![key] },
        subject,
        "Active member key is not in local approval cache",
    )
}
