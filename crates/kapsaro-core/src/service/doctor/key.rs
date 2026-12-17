// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! key.* checks: the reader's keystore, active key, key pair, environment key and expiry.
//! The owner is resolved once from the keystore this run opened, and every later check uses it.

use std::path::Path;

use time::OffsetDateTime;
use tracing::debug;

use crate::crypto::sign::SigPublicKey;
use crate::error::codes::LOCAL_STATE_PATH_UNSAFE_RECOVERY;
use crate::feature::context::expiry::{check_key_expiry, compute_days_remaining, KeyExpiryStatus};
use crate::feature::trust::judgment::TrustIdentity;
use crate::io::keystore::access::KeystoreAccess;
use crate::io::keystore::paths::{
    get_keystore_root_from_base, get_private_key_file_path_from_root,
    get_public_key_file_path_from_root,
};
use crate::model::identity::{Kid, MemberHandle};
use crate::service::config::LocalStateSession;
use crate::service::key::EnvironmentKeyIdentity;
use crate::support::display::format_path_for_message;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, ErrorKind, Result};

use super::catalog::CheckId;
use super::ci::DoctorCiReadiness;
use super::files::{find_unusable_blockers, find_unusable_child_blockers};
use super::finding::KeyIssue;
use super::summary::DoctorKeyExpiry;
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};

/// What key.keystore read: the reader and the keystore that holds their keys.
pub(super) struct KeystoreReading {
    /// The reader, when a handle named them, even if their keystore is missing.
    pub(super) owner: Option<MemberHandle>,
    /// The keystore this run opened, which every later key check reads.
    pub(super) access: Option<KeystoreAccess>,
    pub(super) gate: Gate<MemberHandle>,
}

impl KeystoreReading {
    fn stopped(owner: Option<MemberHandle>, gate: Gate<MemberHandle>) -> Self {
        Self {
            owner,
            access: None,
            gate,
        }
    }
}

/// The reader's active key as key.member found it.
#[derive(Debug, Clone)]
pub(super) struct ActiveKey {
    pub(super) owner: MemberHandle,
    pub(super) kid: Kid,
}

/// What key.pair loaded from the active key's public half.
pub(super) struct KeyPairReading {
    pub(super) expires_at: String,
    /// The public signing key, by which a read knows the reader's signature.
    pub(super) signing_public_key: SigPublicKey,
}

/// What key.keystore reads besides the opened root.
pub(super) struct KeystoreInput<'a> {
    pub(super) home: &'a Gate<&'a LocalStateSession>,
    pub(super) config: &'a Gate<()>,
    /// The handle the caller resolved from the CLI, the environment or config.toml.
    pub(super) member_handle: &'a Result<Option<String>>,
}

/// key.keystore: whether keys/ is there and names the reader.
///
/// A handle setting that could not be read is config.toml's issue when that
/// file is what failed. The single-member fallback reads the keystore this
/// run opened, never the logical path again.
pub(super) fn check_key_keystore(
    log: &mut DoctorCheckLog,
    input: KeystoreInput<'_>,
) -> KeystoreReading {
    let session = match input.home {
        Ok(session) => *session,
        Err(blockers) => return record_keystore_blocked(log, None, blockers.clone()),
    };
    let given = match resolve_given_owner(input.member_handle, input.config) {
        Ok(given) => given,
        Err(GivenOwnerFault::Blocked(blockers)) => {
            return record_keystore_blocked(log, None, blockers)
        }
        Err(GivenOwnerFault::Check(check)) => {
            let gate = log.record_gate(*check, None);
            return KeystoreReading::stopped(None, gate);
        }
    };
    let keystore_root = get_keystore_root_from_base(session.base_dir());
    if let Some(blockers) = find_unusable_blockers(log.checks(), &[&keystore_root]) {
        return record_keystore_blocked(log, given, blockers);
    }
    let access = match open_keystore(session, &keystore_root) {
        Ok(access) => access,
        Err(check) => {
            let gate = log.record_gate(*check, None);
            return KeystoreReading::stopped(given, gate);
        }
    };
    run_post_keystore_open_hook();
    let gate = select_owner(log, &access, given.clone());
    record_ignored_entries(log, &access);
    let owner = given.or_else(|| gate.as_ref().ok().cloned());
    KeystoreReading {
        owner,
        access: Some(access),
        gate,
    }
}

fn record_keystore_blocked(
    log: &mut DoctorCheckLog,
    owner: Option<MemberHandle>,
    blockers: Blockers,
) -> KeystoreReading {
    let subject = DoctorSubject::General("keystore".to_string());
    let gate = log.record_blocked(CheckId::KeyKeystore, subject, blockers);
    KeystoreReading::stopped(owner, gate)
}

/// Why the handle the caller gave does not name the reader.
enum GivenOwnerFault {
    /// config.toml, which holds the setting, could not be read.
    Blocked(Blockers),
    Check(Box<DoctorCheck>),
}

fn resolve_given_owner(
    member_handle: &Result<Option<String>>,
    config: &Gate<()>,
) -> std::result::Result<Option<MemberHandle>, GivenOwnerFault> {
    let given = match (member_handle, config) {
        (Ok(given), _) => given,
        (Err(_), Err(blockers)) => return Err(GivenOwnerFault::Blocked(blockers.clone())),
        (Err(error), Ok(())) => return Err(build_owner_fault(error)),
    };
    let Some(handle) = given else {
        return Ok(None);
    };
    MemberHandle::try_from(handle.as_str())
        .map(Some)
        .map_err(|error| build_owner_fault(&error))
}

fn build_owner_fault(error: &Error) -> GivenOwnerFault {
    GivenOwnerFault::Check(Box::new(
        build_owner_unresolvable_check(error.format_user_message())
            .with_rule(error.recovery().or_else(|| error.rule())),
    ))
}

pub(super) fn build_owner_unresolvable_check(reason: &str) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::KeyKeystore,
        KeyIssue::OwnerUnresolvable,
        DoctorSubject::General("member handle".to_string()),
        "The reader's member handle could not be resolved",
    )
    .with_reason(reason)
}

/// Open keys/ below the opened root; a root that does not exist holds none.
fn open_keystore(
    session: &LocalStateSession,
    keystore_root: &Path,
) -> std::result::Result<KeystoreAccess, Box<DoctorCheck>> {
    let Some(root) = session.home() else {
        return Err(Box::new(build_missing_keystore_check(keystore_root)));
    };
    match KeystoreAccess::open_from_anchored_home(root) {
        Ok(access) => Ok(access),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            Err(Box::new(build_missing_keystore_check(keystore_root)))
        }
        Err(error) => Err(Box::new(build_unusable_keystore_check(
            keystore_root,
            &error,
        ))),
    }
}

/// No keystore means no key to read or write with.
pub(super) fn build_missing_keystore_check(keystore_root: &Path) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(keystore_root);
    DoctorCheck::issue(
        CheckId::KeyKeystore,
        KeyIssue::NoKeystore {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Keystore does not exist",
    )
}

pub(super) fn build_unusable_keystore_check(keystore_root: &Path, error: &Error) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(keystore_root);
    DoctorCheck::issue(
        CheckId::KeyKeystore,
        KeyIssue::KeystoreUnusable {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Keystore could not be opened",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

/// Name the reader from the given handle, or from the keystore when it holds
/// exactly one member.
///
/// An empty listing is not an empty keystore when keys/ holds entries the
/// file check found unsafe, since one of them may be the reader's.
fn select_owner(
    log: &mut DoctorCheckLog,
    access: &KeystoreAccess,
    given: Option<MemberHandle>,
) -> Gate<MemberHandle> {
    if let Some(owner) = given {
        return log.record_gate(build_owner_check(&owner), Some(owner));
    }
    let unusable = find_unusable_child_blockers(log.checks(), access.root());
    let members = match (access.list_members(), &unusable) {
        (Ok(members), _) => members,
        (Err(_), Some(blockers)) => {
            let subject = keystore_subject(access);
            return log.record_blocked(CheckId::KeyKeystore, subject, blockers.clone());
        }
        (Err(error), None) => {
            return log.record_gate(build_unusable_keystore_check(access.root(), &error), None)
        }
    };
    match (members.as_slice(), unusable) {
        ([owner], _) => log.record_gate(build_owner_check(owner), Some(owner.clone())),
        ([], Some(blockers)) => {
            log.record_blocked(CheckId::KeyKeystore, keystore_subject(access), blockers)
        }
        ([], None) => log.record_gate(build_empty_keystore_check(access.root()), None),
        _ => log.record_gate(
            build_owner_unresolvable_check(
                "several members hold keys here; pass --member-handle to choose one",
            ),
            None,
        ),
    }
}

fn keystore_subject(access: &KeystoreAccess) -> DoctorSubject {
    DoctorSubject::Path(format_path_relative_to_cwd(access.root()))
}

fn build_owner_check(owner: &MemberHandle) -> DoctorCheck {
    debug!("[DOCTOR] key: owner={owner}");
    DoctorCheck::ok(
        CheckId::KeyKeystore,
        DoctorSubject::Member(owner.to_string()),
        "Keystore names the reader",
    )
}

pub(super) fn build_empty_keystore_check(keystore_root: &Path) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(keystore_root);
    DoctorCheck::issue(
        CheckId::KeyKeystore,
        KeyIssue::EmptyKeystore {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Keystore holds no member key",
    )
}

/// Name the safe entries keys/ holds that are never read as a member,
/// whether or not keys/ names the reader: a key directory under a wrong name
/// is often why it does not.
///
/// A listing that fails met an entry the file check already judged, so it
/// adds nothing of its own.
fn record_ignored_entries(log: &mut DoctorCheckLog, access: &KeystoreAccess) {
    let Ok(entries) = access.list_ignored_root_entries() else {
        return;
    };
    if entries.is_empty() {
        return;
    }
    let names = entries
        .iter()
        .map(|entry| format_path_for_message(entry))
        .collect();
    log.record(build_ignored_entries_check(access.root(), names));
}

/// Each name is escaped on its own and kept apart from the others, so a
/// newline or a bidirectional override stays inside one name.
pub(super) fn build_ignored_entries_check(keystore_root: &Path, names: Vec<String>) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(keystore_root);
    DoctorCheck::issue(
        CheckId::KeyKeystore,
        KeyIssue::UnexpectedKeystoreEntries {
            path: shown.clone(),
            entries: names.clone(),
        },
        DoctorSubject::Path(shown),
        "Keystore holds entries no member is read from",
    )
    .with_reason_names(names)
}

/// key.member: whether the reader's key directory is there with an active key.
pub(super) fn check_key_member(
    log: &mut DoctorCheckLog,
    keystore: &KeystoreReading,
) -> Gate<ActiveKey> {
    let (owner, access) = match (&keystore.gate, &keystore.access) {
        (Ok(owner), Some(access)) => (owner, access),
        (Err(blockers), _) => return record_member_blocked(log, None, blockers.clone()),
        (Ok(owner), None) => return record_member_blocked(log, Some(owner), Blockers::none()),
    };
    let member_dir = access.root().join(owner.as_str());
    if let Some(blockers) = find_unusable_blockers(log.checks(), &[&member_dir.join("active")]) {
        return record_member_blocked(log, Some(owner), blockers);
    }
    match access.open_member(owner) {
        Ok(Some(_)) => {}
        Ok(None) => return log.record_gate(build_missing_member_check(owner), None),
        Err(error) => return record_member_failure(log, owner, &member_dir, &error),
    }
    match access.load_active_kid(owner) {
        Ok(Some(kid)) => {
            let check = build_active_key_check(owner, &kid);
            log.record_gate(
                check,
                Some(ActiveKey {
                    owner: owner.clone(),
                    kid,
                }),
            )
        }
        Ok(None) => log.record_gate(build_missing_active_key_check(owner), None),
        Err(error) => record_member_failure(log, owner, &member_dir, &error),
    }
}

fn record_member_blocked(
    log: &mut DoctorCheckLog,
    owner: Option<&MemberHandle>,
    blockers: Blockers,
) -> Gate<ActiveKey> {
    let subject = owner.map_or_else(
        || DoctorSubject::General("member key".to_string()),
        |owner| DoctorSubject::Member(owner.to_string()),
    );
    log.record_blocked(CheckId::KeyMember, subject, blockers)
}

/// A read inside the member directory that failed on an entry the file check
/// judged is that check's issue; any other failure is this check's.
fn record_member_failure(
    log: &mut DoctorCheckLog,
    owner: &MemberHandle,
    member_dir: &Path,
    error: &Error,
) -> Gate<ActiveKey> {
    if let Some(blockers) = find_unusable_child_blockers(log.checks(), member_dir) {
        return record_member_blocked(log, Some(owner), blockers);
    }
    let check = match error.recovery() {
        Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY) => build_uninspectable_member_check(owner, error),
        _ => build_unreadable_active_key_check(owner, error),
    };
    log.record_gate(check, None)
}

pub(super) fn build_missing_member_check(owner: &MemberHandle) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::KeyMember,
        KeyIssue::NoMemberKey {
            member: owner.to_string(),
        },
        DoctorSubject::Member(owner.to_string()),
        "No key directory exists for the reader",
    )
}

pub(super) fn build_uninspectable_member_check(owner: &MemberHandle, error: &Error) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::KeyMember,
        KeyIssue::KeystoreMemberUninspectable {
            member: owner.to_string(),
        },
        DoctorSubject::Member(owner.to_string()),
        "The reader's key directory holds entries kapsaro cannot vouch for",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

pub(super) fn build_missing_active_key_check(owner: &MemberHandle) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::KeyMember,
        KeyIssue::NoActiveKey {
            member: owner.to_string(),
        },
        DoctorSubject::Member(owner.to_string()),
        "No active key is configured",
    )
}

/// An active key setting that cannot be read leaves no key known to be
/// active, so nothing can be decrypted until it is repaired.
pub(super) fn build_unreadable_active_key_check(
    owner: &MemberHandle,
    error: &Error,
) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::KeyMember,
        KeyIssue::ActiveKeySettingUnreadable {
            member: owner.to_string(),
        },
        DoctorSubject::Member(owner.to_string()),
        "Active key setting could not be read",
    )
    .with_reason(error.format_user_message())
}

fn build_active_key_check(owner: &MemberHandle, kid: &Kid) -> DoctorCheck {
    debug!("[DOCTOR] key: owner={owner} has an active key");
    DoctorCheck::ok(
        CheckId::KeyMember,
        DoctorSubject::General(kid.as_str().to_string()),
        "Active key is configured",
    )
}

/// key.pair: whether the active private and public key load as a pair, with
/// an expiry that can be read.
///
/// A key file the file check found unsafe is not read: that finding is the
/// reason the key cannot be used.
pub(super) fn check_key_pair(
    log: &mut DoctorCheckLog,
    active: &Gate<ActiveKey>,
    access: Option<&KeystoreAccess>,
) -> Gate<KeyPairReading> {
    let subject = DoctorSubject::General("key pair".to_string());
    let (active, access) = match (active, access) {
        (Ok(active), Some(access)) => (active, access),
        (Err(blockers), _) => {
            return log.record_blocked(CheckId::KeyPair, subject, blockers.clone())
        }
        (Ok(_), None) => return log.record_blocked(CheckId::KeyPair, subject, Blockers::none()),
    };
    let private_path =
        get_private_key_file_path_from_root(access.root(), &active.owner, &active.kid);
    let public_path = get_public_key_file_path_from_root(access.root(), &active.owner, &active.kid);
    let key_files: [&Path; 2] = [&private_path, &public_path];
    if let Some(blockers) = find_unusable_blockers(log.checks(), &key_files) {
        let subject = DoctorSubject::Path(format_path_relative_to_cwd(&private_path));
        return log.record_blocked(CheckId::KeyPair, subject, blockers);
    }
    let loaded = load_key_pair(access, active, (&private_path, &public_path))
        .map_err(|(path, error)| build_unloadable_key_pair_check(path, &error));
    match loaded {
        Ok(reading) => log.record_gate(build_loadable_key_pair_check(&private_path), Some(reading)),
        Err(check) => log.record_gate(check, None),
    }
}

/// Load both halves and read the expiry and the signing key; a failure names
/// the file that broke.
fn load_key_pair<'p>(
    access: &KeystoreAccess,
    active: &ActiveKey,
    (private_path, public_path): (&'p Path, &'p Path),
) -> std::result::Result<KeyPairReading, (&'p Path, Error)> {
    let public_key = (access.load_public_key(&active.owner, &active.kid))
        .map_err(|error| (public_path, error))?;
    let identity =
        TrustIdentity::from_public_key(&public_key).map_err(|error| (public_path, error))?;
    let expires_at = public_key.protected.expires_at;
    check_key_expiry(&expires_at, OffsetDateTime::now_utc())
        .map_err(|error| (public_path, error))?;
    (access.load_private_key(&active.owner, &active.kid)).map_err(|error| (private_path, error))?;
    Ok(KeyPairReading {
        expires_at,
        signing_public_key: identity.sig_public_key().clone(),
    })
}

pub(super) fn build_loadable_key_pair_check(path: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        CheckId::KeyPair,
        DoctorSubject::Path(format_path_relative_to_cwd(path)),
        "Active key pair can be loaded",
    )
}

pub(super) fn build_unloadable_key_pair_check(path: &Path, error: &Error) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    DoctorCheck::issue(
        CheckId::KeyPair,
        KeyIssue::KeyPairUnloadable {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Active key pair cannot be loaded",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

/// key.env: whether KAPSARO_PRIVATE_KEY decrypts to a key document that
/// validates for its subject.
pub(super) fn check_key_env(
    log: &mut DoctorCheckLog,
    ci: &DoctorCiReadiness,
) -> Gate<EnvironmentKeyIdentity> {
    let subject = DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".to_string());
    match ci {
        DoctorCiReadiness::Inactive => {
            let check = DoctorCheck::not_applicable(
                CheckId::KeyEnv,
                subject,
                "The key comes from the keystore",
            );
            log.record_gate(check, None)
        }
        DoctorCiReadiness::Active {
            env_key: Ok(identity),
        } => {
            let check = DoctorCheck::ok(
                CheckId::KeyEnv,
                subject,
                "Environment private key can be loaded",
            );
            log.record_gate(check, Some(identity.clone()))
        }
        DoctorCiReadiness::Active {
            env_key: Err(reason),
        } => {
            let check = build_unloadable_env_key_check(reason);
            log.record_gate(check, None)
        }
    }
}

pub(super) fn build_unloadable_env_key_check(reason: &str) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::KeyEnv,
        KeyIssue::EnvKeyUnloadable,
        DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".to_string()),
        "Environment private key could not be loaded",
    )
    .with_reason(reason)
}

/// The keystore checks a key from the environment replaces.
pub(super) fn build_unused_keystore_checks() -> Vec<DoctorCheck> {
    [CheckId::KeyKeystore, CheckId::KeyMember, CheckId::KeyPair]
        .into_iter()
        .map(|id| {
            DoctorCheck::not_applicable(
                id,
                DoctorSubject::General("keystore".to_string()),
                "The key comes from KAPSARO_PRIVATE_KEY, so the keystore is not used",
            )
        })
        .collect()
}

/// key.expiry: when the reader's key stops working. It is the only check that
/// judges the reader's own expiry.
pub(super) fn check_reader_key_expiry(
    log: &mut DoctorCheckLog,
    expires_at: &Gate<String>,
) -> Option<DoctorKeyExpiry> {
    let expires_at = match expires_at {
        Ok(expires_at) => expires_at,
        Err(blockers) => {
            let subject = DoctorSubject::General("key".to_string());
            let _: Gate<()> = log.record_blocked(CheckId::KeyExpiry, subject, blockers.clone());
            return None;
        }
    };
    let now = OffsetDateTime::now_utc();
    log.record(build_key_expiry_check(check_key_expiry(expires_at, now)));
    let days_remaining = compute_days_remaining(expires_at, now).ok()?;
    Some(DoctorKeyExpiry {
        expires_at: expires_at.clone(),
        days_remaining,
    })
}

/// Grade the reader's key expiry.
pub(super) fn build_key_expiry_check(status: Result<KeyExpiryStatus>) -> DoctorCheck {
    let subject = DoctorSubject::General("key".to_string());
    match status {
        Ok(KeyExpiryStatus::Valid) => DoctorCheck::ok(
            CheckId::KeyExpiry,
            subject,
            "The reader's key has sufficient validity",
        ),
        Ok(KeyExpiryStatus::ExpiringSoon {
            expires_at,
            days_remaining,
        }) => DoctorCheck::issue(
            CheckId::KeyExpiry,
            KeyIssue::ActiveKeyExpiring {
                expires_at: expires_at.clone(),
                days_remaining,
            },
            subject,
            "The reader's key expires soon",
        )
        .with_reason(format!(
            "expires_at: {expires_at}; days remaining: {days_remaining}"
        )),
        Ok(KeyExpiryStatus::Expired { expires_at }) => DoctorCheck::issue(
            CheckId::KeyExpiry,
            KeyIssue::ActiveKeyExpired {
                expires_at: expires_at.clone(),
            },
            subject,
            "The reader's key has expired",
        )
        .with_reason(format!("expires_at: {expires_at}")),
        Err(error) => DoctorCheck::not_checked(
            CheckId::KeyExpiry,
            subject,
            "The reader's key expiry was not checked",
        )
        .with_reason(error.format_user_message()),
    }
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
fn run_post_keystore_open_hook() {
    POST_KEYSTORE_OPEN_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(not(test))]
fn run_post_keystore_open_hook() {}

#[cfg(test)]
pub(crate) fn set_post_keystore_open_hook(hook: impl FnOnce() + 'static) {
    POST_KEYSTORE_OPEN_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}
