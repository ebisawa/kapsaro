// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! members.* checks over one workspace's member files, read once by members.files.
//! Every later member and store check uses that one reading of members/active and members/incoming.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use time::OffsetDateTime;

use crate::feature::context::expiry::{check_key_expiry, KeyExpiryStatus};
use crate::feature::envelope::suite::WrapSuiteSet;
use crate::feature::member::signing_kinds::SigKindSet;
use crate::feature::member::verification::{
    derive_member_handle_from_path, verify_member_public_key_file,
};
use crate::io::ssh::protocol::build_sha256_fingerprint;
use crate::io::verify_online::github::verify_github_account;
use crate::io::verify_online::{VerificationResult, VerificationStatus};
use crate::io::workspace::members::{open_member_documents_at, MemberDocuments, MemberStatus};
use crate::model::public_key::PublicKey;
use crate::support::fs::anchor::AnchoredDir;
use crate::support::path::format_path_relative_to_cwd;
use crate::support::runtime::block_on_result;
use crate::{Error, Result};

use super::catalog::CheckId;
use super::files::find_unusable_entries;
use super::finding::{DoctorMemberKey, DoctorNoteKind, MemberIssue};
use super::reader::{DoctorKeySource, MemberRoster, ReaderRole, RosterMember};
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};

/// What members.files read: every member file that verified, and whether the
/// sets the later checks judge as a whole are complete.
pub(super) struct MemberFiles {
    /// Where members/active stands, for a finding that names it.
    pub(super) active_dir: PathBuf,
    /// Where members/incoming stands, for a finding that names one of its files.
    pub(super) incoming_dir: PathBuf,
    pub(super) active: Vec<PublicKey>,
    pub(super) incoming: Vec<PublicKey>,
    /// Complete when every active file verified; the blockers otherwise.
    pub(super) active_set: Gate<()>,
    /// Complete when every active and incoming file verified.
    pub(super) all_set: Gate<()>,
}

impl MemberFiles {
    pub(super) fn roster(&self) -> MemberRoster {
        MemberRoster {
            active: self.active.iter().map(build_roster_member).collect(),
            incoming: self.incoming.iter().map(build_roster_member).collect(),
        }
    }

    fn verified(&self) -> impl Iterator<Item = &PublicKey> {
        self.active.iter().chain(&self.incoming)
    }

    /// Every member file that verified, with where it stands; members.files
    /// verified that each file is named after the handle it carries.
    fn locate_verified(&self) -> impl Iterator<Item = (PathBuf, &PublicKey)> {
        locate_member_files(&self.active_dir, &self.active)
            .chain(locate_member_files(&self.incoming_dir, &self.incoming))
    }
}

fn locate_member_files<'a>(
    dir: &'a Path,
    keys: &'a [PublicKey],
) -> impl Iterator<Item = (PathBuf, &'a PublicKey)> {
    (keys.iter()).map(move |key| {
        let name = format!("{}.json", key.protected.subject_handle);
        (dir.join(name), key)
    })
}

/// Name a verified member and the fingerprint `kapsaro member show` prints for them.
fn build_roster_member(public_key: &PublicKey) -> RosterMember {
    RosterMember {
        key: member_key(public_key),
        fingerprint: build_sha256_fingerprint(&public_key.protected.attestation.pub_).ok(),
    }
}

fn member_key(public_key: &PublicKey) -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: public_key.protected.subject_handle.clone(),
        kid: public_key.protected.kid.clone(),
    }
}

/// members.files: list both member directories once and verify every file.
///
/// Both directories are listed through the descriptor this run bound to, and
/// every document is read relative to its listing, so the whole report speaks
/// about one workspace even if its path is repointed while the run goes on.
pub(super) fn check_members_files(
    log: &mut DoctorCheckLog,
    layout: &Gate<AnchoredDir>,
) -> Gate<MemberFiles> {
    let workspace = match layout {
        Ok(workspace) => workspace,
        Err(blockers) => {
            let subject = DoctorSubject::General("members".to_string());
            return log.record_blocked(CheckId::MembersFiles, subject, blockers.clone());
        }
    };
    let listed = open_member_documents_at(workspace, MemberStatus::Active).and_then(|active| {
        Ok((
            active,
            open_member_documents_at(workspace, MemberStatus::Incoming)?,
        ))
    });
    let (active, incoming) = match listed {
        Ok(listed) => listed,
        Err(error) => return log.record_gate(build_uninspectable_members_check(&error), None),
    };
    let active_dir = active.dir_path().to_path_buf();
    let incoming_dir = incoming.dir_path().to_path_buf();
    if active.names().is_empty() && incoming.names().is_empty() {
        let subject = DoctorSubject::General("members".to_string());
        let message = "members/active and members/incoming hold no member file";
        log.record(DoctorCheck::ok(CheckId::MembersFiles, subject, message));
    }
    let active = verify_member_documents(log, &active, MemberStatus::Active);
    let incoming = verify_member_documents(log, &incoming, MemberStatus::Incoming);
    let mut all_failures = active.failures.clone();
    all_failures.extend(&incoming.failures);
    Ok(MemberFiles {
        active_dir,
        incoming_dir,
        active_set: completeness(active.failures),
        all_set: completeness(all_failures),
        active: active.verified,
        incoming: incoming.verified,
    })
}

fn completeness(failures: Vec<Option<usize>>) -> Gate<()> {
    if failures.is_empty() {
        return Ok(());
    }
    Err(Blockers::from_indexes(
        failures.into_iter().flatten().collect(),
    ))
}

pub(super) fn build_uninspectable_members_check(error: &Error) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::MembersFiles,
        MemberIssue::MembersUninspectable,
        DoctorSubject::General("members".to_string()),
        "Member directories could not be listed",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

/// The documents of one status directory that verified, and for each that did
/// not, the issue it raised, or nothing when another check judged the file.
struct DocumentReading {
    verified: Vec<PublicKey>,
    failures: Vec<Option<usize>>,
}

fn verify_member_documents(
    log: &mut DoctorCheckLog,
    documents: &MemberDocuments,
    status: MemberStatus,
) -> DocumentReading {
    let mut reading = DocumentReading {
        verified: Vec::new(),
        failures: Vec::new(),
    };
    for name in documents.names() {
        let path = documents.document_path(name);
        let unusable = find_unusable_entries(log.checks(), &path);
        if !unusable.is_empty() {
            let subject = DoctorSubject::Path(format_path_relative_to_cwd(&path));
            let _: Gate<()> = log.record_blocked(
                CheckId::MembersFiles,
                subject,
                Blockers::from_indexes(unusable),
            );
            reading.failures.push(None);
            continue;
        }
        match verify_member_document(documents, name, &path) {
            Ok(public_key) => {
                log.record(build_valid_member_file_check(&path, &public_key));
                reading.verified.push(public_key);
            }
            Err((message, error)) => {
                let check = build_invalid_member_file_check(
                    status,
                    &path,
                    message,
                    error.format_user_message(),
                );
                reading.failures.push(Some(log.record(check)));
            }
        }
    }
    reading
}

/// Load and verify one member document; the verification also requires the
/// file stem to be the handle the document carries.
fn verify_member_document(
    documents: &MemberDocuments,
    name: &str,
    path: &Path,
) -> std::result::Result<PublicKey, (&'static str, Error)> {
    let member_handle = derive_member_handle_from_path(path);
    let public_key =
        (documents.load(name)).map_err(|error| ("Member file could not be loaded", error))?;
    let shown = format_path_relative_to_cwd(path);
    verify_member_public_key_file(&public_key, Some(&member_handle), &shown)
        .map(|verified| verified.public_key)
        .map_err(|error| ("Member file verification failed", error))
}

/// Report a member document that does not load or verify, under its status.
pub(super) fn build_invalid_member_file_check(
    status: MemberStatus,
    path: &Path,
    message: &str,
    reason: &str,
) -> DoctorCheck {
    let member = derive_member_handle_from_path(path);
    let path = format_path_relative_to_cwd(path);
    let kind = match status {
        MemberStatus::Active => MemberIssue::ActiveMemberFileInvalid {
            member,
            path: path.clone(),
        },
        MemberStatus::Incoming => MemberIssue::IncomingMemberFileInvalid {
            member,
            path: path.clone(),
        },
    };
    DoctorCheck::issue(
        CheckId::MembersFiles,
        kind,
        DoctorSubject::Path(path),
        message,
    )
    .with_reason(reason)
}

fn build_valid_member_file_check(path: &Path, public_key: &PublicKey) -> DoctorCheck {
    DoctorCheck::ok(
        CheckId::MembersFiles,
        DoctorSubject::Member(public_key.protected.subject_handle.clone()),
        format!("{} is valid", format_path_relative_to_cwd(path)),
    )
}

/// members.unique: whether every kid in members/active and members/incoming
/// is carried by one file.
pub(super) fn check_members_unique(log: &mut DoctorCheckLog, files: &MemberFiles) -> Gate<()> {
    let subject = DoctorSubject::General("members".to_string());
    if let Err(blockers) = &files.all_set {
        return log.record_blocked(CheckId::MembersUnique, subject, blockers.clone());
    }
    let mut seen: BTreeMap<&str, PathBuf> = BTreeMap::new();
    for (path, public_key) in files.locate_verified() {
        let kid = public_key.protected.kid.as_str();
        if let Some(previous) = seen.insert(kid, path.clone()) {
            let check = build_duplicate_kid_check(kid, &previous, &path);
            return log.record_gate(check, None);
        }
    }
    let message = "Active and incoming member kids are unique";
    log.record_gate(
        DoctorCheck::ok(CheckId::MembersUnique, subject, message),
        Some(()),
    )
}

/// Two files carrying one kid, named by path: the handles alone cannot tell
/// a member's active file from the same member's incoming one.
pub(super) fn build_duplicate_kid_check(kid: &str, first: &Path, second: &Path) -> DoctorCheck {
    let (first, second) = (
        format_path_relative_to_cwd(first),
        format_path_relative_to_cwd(second),
    );
    let reason = format!("{first} conflicts with {second}");
    DoctorCheck::issue(
        CheckId::MembersUnique,
        MemberIssue::DuplicateKid {
            kid: kid.to_string(),
            first,
            second,
        },
        DoctorSubject::General(kid.to_string()),
        "Two member files carry the same kid",
    )
    .with_reason(reason)
}

/// members.present: whether members/active holds anybody.
pub(super) fn check_members_present(log: &mut DoctorCheckLog, files: &MemberFiles) -> Gate<()> {
    let shown = format_path_relative_to_cwd(&files.active_dir);
    if let Err(blockers) = &files.active_set {
        let subject = DoctorSubject::Path(shown);
        return log.record_blocked(CheckId::MembersPresent, subject, blockers.clone());
    }
    if files.active.is_empty() {
        let check = DoctorCheck::issue(
            CheckId::MembersPresent,
            MemberIssue::NoActiveMembers {
                path: shown.clone(),
            },
            DoctorSubject::Path(shown),
            "No active members found",
        );
        return log.record_gate(check, None);
    }
    let message = format!("{} active member file(s) found", files.active.len());
    log.record_gate(
        DoctorCheck::ok(CheckId::MembersPresent, DoctorSubject::Path(shown), message),
        Some(()),
    )
}

/// The reader as the member checks see them.
pub(super) struct ReaderKey<'a> {
    pub(super) source: DoctorKeySource,
    pub(super) handle: Option<&'a str>,
    pub(super) kid: &'a Gate<String>,
}

/// members.reader: the reader's standing in this workspace.
///
/// The standing is passed on only when the reader can read here: as an
/// active member, or with the key from the environment. A reader waiting to
/// join, or outside the workspace, keeps the store checks from running for
/// them until that is settled. With no active member at all there is nobody
/// to stand among, so the standing waits for members.present.
pub(super) fn check_members_reader(
    log: &mut DoctorCheckLog,
    files: &MemberFiles,
    present: &Gate<()>,
    reader: &ReaderKey<'_>,
) -> (Gate<ReaderRole>, ReaderRole) {
    let subject = DoctorSubject::General("reader".to_string());
    // An empty member set leaves nobody to stand among; a set that is only
    // partly read still tells where the reader stands among what verified.
    let present = if files.active.is_empty() {
        present.clone()
    } else {
        Ok(())
    };
    let kid = match (reader.kid, &present) {
        (Ok(kid), Ok(())) => kid,
        (Err(blockers), _) | (_, Err(blockers)) => {
            let role = derive_unknown_role(reader.source);
            return (
                log.record_blocked(CheckId::MembersReader, subject, blockers.clone()),
                role,
            );
        }
    };
    if reader.source == DoctorKeySource::Environment {
        let message = "The reader reads with KAPSARO_PRIVATE_KEY";
        let check = DoctorCheck::ok(CheckId::MembersReader, subject, message);
        return (log.record_gate(check, Some(ReaderRole::Ci)), ReaderRole::Ci);
    }
    judge_keystore_standing(log, files, kid, reader.handle)
}

/// Where a reader with their own key stands: listed as active, waiting in
/// members/incoming, or in neither list once every file was read.
fn judge_keystore_standing(
    log: &mut DoctorCheckLog,
    files: &MemberFiles,
    kid: &str,
    handle: Option<&str>,
) -> (Gate<ReaderRole>, ReaderRole) {
    let subject = DoctorSubject::General("reader".to_string());
    let listed = |keys: &[PublicKey]| keys.iter().any(|key| key.protected.kid == kid);
    let (kind, role) = if listed(&files.active) {
        let check = DoctorCheck::ok(
            CheckId::MembersReader,
            subject,
            "The reader is an active member",
        );
        return (
            log.record_gate(check, Some(ReaderRole::Active)),
            ReaderRole::Active,
        );
    } else if listed(&files.incoming) {
        let member = handle.unwrap_or_default().to_string();
        (
            MemberIssue::AwaitingApproval { member },
            ReaderRole::Incoming,
        )
    } else if let Err(blockers) = &files.all_set {
        let gate = log.record_blocked(CheckId::MembersReader, subject, blockers.clone());
        return (gate, ReaderRole::NonMember);
    } else {
        (MemberIssue::NotAMember, ReaderRole::NonMember)
    };
    let message = match role {
        ReaderRole::Incoming => "The reader is waiting to join",
        _ => "The reader is not a member",
    };
    let check = DoctorCheck::issue(CheckId::MembersReader, kind, subject, message);
    (log.record_gate(check, None), role)
}

/// The standing of a reader whose key could not be read: without a key the
/// reader is in neither list.
fn derive_unknown_role(source: DoctorKeySource) -> ReaderRole {
    match source {
        DoctorKeySource::Environment => ReaderRole::Ci,
        DoctorKeySource::Keystore => ReaderRole::NonMember,
    }
}

/// members.incoming: members besides the reader waiting to be accepted.
/// Who waits is decided only once every kid names one member.
pub(super) fn check_members_incoming(
    log: &mut DoctorCheckLog,
    files: &MemberFiles,
    unique: &Gate<()>,
    reader_kid: Option<&str>,
) {
    if let Err(blockers) = unique {
        let subject = DoctorSubject::General("members/incoming".to_string());
        let _: Gate<()> = log.record_blocked(CheckId::MembersIncoming, subject, blockers.clone());
        return;
    }
    let pending: Vec<String> = (files.incoming.iter())
        .filter(|key| Some(key.protected.kid.as_str()) != reader_kid)
        .map(|key| key.protected.subject_handle.clone())
        .collect();
    let subject = DoctorSubject::General("members/incoming".to_string());
    if pending.is_empty() {
        log.record(DoctorCheck::ok(
            CheckId::MembersIncoming,
            subject,
            "No other member is waiting to join",
        ));
        return;
    }
    let message = format!("{} member(s) waiting to join", pending.len());
    log.record(DoctorCheck::issue(
        CheckId::MembersIncoming,
        MemberIssue::IncomingMembersPending { members: pending },
        subject,
        message,
    ));
}

/// members.expiry: when the other members' keys stop working. The reader's
/// own key is key.expiry's.
pub(super) fn check_members_expiry(
    log: &mut DoctorCheckLog,
    files: &MemberFiles,
    reader_kid: Option<&str>,
) {
    let now = OffsetDateTime::now_utc();
    let others = (files.verified()).filter(|key| Some(key.protected.kid.as_str()) != reader_kid);
    for public_key in others {
        let handle = &public_key.protected.subject_handle;
        let status = check_key_expiry(&public_key.protected.expires_at, now);
        log.record(build_member_expiry_check(handle, status));
    }
}

/// Grade a member key's expiry; an expiry that cannot be read is as unusable
/// as an expired one.
pub(super) fn build_member_expiry_check(
    member: &str,
    status: Result<KeyExpiryStatus>,
) -> DoctorCheck {
    let subject = DoctorSubject::Member(member.to_string());
    let member = member.to_string();
    let (kind, message, reason) = match status {
        Ok(KeyExpiryStatus::Valid) => {
            return DoctorCheck::ok(
                CheckId::MembersExpiry,
                subject,
                "Key has sufficient validity",
            )
        }
        Ok(KeyExpiryStatus::ExpiringSoon {
            expires_at,
            days_remaining,
        }) => (
            MemberIssue::KeyExpiring {
                member,
                expires_at: expires_at.clone(),
                days_remaining,
            },
            "Key expiry is near",
            format!("expires_at: {expires_at}; days remaining: {days_remaining}"),
        ),
        Ok(KeyExpiryStatus::Expired { expires_at }) => (
            MemberIssue::KeyExpired {
                member,
                expires_at: expires_at.clone(),
            },
            "Key is expired",
            format!("expires_at: {expires_at}"),
        ),
        Err(error) => (
            MemberIssue::KeyExpiryUnknown { member },
            "Key expiry could not be checked",
            error.format_user_message().to_string(),
        ),
    };
    DoctorCheck::issue(CheckId::MembersExpiry, kind, subject, message).with_reason(reason)
}

/// members.github: whether each member's GitHub binding matches the account.
pub(super) fn check_members_github(log: &mut DoctorCheckLog, files: &MemberFiles) {
    for public_key in files.verified() {
        let handle = &public_key.protected.subject_handle;
        let check = match has_github_binding(public_key) {
            false => build_missing_github_binding_check(handle),
            true => build_github_check(handle, block_on_result(verify_github_account(public_key))),
        };
        log.record(check);
    }
}

fn has_github_binding(public_key: &PublicKey) -> bool {
    (public_key.protected.binding_claims.as_ref())
        .and_then(|claims| claims.github_account.as_ref())
        .is_some()
}

pub(super) fn build_missing_github_binding_check(member: &str) -> DoctorCheck {
    DoctorCheck::note(
        CheckId::MembersGithub,
        DoctorNoteKind::GithubUnbound {
            members: vec![member.to_string()],
        },
        DoctorSubject::Member(member.to_string()),
        "GitHub binding is not configured",
    )
}

/// Grade one online verification; one that could not reach GitHub says
/// nothing about the binding, so it is left unchecked.
pub(super) fn build_github_check(
    member: &str,
    verification: Result<VerificationResult>,
) -> DoctorCheck {
    let subject = DoctorSubject::Member(member.to_string());
    let result = match verification {
        Ok(result) => result,
        Err(error) => {
            return DoctorCheck::not_checked(
                CheckId::MembersGithub,
                subject,
                "GitHub verification was not completed",
            )
            .with_reason(error.format_user_message())
        }
    };
    match result.status {
        VerificationStatus::Verified => DoctorCheck::ok(
            CheckId::MembersGithub,
            subject,
            "GitHub account and SSH key match",
        ),
        VerificationStatus::Failed => DoctorCheck::issue(
            CheckId::MembersGithub,
            MemberIssue::GithubVerificationFailed {
                member: member.to_string(),
            },
            subject,
            "GitHub verification failed",
        )
        .with_reason(result.message),
        VerificationStatus::NotConfigured => {
            build_missing_github_binding_check(member).with_reason(result.message)
        }
    }
}

/// How the active members split between the hybrid and the traditional key kind.
pub(super) struct KeyKindCensus {
    pub(super) fully_hybrid: bool,
    /// Handles of the members holding the traditional key, in member order.
    pub(super) traditional_members: Vec<String>,
}

/// The wording of one informational member key report.
pub(super) struct MemberKeyKindReport {
    all_hybrid_message: &'static str,
    traditional_message_prefix: &'static str,
}

pub(super) const MEMBER_KEM_REPORT: MemberKeyKindReport = MemberKeyKindReport {
    all_hybrid_message: "All verified active members use hybrid post-quantum (X-Wing) keys",
    traditional_message_prefix: "Verified active members with X25519 keys",
};

pub(super) const MEMBER_SIG_REPORT: MemberKeyKindReport = MemberKeyKindReport {
    all_hybrid_message:
        "All verified active members use hybrid post-quantum (ML-DSA-65 + Ed25519) signing keys",
    traditional_message_prefix: "Verified active members with Ed25519 signing keys",
};

/// members.key_kinds: which verified active members still hold X25519 KEM
/// keys or Ed25519 signing keys. The answer is information only, and the
/// whole team is called hybrid only when every active file verified.
pub(super) fn check_members_key_kinds(log: &mut DoctorCheckLog, files: &MemberFiles) {
    let all_verified = files.active_set.is_ok();
    if let Ok(suites) = WrapSuiteSet::from_public_keys(files.active.iter()) {
        let census = KeyKindCensus {
            fully_hybrid: suites.is_fully_hybrid(),
            traditional_members: suites.x25519_recipients(),
        };
        log.extend(build_member_key_kind_check(
            MEMBER_KEM_REPORT,
            census,
            all_verified,
        ));
    }
    if let Ok(kinds) = SigKindSet::from_public_keys(files.active.iter()) {
        let census = KeyKindCensus {
            fully_hybrid: kinds.is_fully_hybrid(),
            traditional_members: kinds.ed25519_members(),
        };
        log.extend(build_member_key_kind_check(
            MEMBER_SIG_REPORT,
            census,
            all_verified,
        ));
    }
}

pub(super) fn build_member_key_kind_check(
    report: MemberKeyKindReport,
    census: KeyKindCensus,
    all_verified: bool,
) -> Option<DoctorCheck> {
    let message = if all_verified && census.fully_hybrid {
        report.all_hybrid_message.to_string()
    } else if !census.traditional_members.is_empty() {
        let handles = census.traditional_members.join(", ");
        format!("{}: {handles}", report.traditional_message_prefix)
    } else {
        return None;
    };
    let subject = DoctorSubject::General("members/active".to_string());
    Some(DoctorCheck::ok(CheckId::MembersKeyKinds, subject, message))
}

/// The active members by kid, for judging signers and recipients, once the
/// set is complete, unique and not empty.
pub(super) fn index_active_members(
    files: &Gate<MemberFiles>,
    unique: &Gate<()>,
    present: &Gate<()>,
) -> Gate<BTreeMap<String, PublicKey>> {
    let files = files.as_ref().map_err(Clone::clone)?;
    let mut blockers = Vec::new();
    for gate in [&files.active_set, unique, present] {
        if let Err(stopped) = gate {
            blockers.extend_from_slice(stopped.indexes());
        }
    }
    let complete = files.active_set.is_ok() && unique.is_ok() && present.is_ok();
    if !complete {
        return Err(Blockers::from_indexes(blockers));
    }
    let index = (files.active.iter()).map(|key| (key.protected.kid.clone(), key.clone()));
    Ok(index.collect())
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_members_key_kinds_test.rs"]
mod service_doctor_members_key_kinds_test;
