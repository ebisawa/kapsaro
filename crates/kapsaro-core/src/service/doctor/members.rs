// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Doctor checks for active and incoming member files in the workspace.
//! Validates each member file, its key expiry and GitHub binding, and checks kid uniqueness across members.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use time::OffsetDateTime;

use crate::feature::context::expiry::{check_key_expiry, KeyExpiryStatus};
use crate::feature::envelope::suite::WrapSuiteSet;
use crate::feature::member::signing_kinds::SigKindSet;
use crate::feature::member::verification::{
    derive_member_handle_from_path, verify_member_public_key_file, VerifiedMemberFile,
};
use crate::io::ssh::protocol::build_sha256_fingerprint;
use crate::io::verify_online::github::verify_github_account;
use crate::io::verify_online::{VerificationResult, VerificationStatus};
use crate::io::workspace::members::{
    open_member_documents_at, MemberDocuments, MemberStatus, MEMBERS_DIR_NAME,
};
use crate::model::public_key::PublicKey;
use crate::support::fs::anchor::AnchoredDir;
use crate::support::path::format_path_relative_to_cwd;
use crate::support::runtime::block_on_result;
use crate::{Error, Result};

use super::finding::{DoctorArea, DoctorMemberKey, DoctorNoteKind, MemberIssue};
use super::reader::{MemberRoster, RosterMember};
use super::types::{DoctorCheck, DoctorSubject};

/// The checks over a workspace's members and the members that verified.
pub(crate) struct MemberDiagnosis {
    pub(crate) checks: Vec<DoctorCheck>,
    pub(crate) roster: MemberRoster,
}

/// Diagnose the member documents the workspace holds.
///
/// Both status directories are listed through the descriptor this run bound to,
/// and every document is read relative to the directory its listing came from,
/// so the whole report describes one workspace even if the path that reached it
/// is repointed while the diagnosis runs.
pub(crate) fn check_members(workspace: &AnchoredDir) -> Result<MemberDiagnosis> {
    let active = open_member_documents_at(workspace, MemberStatus::Active)?;
    let incoming = open_member_documents_at(workspace, MemberStatus::Incoming)?;

    let (mut checks, active_keys) = check_active_members(&active);
    let (incoming_checks, incoming_keys) = check_incoming_members(&incoming);
    checks.extend(incoming_checks);
    checks.push(check_kid_uniqueness(&active, &incoming));
    let roster = MemberRoster {
        active: active_keys.iter().map(build_roster_member).collect(),
        incoming: incoming_keys.iter().map(build_roster_member).collect(),
    };
    Ok(MemberDiagnosis { checks, roster })
}

/// Name a verified member and the fingerprint `kapsaro member show` prints for them.
fn build_roster_member(public_key: &PublicKey) -> RosterMember {
    RosterMember {
        key: DoctorMemberKey {
            member_handle: public_key.protected.subject_handle.clone(),
            kid: public_key.protected.kid.clone(),
        },
        fingerprint: build_sha256_fingerprint(&public_key.protected.attestation.pub_).ok(),
    }
}

fn check_active_members(documents: &MemberDocuments) -> (Vec<DoctorCheck>, Vec<PublicKey>) {
    if documents.names().is_empty() {
        return (
            vec![check_missing_active_members(documents.dir_path())],
            Vec::new(),
        );
    }

    let mut checks = vec![check_present_active_members(documents.names().len())];
    let verified_keys = extend_member_document_checks(&mut checks, documents, MemberStatus::Active);
    let member_count = documents.names().len();
    checks.extend(check_active_member_kem(&verified_keys, member_count));
    checks.extend(check_active_member_sig(&verified_keys, member_count));
    (checks, verified_keys)
}

/// Report which verified active members still hold X25519 keys; the answer is information only.
///
/// Hybrid is claimed for the whole team only when every member file verified.
/// The keys were validated while their documents were verified, so the suites
/// can be read off them; nothing is reported when nothing can be confirmed.
fn check_active_member_kem(
    verified_keys: &[PublicKey],
    member_count: usize,
) -> Option<DoctorCheck> {
    let suites = WrapSuiteSet::from_public_keys(verified_keys.iter()).ok()?;
    build_member_key_kind_check(
        MEMBER_KEM_REPORT,
        KeyKindCensus {
            fully_hybrid: suites.is_fully_hybrid(),
            traditional_members: suites.x25519_recipients(),
        },
        verified_keys.len() == member_count,
    )
}

/// Report which verified active members still hold Ed25519 signing keys; the answer is information only.
///
/// It follows the same rule as the KEM report: the whole team is called hybrid
/// only when every member file verified, and nothing is reported when nothing
/// can be confirmed.
fn check_active_member_sig(
    verified_keys: &[PublicKey],
    member_count: usize,
) -> Option<DoctorCheck> {
    let kinds = SigKindSet::from_public_keys(verified_keys.iter()).ok()?;
    build_member_key_kind_check(
        MEMBER_SIG_REPORT,
        KeyKindCensus {
            fully_hybrid: kinds.is_fully_hybrid(),
            traditional_members: kinds.ed25519_members(),
        },
        verified_keys.len() == member_count,
    )
}

/// How the active members split between the hybrid and the traditional key kind.
pub(super) struct KeyKindCensus {
    pub(super) fully_hybrid: bool,
    /// Handles of the members holding the traditional key, in member order.
    pub(super) traditional_members: Vec<String>,
}

/// The wording of one informational member key report.
pub(super) struct MemberKeyKindReport {
    id: &'static str,
    all_hybrid_message: &'static str,
    traditional_message_prefix: &'static str,
}

pub(super) const MEMBER_KEM_REPORT: MemberKeyKindReport = MemberKeyKindReport {
    id: "members.active.kem",
    all_hybrid_message: "All verified active members use hybrid post-quantum (X-Wing) keys",
    traditional_message_prefix: "Verified active members with X25519 keys",
};

pub(super) const MEMBER_SIG_REPORT: MemberKeyKindReport = MemberKeyKindReport {
    id: "members.active.sig",
    all_hybrid_message:
        "All verified active members use hybrid post-quantum (ML-DSA-65 + Ed25519) signing keys",
    traditional_message_prefix: "Verified active members with Ed25519 signing keys",
};

pub(super) fn build_member_key_kind_check(
    report: MemberKeyKindReport,
    census: KeyKindCensus,
    all_verified: bool,
) -> Option<DoctorCheck> {
    let message = if all_verified && census.fully_hybrid {
        report.all_hybrid_message.to_string()
    } else if !census.traditional_members.is_empty() {
        format!(
            "{}: {}",
            report.traditional_message_prefix,
            census.traditional_members.join(", ")
        )
    } else {
        return None;
    };
    Some(DoctorCheck::ok(
        report.id,
        DoctorArea::Members,
        DoctorSubject::General("members/active".to_string()),
        message,
    ))
}

pub(super) fn check_missing_active_members(active_dir: &Path) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(active_dir);
    DoctorCheck::issue(
        "members.active.present",
        MemberIssue::NoActiveMembers {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "No active members found",
    )
}

pub(super) fn check_present_active_members(count: usize) -> DoctorCheck {
    DoctorCheck::ok(
        "members.active.present",
        DoctorArea::Members,
        DoctorSubject::General("members/active".to_string()),
        format!("{} active member file(s) found", count),
    )
}

fn check_incoming_members(documents: &MemberDocuments) -> (Vec<DoctorCheck>, Vec<PublicKey>) {
    if documents.names().is_empty() {
        return (
            vec![check_empty_incoming_members(documents.dir_path())],
            Vec::new(),
        );
    }

    let members = documents
        .names()
        .iter()
        .map(|name| derive_member_handle_from_path(&documents.document_path(name)))
        .collect();
    let mut checks = vec![check_pending_incoming_members(members)];
    let verified_keys =
        extend_member_document_checks(&mut checks, documents, MemberStatus::Incoming);
    (checks, verified_keys)
}

pub(super) fn check_empty_incoming_members(incoming_dir: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        "members.incoming.empty",
        DoctorArea::Members,
        DoctorSubject::Path(format_path_relative_to_cwd(incoming_dir)),
        "No incoming members",
    )
}

pub(super) fn check_pending_incoming_members(members: Vec<String>) -> DoctorCheck {
    let message = format!("{} incoming member file(s) pending", members.len());
    DoctorCheck::issue(
        "members.incoming.pending",
        MemberIssue::IncomingMembersPending { members },
        DoctorSubject::General("members/incoming".to_string()),
        message,
    )
}

fn extend_member_document_checks(
    checks: &mut Vec<DoctorCheck>,
    documents: &MemberDocuments,
    status: MemberStatus,
) -> Vec<PublicKey> {
    let mut verified_keys = Vec::new();
    for name in documents.names() {
        let verified = verify_member_document(status, documents, name);
        checks.extend(verified.checks);
        verified_keys.extend(verified.public_key);
    }
    verified_keys
}

/// The findings for one member document, with its key when it verified.
struct MemberDocumentChecks {
    checks: Vec<DoctorCheck>,
    public_key: Option<PublicKey>,
}

impl MemberDocumentChecks {
    fn failed(check: DoctorCheck) -> Self {
        Self {
            checks: vec![check],
            public_key: None,
        }
    }
}

/// Load and verify one member document.
///
/// The verification also requires the file stem to be the handle the document
/// carries, so a renamed document is reported here as an invalid member file.
fn verify_member_document(
    status: MemberStatus,
    documents: &MemberDocuments,
    name: &str,
) -> MemberDocumentChecks {
    let path = documents.document_path(name);
    let member_handle = derive_member_handle_from_path(&path);
    let public_key = match documents.load(name) {
        Ok(public_key) => public_key,
        Err(error) => {
            return MemberDocumentChecks::failed(build_invalid_member_file_check(
                status,
                &path,
                &member_handle,
                "Member file could not be loaded",
                error.format_user_message(),
            ))
        }
    };

    match verify_member_public_key_file(
        &public_key,
        Some(&member_handle),
        &format_path_relative_to_cwd(&path),
    ) {
        Ok(verified) => MemberDocumentChecks {
            public_key: Some(verified.public_key.clone()),
            checks: build_verified_member_checks(status, &path, verified),
        },
        Err(error) => MemberDocumentChecks::failed(build_invalid_member_file_check(
            status,
            &path,
            &member_handle,
            "Member file verification failed",
            error.format_user_message(),
        )),
    }
}

fn member_file_check_id(status: MemberStatus) -> &'static str {
    match status {
        MemberStatus::Active => "members.active.file",
        MemberStatus::Incoming => "members.incoming.file",
    }
}

/// Report a member document that does not load or verify, under its status.
pub(super) fn build_invalid_member_file_check(
    status: MemberStatus,
    path: &Path,
    member_handle: &str,
    message: &str,
    reason: &str,
) -> DoctorCheck {
    let member = member_handle.to_string();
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
        member_file_check_id(status),
        kind,
        DoctorSubject::Path(path),
        message,
    )
    .with_reason(reason)
}

fn build_verified_member_checks(
    status: MemberStatus,
    path: &Path,
    verified: VerifiedMemberFile,
) -> Vec<DoctorCheck> {
    let member_handle = verified.member_handle.as_str();
    vec![
        build_valid_member_file_check(status, path, member_handle),
        check_member_expiry(member_handle, path, &verified.public_key),
        check_github_verification(member_handle, &verified.public_key),
    ]
}

pub(super) fn build_valid_member_file_check(
    status: MemberStatus,
    path: &Path,
    member_handle: &str,
) -> DoctorCheck {
    DoctorCheck::ok(
        member_file_check_id(status),
        DoctorArea::Members,
        DoctorSubject::Member(member_handle.to_string()),
        format!("{} is valid", format_path_relative_to_cwd(path)),
    )
}

fn check_github_verification(member_handle: &str, public_key: &PublicKey) -> DoctorCheck {
    if !has_github_binding(public_key) {
        return check_missing_github_binding(member_handle);
    }
    build_github_check(
        member_handle,
        block_on_result(verify_github_account(public_key)),
    )
}

fn has_github_binding(public_key: &PublicKey) -> bool {
    public_key
        .protected
        .binding_claims
        .as_ref()
        .and_then(|claims| claims.github_account.as_ref())
        .is_some()
}

pub(super) fn check_missing_github_binding(member_handle: &str) -> DoctorCheck {
    DoctorCheck::note(
        "github.verify",
        DoctorNoteKind::GithubUnbound {
            members: vec![member_handle.to_string()],
        },
        DoctorSubject::Member(member_handle.to_string()),
        "GitHub binding is not configured",
    )
}

/// Grade one online verification.
///
/// A verification that could not reach GitHub says nothing about the binding,
/// so it is left unchecked rather than counted against the member.
pub(super) fn build_github_check(
    member_handle: &str,
    verification: Result<VerificationResult>,
) -> DoctorCheck {
    let subject = DoctorSubject::Member(member_handle.to_string());
    let result = match verification {
        Ok(result) => result,
        Err(error) => {
            return DoctorCheck::not_checked(
                "github.verify",
                DoctorArea::Members,
                subject,
                "GitHub verification was not completed",
            )
            .with_reason(error.format_user_message())
        }
    };
    match result.status {
        VerificationStatus::Verified => DoctorCheck::ok(
            "github.verify",
            DoctorArea::Members,
            subject,
            "GitHub account and SSH key match",
        ),
        VerificationStatus::Failed => DoctorCheck::issue(
            "github.verify",
            MemberIssue::GithubVerificationFailed {
                member: member_handle.to_string(),
            },
            subject,
            "GitHub verification failed",
        )
        .with_reason(result.message),
        VerificationStatus::NotConfigured => {
            check_missing_github_binding(member_handle).with_reason(result.message)
        }
    }
}

/// Judge the expiry on the document the validation above already read, so the
/// finding describes the same document rather than whatever a second read of
/// the name would reach.
fn check_member_expiry(member_handle: &str, path: &Path, public_key: &PublicKey) -> DoctorCheck {
    let result = check_key_expiry(&public_key.protected.expires_at, OffsetDateTime::now_utc());
    build_member_expiry_check(member_handle, path, result)
}

/// Grade a member key's expiry; an expiry that cannot be read is as unusable as an expired one.
pub(super) fn build_member_expiry_check(
    member_handle: &str,
    path: &Path,
    result: Result<KeyExpiryStatus>,
) -> DoctorCheck {
    let status = match result {
        Ok(status) => status,
        Err(error) => return build_unknown_member_expiry_check(member_handle, path, &error),
    };
    let member = member_handle.to_string();
    let subject = DoctorSubject::Member(member.clone());
    let (reason, kind, message) = match status {
        KeyExpiryStatus::Valid => {
            let message = "Key has sufficient validity";
            return DoctorCheck::ok("key.expiry", DoctorArea::Members, subject, message);
        }
        KeyExpiryStatus::ExpiringSoon {
            expires_at,
            days_remaining,
        } => (
            format!("expires_at: {expires_at}; days remaining: {days_remaining}"),
            MemberIssue::KeyExpiring {
                member,
                expires_at,
                days_remaining,
            },
            "Key expiry is near",
        ),
        KeyExpiryStatus::Expired { expires_at } => (
            format!("expires_at: {expires_at}"),
            MemberIssue::KeyExpired { member, expires_at },
            "Key is expired",
        ),
    };
    DoctorCheck::issue("key.expiry", kind, subject, message).with_reason(reason)
}

fn build_unknown_member_expiry_check(
    member_handle: &str,
    path: &Path,
    error: &Error,
) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    DoctorCheck::issue(
        "key.expiry",
        MemberIssue::KeyExpiryUnknown {
            member: member_handle.to_string(),
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Key expiry could not be checked",
    )
    .with_reason(error.format_user_message())
}

/// A document that will not load is left to the per-document checks above,
/// which report it under its own member: a kid that cannot be read conflicts
/// with nothing, and naming it twice would say the same failure twice.
fn check_kid_uniqueness(active: &MemberDocuments, incoming: &MemberDocuments) -> DoctorCheck {
    let mut seen: BTreeMap<String, PathBuf> = BTreeMap::new();
    for documents in [active, incoming] {
        for name in documents.names() {
            let Ok(public_key) = documents.load(name) else {
                continue;
            };
            let path = documents.document_path(name);
            let kid = public_key.protected.kid;
            if let Some(previous) = seen.insert(kid.clone(), path.clone()) {
                return check_duplicate_kid(kid, &previous, &path);
            }
        }
    }
    DoctorCheck::ok(
        "members.kid_unique",
        DoctorArea::Members,
        DoctorSubject::General(MEMBERS_DIR_NAME.to_string()),
        "Active and incoming member kids are unique",
    )
}

pub(super) fn check_duplicate_kid(kid: String, previous: &Path, path: &Path) -> DoctorCheck {
    let first = format_path_relative_to_cwd(previous);
    let second = format_path_relative_to_cwd(path);
    let reason = format!("{first} conflicts with {second}");
    DoctorCheck::issue(
        "members.kid_unique",
        MemberIssue::DuplicateKid {
            kid: kid.clone(),
            first,
            second,
        },
        DoctorSubject::General(kid),
        "Duplicate kid found in workspace members",
    )
    .with_reason(reason)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_members_kem_test.rs"]
mod service_doctor_members_kem_test;

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_members_sig_test.rs"]
mod service_doctor_members_sig_test;
