// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Doctor checks for encrypted artifacts found in the workspace.
//! Verifies format, signature, signer and recipient membership, and disclosure history for each artifact.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::feature::artifact::{
    artifact_recipient_evidence, artifact_signature_alg, verify_artifact_signature,
};
use crate::feature::envelope::suite::WrapSuiteSet;
use crate::feature::trust::judgment::{
    build_active_members_by_kid, ActiveMemberSnapshot, CurrentMemberMatch, KidSetMatch,
};
use crate::feature::trust::recipient_sets::{
    find_recipient_handle_mismatch, ArtifactRecipientEvidence, RecipientHandleMismatch,
};
use crate::format::content::EncContent;
use crate::format::signature::SigAlg;
use crate::io::workspace::members::{
    load_active_member_files_at, ACTIVE_DIR_NAME, MEMBERS_DIR_NAME,
};
use crate::io::workspace::setup::SECRETS_DIR_NAME;
use crate::model::common::RemovedRecipient;
use crate::model::public_key::PublicKey;
use crate::model::verification::SignatureVerificationProof;
use crate::service::artifact::{
    list_workspace_encrypted_artifacts_at, load_artifact_content, ArtifactRef,
};
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::relative::DirectoryFd;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, Result};

use super::finding::{DoctorArea, DoctorMemberKey, SecretIssue};
use super::types::{CheckOutcome, DoctorCheck, DoctorSubject};

mod env_key;

use self::env_key::EnvKeyRules;
pub(crate) use self::env_key::{EnvKeyApprovals, EnvKeyReader};

/// What one store whose signature verified says about who can read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoreFacts {
    pub(crate) name: String,
    /// The member who signed the store last.
    pub(crate) signer: DoctorMemberKey,
    pub(crate) recipient_kids: Vec<String>,
    /// The active members the store is not encrypted for, as the recipient
    /// check found them; empty when members/active could not be read.
    pub(crate) left_out: Vec<DoctorMemberKey>,
    /// Whether the environment key can read the store; false outside that mode.
    pub(crate) env_key_readable: bool,
}

impl StoreFacts {
    /// Whether the key `kid` names is one of the store's recipients.
    pub(crate) fn is_readable_by(&self, kid: &str) -> bool {
        self.recipient_kids.iter().any(|recipient| recipient == kid)
    }
}

/// The checks over a workspace's stores and the facts they established.
pub(crate) struct ArtifactDiagnosis {
    pub(crate) checks: Vec<DoctorCheck>,
    /// How many stores the listing found.
    pub(crate) discovered: usize,
    pub(crate) stores: Vec<StoreFacts>,
}

/// Diagnose every artifact the workspace holds.
///
/// The artifacts and the member set they are judged against are both read
/// through the descriptor the diagnosis bound to, so the whole check speaks
/// about the tree the run started in even if the workspace path is repointed
/// while it runs.
pub(crate) fn check_artifacts(
    workspace_dir: &AnchoredDir,
    env_key: Option<&EnvKeyReader>,
) -> Result<ArtifactDiagnosis> {
    let listing = list_workspace_encrypted_artifacts_at(workspace_dir)?;
    let secrets_dir = workspace_dir.path().join(SECRETS_DIR_NAME);
    let secrets_subject = DoctorSubject::Path(format_path_relative_to_cwd(&secrets_dir));
    let mut checks: Vec<DoctorCheck> = listing
        .warnings
        .iter()
        .map(|warning| build_skipped_entry_check(&secrets_subject, warning))
        .collect();
    let discovered = listing.artifacts.len();
    let mut stores = Vec::new();
    if discovered > 0 {
        let active_members = resolve_active_member_index(workspace_dir, &mut checks);
        let env_key = env_key.map(|reader| EnvKeyRules::build(reader, &active_members));
        checks.push(build_discovered_check(secrets_subject, discovered));
        for artifact in listing.artifacts {
            let (store_checks, facts) =
                check_artifact(&artifact, &active_members, env_key.as_ref());
            checks.extend(store_checks);
            stores.extend(facts);
        }
    } else {
        checks.push(build_discovered_check(secrets_subject, 0));
    }
    Ok(ArtifactDiagnosis {
        checks,
        discovered,
        stores,
    })
}

/// How many artifacts the listing found; none at all is a workspace that
/// simply holds no secret yet.
pub(super) fn build_discovered_check(secrets_subject: DoctorSubject, count: usize) -> DoctorCheck {
    let message = if count == 0 {
        "No encrypted artifacts found".to_string()
    } else {
        format!("{count} encrypted artifact(s) found")
    };
    DoctorCheck::ok(
        "artifacts.discovered",
        DoctorArea::Secrets,
        secrets_subject,
        message,
    )
}

/// The active member set the signer and recipient judgments are made against.
///
/// A set that could not be read is kept apart from an empty one. Judging on an
/// empty set would mark every artifact as signed by somebody who is no longer a
/// member and send the operator to rewrap, which repairs nothing when the real
/// fault is that members/active cannot be read.
enum ActiveMemberIndex {
    Loaded(BTreeMap<String, PublicKey>),
    Unreadable,
}

/// Read the member set once, reporting a failure as a finding of its own.
fn resolve_active_member_index(
    workspace_dir: &AnchoredDir,
    checks: &mut Vec<DoctorCheck>,
) -> ActiveMemberIndex {
    match load_active_member_index(workspace_dir) {
        Ok(index) => ActiveMemberIndex::Loaded(index),
        Err(error) => {
            let active_dir = workspace_dir
                .path()
                .join(MEMBERS_DIR_NAME)
                .join(ACTIVE_DIR_NAME);
            checks.push(build_unreadable_active_members_check(
                &active_dir,
                error.format_user_message(),
            ));
            ActiveMemberIndex::Unreadable
        }
    }
}

pub(super) fn build_unreadable_active_members_check(
    active_dir: &Path,
    reason: &str,
) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(active_dir);
    DoctorCheck::issue(
        "artifacts.active_members",
        SecretIssue::ActiveMembersUnreadable {
            path: shown.clone(),
        },
        DoctorSubject::Path(shown),
        "Active members could not be read or indexed, so artifact signers and recipients were not judged",
    )
    .with_reason(reason)
}

/// Report an entry the artifact listing had to leave out.
///
/// An entry nobody can inspect is exactly the one worth naming, so it becomes a
/// finding of its own rather than disappearing behind the artifacts that were
/// readable.
pub(super) fn build_skipped_entry_check(
    secrets_subject: &DoctorSubject,
    warning: &str,
) -> DoctorCheck {
    DoctorCheck::issue(
        "artifacts.entry",
        SecretIssue::EntryUninspectable,
        secrets_subject.clone(),
        "Secrets entry could not be inspected",
    )
    .with_reason(warning)
}

/// One store as the checks over it see it.
pub(super) struct StoreUnderCheck<'a> {
    pub(super) name: String,
    pub(super) path: &'a Path,
    pub(super) subject: DoctorSubject,
}

/// Diagnose one artifact, and record who can read it when its signature holds.
///
/// The format, signature and disclosure history are judged on the artifact
/// alone, so they still run when the member set is unavailable. The two
/// judgments that need that set are reported as not checked, and why is
/// already reported once for the whole run.
fn check_artifact(
    artifact: &ArtifactRef,
    active_members: &ActiveMemberIndex,
    env_key: Option<&EnvKeyRules<'_>>,
) -> (Vec<DoctorCheck>, Option<StoreFacts>) {
    let store = StoreUnderCheck {
        name: artifact.name().to_string(),
        path: artifact.path(),
        subject: DoctorSubject::Artifact(artifact.name().to_string()),
    };
    let content = match load_artifact_content(artifact) {
        Ok(content) => content,
        Err(error) => return (vec![build_unreadable_artifact_check(&store, &error)], None),
    };
    let mut checks = vec![check_artifact_format(&store.subject)];
    let proof = match verify_artifact_signature(&content) {
        Ok(proof) => proof,
        Err(error) => {
            checks.push(build_damaged_artifact_check(&store, &error));
            return (checks, None);
        }
    };
    checks.push(check_valid_artifact_signature(&store.subject));
    let evidence = artifact_recipient_evidence(&content);
    let mut facts = collect_store_facts(&store.name, &proof, evidence.as_ref().ok());
    let (member_checks, left_out) =
        check_member_judgments(&store, &evidence, &proof, active_members);
    checks.extend(member_checks);
    if let Some(facts) = facts.as_mut() {
        facts.left_out = left_out;
    }
    if let (Some(env_key), Some(facts)) = (env_key, facts.as_mut()) {
        let check = env_key.evaluate_access(&store, facts, &content, &proof);
        facts.env_key_readable = check.outcome == CheckOutcome::Ok;
        checks.push(check);
    }
    checks.extend(check_artifact_metadata(&store, &content));
    (checks, facts)
}

/// The judgments that read the artifact's own metadata and nothing else.
fn check_artifact_metadata(store: &StoreUnderCheck<'_>, content: &EncContent) -> Vec<DoctorCheck> {
    let mut checks: Vec<DoctorCheck> = check_signature_alg(content, &store.subject)
        .into_iter()
        .chain(check_hpke_suite(content, &store.subject))
        .collect();
    checks.push(build_disclosure_history_check(
        &store.name,
        &store.subject,
        removed_recipients(content).map(|removed| removed.len()),
    ));
    checks
}

fn collect_store_facts(
    name: &str,
    proof: &SignatureVerificationProof,
    evidence: Option<&ArtifactRecipientEvidence>,
) -> Option<StoreFacts> {
    Some(StoreFacts {
        name: name.to_string(),
        signer: DoctorMemberKey {
            member_handle: proof.member_handle.clone(),
            kid: proof.kid.clone(),
        },
        recipient_kids: evidence?.recipient_set.recipient_kids().to_vec(),
        left_out: Vec::new(),
        env_key_readable: false,
    })
}

/// Judge the signer and recipients against the active member set, or say they
/// went unjudged when the set could not be read. The active members the store
/// leaves out come back with the checks, so the summary reads the same list
/// the issue names.
fn check_member_judgments(
    store: &StoreUnderCheck<'_>,
    evidence: &Result<ArtifactRecipientEvidence>,
    proof: &SignatureVerificationProof,
    active_members: &ActiveMemberIndex,
) -> (Vec<DoctorCheck>, Vec<DoctorMemberKey>) {
    let active_members_by_kid = match active_members {
        ActiveMemberIndex::Loaded(index) => index,
        ActiveMemberIndex::Unreadable => {
            return (build_unjudged_member_checks(&store.subject), Vec::new())
        }
    };
    let snapshot = ActiveMemberSnapshot::new(active_members_by_kid);
    let signer = DoctorMemberKey {
        member_handle: proof.member_handle.clone(),
        kid: proof.kid.clone(),
    };
    let judgment = snapshot.judge_handle_match(&proof.kid, &proof.member_handle);
    let mut checks = vec![build_signer_active_check(
        &store.name,
        &store.subject,
        signer,
        judgment,
    )];
    let (recipient_checks, left_out) =
        check_recipients(&store.name, evidence, active_members_by_kid, &store.subject);
    checks.extend(recipient_checks);
    (checks, left_out)
}

/// Report which signature algorithm signed the artifact; the answer is information only.
///
/// An artifact whose signature cannot be read has already failed the signature
/// check, so it has nothing to add here.
fn check_signature_alg(content: &EncContent, subject: &DoctorSubject) -> Option<DoctorCheck> {
    let alg = artifact_signature_alg(content).ok()?;
    Some(build_signature_alg_check(alg, subject))
}

pub(super) fn build_signature_alg_check(alg: SigAlg, subject: &DoctorSubject) -> DoctorCheck {
    let message = match alg {
        SigAlg::MlDsa65Ed25519 => format!(
            "Signed with the hybrid post-quantum signature ({})",
            alg.as_str()
        ),
        SigAlg::Ed25519 => format!("Signed with Ed25519 ({})", alg.as_str()),
    };
    DoctorCheck::ok(
        "artifact.signature_alg",
        DoctorArea::Secrets,
        subject.clone(),
        message,
    )
}

/// Report which suites protect the artifact; the answer is information only.
///
/// An artifact whose wraps cannot be read has already failed the signature
/// check, so it has nothing to add here.
fn check_hpke_suite(content: &EncContent, subject: &DoctorSubject) -> Option<DoctorCheck> {
    let suites = WrapSuiteSet::from_content(content).ok()?;
    Some(build_hpke_suite_check(&suites, subject))
}

pub(super) fn build_hpke_suite_check(
    suites: &WrapSuiteSet,
    subject: &DoctorSubject,
) -> DoctorCheck {
    let message = if suites.is_fully_hybrid() {
        "All recipients use hybrid post-quantum (X-Wing) wraps".to_string()
    } else {
        format!(
            "Not fully hybrid; X25519 recipients: {}",
            suites.x25519_recipients().join(", ")
        )
    };
    DoctorCheck::ok(
        "artifact.hpke_suite",
        DoctorArea::Secrets,
        subject.clone(),
        message,
    )
}

pub(super) fn build_unreadable_artifact_check(
    store: &StoreUnderCheck<'_>,
    error: &Error,
) -> DoctorCheck {
    DoctorCheck::issue(
        "artifacts.read",
        build_damaged_store(store),
        store.subject.clone(),
        "Artifact could not be read or parsed",
    )
    .with_reason(error.format_user_message())
}

/// A store that cannot be parsed and one whose signature fails are one event
/// to the reader: the last trusted version has to come back.
fn build_damaged_store(store: &StoreUnderCheck<'_>) -> SecretIssue {
    SecretIssue::StoreDamaged {
        store: store.name.clone(),
        path: PathBuf::from(store.path),
    }
}

pub(super) fn check_artifact_format(subject: &DoctorSubject) -> DoctorCheck {
    DoctorCheck::ok(
        "artifacts.format",
        DoctorArea::Secrets,
        subject.clone(),
        "Artifact format was detected",
    )
}

pub(super) fn build_damaged_artifact_check(
    store: &StoreUnderCheck<'_>,
    error: &Error,
) -> DoctorCheck {
    DoctorCheck::issue(
        "artifact.signature",
        build_damaged_store(store),
        store.subject.clone(),
        "Artifact signature verification failed",
    )
    .with_reason(error.format_user_message())
}

pub(super) fn check_valid_artifact_signature(subject: &DoctorSubject) -> DoctorCheck {
    DoctorCheck::ok(
        "artifact.signature",
        DoctorArea::Secrets,
        subject.clone(),
        "Artifact signature is valid",
    )
}

pub(super) fn build_signer_active_check(
    store: &str,
    subject: &DoctorSubject,
    signer: DoctorMemberKey,
    judgment: CurrentMemberMatch,
) -> DoctorCheck {
    let (reason, kind, message) = match judgment {
        CurrentMemberMatch::Matched => {
            let message = "Artifact signer is an active member";
            return DoctorCheck::ok(
                "artifact.signer_active",
                DoctorArea::Secrets,
                subject.clone(),
                message,
            );
        }
        CurrentMemberMatch::MemberHandleMismatch {
            active_member_handle,
        } => (
            format!(
                "signer: {}; active member: {active_member_handle}",
                signer.member_handle
            ),
            SecretIssue::SignerHandleConflict {
                store: store.to_string(),
                signer: signer.member_handle,
                active_member: active_member_handle,
            },
            "Artifact signer kid belongs to another active member",
        ),
        CurrentMemberMatch::Missing => (
            format!("signer: {}; kid: {}", signer.member_handle, signer.kid),
            SecretIssue::SignerNotActive {
                store: store.to_string(),
                signer,
            },
            "Artifact signer is not in current members/active",
        ),
    };
    DoctorCheck::issue("artifact.signer_active", kind, subject.clone(), message).with_reason(reason)
}

fn check_recipients(
    store: &str,
    evidence: &Result<ArtifactRecipientEvidence>,
    active_members_by_kid: &BTreeMap<String, PublicKey>,
    subject: &DoctorSubject,
) -> (Vec<DoctorCheck>, Vec<DoctorMemberKey>) {
    let evidence = match evidence {
        Ok(evidence) => evidence,
        Err(error) => {
            let check = build_uninspectable_recipients_check(store, subject, error);
            return (vec![check], Vec::new());
        }
    };

    let mut checks = Vec::new();
    if let Some(mismatch) =
        find_recipient_handle_mismatch(&evidence.recipient_set, active_members_by_kid)
    {
        checks.push(build_recipient_handle_mismatch_check(
            store, &mismatch, subject,
        ));
    }
    let (missing, stale) = collect_recipient_differences(evidence, active_members_by_kid);
    let left_out = missing.clone();
    checks.extend(build_recipient_set_checks(store, subject, missing, stale));
    (checks, left_out)
}

/// The signer and recipient checks a store gets when the active members could
/// not be read; that failure is reported once, by artifacts.active_members.
pub(super) fn build_unjudged_member_checks(subject: &DoctorSubject) -> Vec<DoctorCheck> {
    ["artifact.signer_active", "artifact.recipients_active"]
        .into_iter()
        .map(|id| {
            DoctorCheck::not_checked(
                id,
                DoctorArea::Secrets,
                subject.clone(),
                "Not judged because the active members could not be read",
            )
        })
        .collect()
}

/// Recipients that cannot be read leave unknown who can decrypt the store.
pub(super) fn build_uninspectable_recipients_check(
    store: &str,
    subject: &DoctorSubject,
    error: &Error,
) -> DoctorCheck {
    DoctorCheck::issue(
        "artifact.recipients_active",
        SecretIssue::RecipientsUninspectable {
            store: store.to_string(),
        },
        subject.clone(),
        "Artifact recipients could not be inspected",
    )
    .with_reason(error.format_user_message())
}

pub(super) fn build_recipient_handle_mismatch_check(
    store: &str,
    mismatch: &RecipientHandleMismatch,
    subject: &DoctorSubject,
) -> DoctorCheck {
    DoctorCheck::issue(
        "artifact.recipient_handle",
        SecretIssue::RecipientHandleConflict {
            store: store.to_string(),
            kid: mismatch.kid.clone(),
            artifact_handle: mismatch.artifact_recipient_handle.clone(),
            active_handle: mismatch.active_member_handle.clone(),
        },
        subject.clone(),
        "Artifact recipient handle label conflicts with members/active",
    )
    .with_reason(format!(
        "kid {} is labeled {} in artifact but {} in members/active",
        mismatch.kid, mismatch.artifact_recipient_handle, mismatch.active_member_handle
    ))
}

/// The active members a store leaves out, and the recipients it keeps that are
/// no longer active, each named by handle and kid.
///
/// Every kid the comparison found stale is reported. A recipient the artifact
/// carries no handle label for is named by its kid, so the store still fails.
fn collect_recipient_differences(
    evidence: &ArtifactRecipientEvidence,
    active_members_by_kid: &BTreeMap<String, PublicKey>,
) -> (Vec<DoctorMemberKey>, Vec<DoctorMemberKey>) {
    let artifact_kids = evidence.recipient_set.recipient_kids();
    let KidSetMatch::Differs {
        missing_active_kids,
        stale_kids,
    } = ActiveMemberSnapshot::new(active_members_by_kid)
        .judge_kid_set_match(artifact_kids.iter().map(String::as_str))
    else {
        return (Vec::new(), Vec::new());
    };
    let missing = missing_active_kids
        .into_iter()
        .filter_map(|kid| {
            let member = active_members_by_kid.get(&kid)?;
            Some(DoctorMemberKey {
                member_handle: member.protected.subject_handle.clone(),
                kid,
            })
        })
        .collect();
    let hints = evidence.recipient_set.recipient_handle_hints();
    let stale = stale_kids
        .into_iter()
        .map(|kid| {
            let hint = hints.iter().find(|hint| hint.kid == kid);
            DoctorMemberKey {
                member_handle: hint
                    .map_or_else(|| kid.clone(), |hint| hint.recipient_handle.clone()),
                kid,
            }
        })
        .collect();
    (missing, stale)
}

/// Grade a store's recipients against the active members.
///
/// A removed member who can still read the store and an active member who
/// cannot are two different events, so each gets a check of its own.
pub(super) fn build_recipient_set_checks(
    store: &str,
    subject: &DoctorSubject,
    missing: Vec<DoctorMemberKey>,
    stale: Vec<DoctorMemberKey>,
) -> Vec<DoctorCheck> {
    if missing.is_empty() && stale.is_empty() {
        return vec![DoctorCheck::ok(
            "artifact.recipients_active",
            DoctorArea::Secrets,
            subject.clone(),
            "Artifact recipients match current active members",
        )];
    }
    let mut checks = Vec::new();
    if !stale.is_empty() {
        let reason = format!(
            "recipients no longer active: {}",
            format_member_keys(&stale)
        );
        let kind = SecretIssue::StaleRecipients {
            store: store.to_string(),
            recipients: stale,
        };
        let message = "Artifact can still be read by members who are no longer active";
        checks.push(build_recipient_issue(kind, subject, message, reason));
    }
    if !missing.is_empty() {
        let reason = format!("active members missing: {}", format_member_keys(&missing));
        let kind = SecretIssue::MissingRecipients {
            store: store.to_string(),
            members: missing,
        };
        let message = "Artifact cannot be read by some active members";
        checks.push(build_recipient_issue(kind, subject, message, reason));
    }
    checks
}

fn build_recipient_issue(
    kind: SecretIssue,
    subject: &DoctorSubject,
    message: &str,
    reason: String,
) -> DoctorCheck {
    DoctorCheck::issue("artifact.recipients_active", kind, subject.clone(), message)
        .with_reason(reason)
}

fn format_member_keys(members: &[DoctorMemberKey]) -> String {
    members
        .iter()
        .map(|member| format!("{} ({})", member.member_handle, member.kid))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Grade a store's disclosure history: removed members may know its values,
/// and a history that cannot be read leaves unknown who does.
pub(super) fn build_disclosure_history_check(
    store: &str,
    subject: &DoctorSubject,
    removed: Result<usize>,
) -> DoctorCheck {
    match removed {
        Ok(0) => DoctorCheck::ok(
            "disclosure_history.empty",
            DoctorArea::Secrets,
            subject.clone(),
            "Disclosure history is empty",
        ),
        Ok(removed) => DoctorCheck::issue(
            "disclosure_history.present",
            SecretIssue::DisclosureHistory {
                store: store.to_string(),
                removed,
            },
            subject.clone(),
            "Disclosure history is present",
        )
        .with_reason(format!("{removed} removed recipient record(s)")),
        Err(error) => DoctorCheck::issue(
            "disclosure_history.present",
            SecretIssue::DisclosureHistoryUninspectable {
                store: store.to_string(),
            },
            subject.clone(),
            "Disclosure history could not be inspected",
        )
        .with_reason(error.format_user_message()),
    }
}

fn removed_recipients(content: &EncContent) -> Result<Vec<RemovedRecipient>> {
    Ok(match content {
        EncContent::FileEnc(content) => content
            .parse()?
            .protected
            .removed_recipients
            .unwrap_or_default(),
        EncContent::KvEnc(content) => content.parse()?.wrap.removed_recipients.unwrap_or_default(),
    })
}

fn load_active_member_index(workspace: &AnchoredDir) -> Result<BTreeMap<String, PublicKey>> {
    build_active_members_by_kid(&load_active_member_files_at(workspace)?)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_artifacts_sig_test.rs"]
mod service_doctor_artifacts_sig_test;
