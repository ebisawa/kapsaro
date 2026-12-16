// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! secrets.listing and the store.* checks of each encrypted store a workspace holds.
//! Each store is read and verified once by store.integrity; every later store check uses that reading.

mod reader;

use std::collections::BTreeMap;
use std::path::Path;

use crate::feature::artifact::{
    artifact_recipient_evidence, artifact_signature_alg, verify_artifact_signature,
};
use crate::feature::envelope::suite::WrapSuiteSet;
use crate::feature::trust::judgment::{ActiveMemberSnapshot, CurrentMemberMatch, KidSetMatch};
use crate::feature::trust::recipient_sets::{
    find_recipient_handle_mismatch, ArtifactRecipientEvidence, RecipientHandleMismatch,
};
use crate::format::content::EncContent;
use crate::format::signature::SigAlg;
use crate::io::workspace::setup::SECRETS_DIR_NAME;
use crate::model::public_key::PublicKey;
use crate::model::verification::SignatureVerificationProof;
use crate::service::artifact::{
    list_workspace_encrypted_artifacts_at, load_artifact_content, ArtifactRef,
};
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::relative::DirectoryFd;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, Result};

use super::catalog::CheckId;
use super::files::find_unusable_entries;
use super::finding::{DoctorMemberKey, SecretIssue};
use super::format_one_line;
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};

pub(super) use self::reader::{check_store_reader, ReadJudge, StoreReaderInput};

/// What secrets.listing found: the stores to judge and how many there are.
pub(super) struct StoreListing {
    pub(super) artifacts: Vec<ArtifactRef>,
}

/// secrets.listing: list secrets/ and open each entry safely. None at all is
/// a workspace that simply holds no secret yet.
pub(super) fn check_secrets_listing(
    log: &mut DoctorCheckLog,
    layout: &Gate<AnchoredDir>,
) -> Gate<StoreListing> {
    let workspace = match layout {
        Ok(workspace) => workspace,
        Err(blockers) => {
            let subject = DoctorSubject::General("secrets".to_string());
            return log.record_blocked(CheckId::SecretsListing, subject, blockers.clone());
        }
    };
    let secrets_dir = workspace.path().join(SECRETS_DIR_NAME);
    let subject = DoctorSubject::Path(format_path_relative_to_cwd(&secrets_dir));
    let listing = match list_workspace_encrypted_artifacts_at(workspace) {
        Ok(listing) => listing,
        Err(error) => {
            let check = build_unlisted_secrets_check(subject, &error);
            return log.record_gate(check, None);
        }
    };
    let recorded = log.checks().len();
    for (path, warning) in listing.skipped.iter().zip(&listing.warnings) {
        record_skipped_entry(log, path, warning);
    }
    if log.checks().len() == recorded {
        let message = format!("{} encrypted store(s) found", listing.artifacts.len());
        log.record(DoctorCheck::ok(CheckId::SecretsListing, subject, message));
    }
    Ok(StoreListing {
        artifacts: listing.artifacts,
    })
}

pub(super) fn build_unlisted_secrets_check(subject: DoctorSubject, error: &Error) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::SecretsListing,
        SecretIssue::ArtifactsUninspectable,
        subject,
        "secrets/ could not be listed",
    )
    .with_reason(error.format_user_message())
}

/// An entry the listing could not open is named once: by the file check when
/// it judged the entry, by this check otherwise.
fn record_skipped_entry(log: &mut DoctorCheckLog, path: &Path, warning: &str) {
    let subject = DoctorSubject::Path(format_path_relative_to_cwd(path));
    let unusable = find_unusable_entries(log.checks(), path);
    if !unusable.is_empty() {
        let _: Gate<()> = log.record_blocked(
            CheckId::SecretsListing,
            subject,
            Blockers::from_indexes(unusable),
        );
        return;
    }
    log.record(build_skipped_entry_check(subject, warning));
}

pub(super) fn build_skipped_entry_check(subject: DoctorSubject, warning: &str) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::SecretsListing,
        SecretIssue::EntryUninspectable,
        subject,
        "Secrets entry could not be inspected",
    )
    .with_reason(warning)
}

/// One store as store.integrity read and verified it.
pub(super) struct StoreReading {
    pub(super) name: String,
    pub(super) content: EncContent,
    pub(super) proof: SignatureVerificationProof,
    pub(super) evidence: ArtifactRecipientEvidence,
    pub(super) removed: usize,
}

impl StoreReading {
    pub(super) fn subject(&self) -> DoctorSubject {
        DoctorSubject::Artifact(self.name.clone())
    }

    pub(super) fn signer(&self) -> DoctorMemberKey {
        DoctorMemberKey {
            member_handle: self.proof.member_handle.clone(),
            kid: self.proof.kid.clone(),
        }
    }

    pub(super) fn recipient_kids(&self) -> &[String] {
        self.evidence.recipient_set.recipient_kids()
    }
}

/// store.integrity: read the store, detect its format, verify its signature,
/// and read its recipients and disclosure history.
///
/// Every failure is one event to the reader: the last trusted version has to
/// come back. A store the file check found unsafe is not read.
pub(super) fn check_store_integrity(
    log: &mut DoctorCheckLog,
    artifact: &ArtifactRef,
) -> Gate<StoreReading> {
    let subject = DoctorSubject::Artifact(artifact.name().to_string());
    let unusable = find_unusable_entries(log.checks(), artifact.path());
    if !unusable.is_empty() {
        let blockers = Blockers::from_indexes(unusable);
        return log.record_blocked(CheckId::StoreIntegrity, subject, blockers);
    }
    match read_store(artifact) {
        Ok(store) => {
            let message = "Store reads and its signature is valid";
            log.record_gate(
                DoctorCheck::ok(CheckId::StoreIntegrity, subject, message),
                Some(store),
            )
        }
        Err(error) => {
            let check = build_damaged_store_check(artifact.name(), artifact.path(), &error);
            log.record_gate(check, None)
        }
    }
}

/// The store checks that rest on a store store.integrity could not read.
pub(super) fn record_unread_store(log: &mut DoctorCheckLog, store: &str, blockers: &Blockers) {
    let subject = DoctorSubject::Artifact(store.to_string());
    let direct = [
        CheckId::StoreSigner,
        CheckId::StoreDisclosure,
        CheckId::StoreAlgorithms,
    ];
    for id in direct {
        let _: Gate<()> = log.record_blocked(id, subject.clone(), blockers.clone());
    }
    for id in [CheckId::StoreRecipients, CheckId::StoreReader] {
        let _: Gate<()> = log.record_blocked(id, subject.clone(), Blockers::none());
    }
}

fn read_store(artifact: &ArtifactRef) -> Result<StoreReading> {
    let content = load_artifact_content(artifact)?;
    let proof = verify_artifact_signature(&content)?;
    let evidence = artifact_recipient_evidence(&content)?;
    let removed = count_removed_recipients(&content)?;
    Ok(StoreReading {
        name: artifact.name().to_string(),
        content,
        proof,
        evidence,
        removed,
    })
}

fn count_removed_recipients(content: &EncContent) -> Result<usize> {
    let removed = match content {
        EncContent::FileEnc(content) => content.parse()?.protected.removed_recipients,
        EncContent::KvEnc(content) => content.parse()?.wrap.removed_recipients,
    };
    Ok(removed.map_or(0, |removed| removed.len()))
}

/// The cause, joined into the one line a detail is shown on.
pub(super) fn build_damaged_store_check(store: &str, path: &Path, error: &Error) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::StoreIntegrity,
        SecretIssue::StoreDamaged {
            store: store.to_string(),
            path: path.to_path_buf(),
        },
        DoctorSubject::Artifact(store.to_string()),
        "Store could not be read or verified",
    )
    .with_reason(format_one_line(error.format_user_message()))
}

/// store.signer: whether the store's signer is a current active member under
/// the handle the member list gives it.
pub(super) fn check_store_signer(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    members: &Gate<BTreeMap<String, PublicKey>>,
) -> Gate<()> {
    let by_kid = match members {
        Ok(by_kid) => by_kid,
        Err(blockers) => {
            return log.record_blocked(CheckId::StoreSigner, store.subject(), blockers.clone())
        }
    };
    let judgment = ActiveMemberSnapshot::new(by_kid)
        .judge_handle_match(&store.proof.kid, &store.proof.member_handle);
    let check = build_signer_check(&store.name, store.signer(), judgment);
    let usable = check.issue_kind().is_none().then_some(());
    log.record_gate(check, usable)
}

pub(super) fn build_signer_check(
    store: &str,
    signer: DoctorMemberKey,
    judgment: CurrentMemberMatch,
) -> DoctorCheck {
    let subject = DoctorSubject::Artifact(store.to_string());
    let (kind, message, reason) = match judgment {
        CurrentMemberMatch::Matched => {
            return DoctorCheck::ok(
                CheckId::StoreSigner,
                subject,
                "Store signer is an active member",
            )
        }
        CurrentMemberMatch::MemberHandleMismatch {
            active_member_handle,
        } => (
            SecretIssue::SignerHandleConflict {
                store: store.to_string(),
                signer: signer.member_handle.clone(),
                active_member: active_member_handle.clone(),
            },
            "Store signer kid belongs to another active member",
            format!(
                "signer: {}; active member: {active_member_handle}",
                signer.member_handle
            ),
        ),
        CurrentMemberMatch::Missing => (
            SecretIssue::SignerNotActive {
                store: store.to_string(),
                signer: signer.clone(),
            },
            "Store signer is not in current members/active",
            format!("signer: {}; kid: {}", signer.member_handle, signer.kid),
        ),
    };
    DoctorCheck::issue(CheckId::StoreSigner, kind, subject, message).with_reason(reason)
}

/// What store.recipients found, besides its checks.
pub(super) struct RecipientReading {
    /// Passes when nothing must be fixed about the recipients.
    pub(super) gate: Gate<()>,
    /// Every active member the store leaves out, the reader included.
    pub(super) left_out: Vec<DoctorMemberKey>,
}

/// store.recipients: whether the recipients besides the reader are the
/// current active members, under the handles the member list gives them.
///
/// A removed member who can still read the store and an active member who
/// cannot are two different events, so each gets an issue of its own. The
/// reader's own place among the recipients is store.reader's to judge.
pub(super) fn check_store_recipients(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    signer: &Gate<()>,
    members: &Gate<BTreeMap<String, PublicKey>>,
    reader_kid: Option<&str>,
) -> RecipientReading {
    let (by_kid, blockers) = match (signer, members) {
        (Ok(()), Ok(by_kid)) => (by_kid, None),
        (Err(blockers), _) | (_, Err(blockers)) => (&BTreeMap::new(), Some(blockers.clone())),
    };
    if let Some(blockers) = blockers {
        let gate = log.record_blocked(CheckId::StoreRecipients, store.subject(), blockers);
        return RecipientReading {
            gate,
            left_out: Vec::new(),
        };
    }
    let (missing, stale) = collect_recipient_differences(&store.evidence, by_kid);
    let others: Vec<DoctorMemberKey> = (missing.iter())
        .filter(|member| Some(member.kid.as_str()) != reader_kid)
        .cloned()
        .collect();
    let mismatch = find_recipient_handle_mismatch(&store.evidence.recipient_set, by_kid);
    let checks = build_recipient_checks(&store.name, mismatch.as_ref(), others, stale);
    let mut must_fix = Vec::new();
    for check in checks {
        let blocks = check
            .issue_kind()
            .is_some_and(|kind| kind.severity() == super::finding::Severity::MustFix);
        let index = log.record(check);
        if blocks {
            must_fix.push(index);
        }
    }
    let gate = if must_fix.is_empty() {
        Ok(())
    } else {
        Err(Blockers::from_indexes(must_fix))
    };
    RecipientReading {
        gate,
        left_out: missing,
    }
}

/// The active members a store leaves out, and the recipients it keeps that are
/// no longer active, each named by handle and kid. A recipient the store
/// carries no handle label for is named by its kid.
fn collect_recipient_differences(
    evidence: &ArtifactRecipientEvidence,
    by_kid: &BTreeMap<String, PublicKey>,
) -> (Vec<DoctorMemberKey>, Vec<DoctorMemberKey>) {
    let kids = evidence.recipient_set.recipient_kids();
    let KidSetMatch::Differs {
        missing_active_kids,
        stale_kids,
    } = ActiveMemberSnapshot::new(by_kid).judge_kid_set_match(kids.iter().map(String::as_str))
    else {
        return (Vec::new(), Vec::new());
    };
    let missing = (missing_active_kids.into_iter())
        .filter_map(|kid| {
            let member = by_kid.get(&kid)?;
            Some(DoctorMemberKey {
                member_handle: member.protected.subject_handle.clone(),
                kid,
            })
        })
        .collect();
    let hints = evidence.recipient_set.recipient_handle_hints();
    let stale = (stale_kids.into_iter())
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

pub(super) fn build_recipient_checks(
    store: &str,
    mismatch: Option<&RecipientHandleMismatch>,
    missing: Vec<DoctorMemberKey>,
    stale: Vec<DoctorMemberKey>,
) -> Vec<DoctorCheck> {
    let subject = DoctorSubject::Artifact(store.to_string());
    let mut checks: Vec<DoctorCheck> = mismatch
        .map(|mismatch| build_label_conflict_check(store, mismatch))
        .into_iter()
        .collect();
    if !stale.is_empty() {
        let reason = format!(
            "recipients no longer active: {}",
            format_member_keys(&stale)
        );
        let kind = SecretIssue::StaleRecipients {
            store: store.to_string(),
            recipients: stale,
        };
        let message = "Store can still be read by members who are no longer active";
        checks.push(
            DoctorCheck::issue(CheckId::StoreRecipients, kind, subject.clone(), message)
                .with_reason(reason),
        );
    }
    if !missing.is_empty() {
        let reason = format!("active members missing: {}", format_member_keys(&missing));
        let kind = SecretIssue::MissingRecipients {
            store: store.to_string(),
            members: missing,
        };
        let message = "Store cannot be read by some active members";
        checks.push(
            DoctorCheck::issue(CheckId::StoreRecipients, kind, subject.clone(), message)
                .with_reason(reason),
        );
    }
    if checks.is_empty() {
        checks.push(DoctorCheck::ok(
            CheckId::StoreRecipients,
            subject,
            "Store recipients match current active members",
        ));
    }
    checks
}

fn build_label_conflict_check(store: &str, mismatch: &RecipientHandleMismatch) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::StoreRecipients,
        SecretIssue::RecipientHandleConflict {
            store: store.to_string(),
            kid: mismatch.kid.clone(),
            artifact_handle: mismatch.artifact_recipient_handle.clone(),
            active_handle: mismatch.active_member_handle.clone(),
        },
        DoctorSubject::Artifact(store.to_string()),
        "Store recipient handle label conflicts with members/active",
    )
    .with_reason(format!(
        "kid {} is labeled {} in the store but {} in members/active",
        mismatch.kid, mismatch.artifact_recipient_handle, mismatch.active_member_handle
    ))
}

fn format_member_keys(members: &[DoctorMemberKey]) -> String {
    (members.iter())
        .map(|member| format!("{} ({})", member.member_handle, member.kid))
        .collect::<Vec<_>>()
        .join(", ")
}

/// store.disclosure: removed members may know the store's values.
pub(super) fn check_store_disclosure(log: &mut DoctorCheckLog, store: &StoreReading) {
    log.record(build_disclosure_check(&store.name, store.removed));
}

pub(super) fn build_disclosure_check(store: &str, removed: usize) -> DoctorCheck {
    let subject = DoctorSubject::Artifact(store.to_string());
    if removed == 0 {
        return DoctorCheck::ok(
            CheckId::StoreDisclosure,
            subject,
            "Disclosure history is empty",
        );
    }
    DoctorCheck::issue(
        CheckId::StoreDisclosure,
        SecretIssue::DisclosureHistory {
            store: store.to_string(),
            removed,
        },
        subject,
        "Disclosure history is present",
    )
    .with_reason(format!("{removed} removed recipient record(s)"))
}

/// store.algorithms: which signature signed the store and which suites wrap
/// it. The answer is information only.
pub(super) fn check_store_algorithms(log: &mut DoctorCheckLog, store: &StoreReading) {
    let subject = store.subject();
    if let Ok(alg) = artifact_signature_alg(&store.content) {
        log.record(build_signature_alg_check(alg, &subject));
    }
    if let Ok(suites) = WrapSuiteSet::from_content(&store.content) {
        log.record(build_wrap_suite_check(&suites, &subject));
    }
}

pub(super) fn build_signature_alg_check(alg: SigAlg, subject: &DoctorSubject) -> DoctorCheck {
    let message = match alg {
        SigAlg::MlDsa65Ed25519 => format!(
            "Signed with the hybrid post-quantum signature ({})",
            alg.as_str()
        ),
        SigAlg::Ed25519 => format!("Signed with Ed25519 ({})", alg.as_str()),
    };
    DoctorCheck::ok(CheckId::StoreAlgorithms, subject.clone(), message)
}

pub(super) fn build_wrap_suite_check(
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
    DoctorCheck::ok(CheckId::StoreAlgorithms, subject.clone(), message)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_secrets_test.rs"]
mod service_doctor_secrets_test;
