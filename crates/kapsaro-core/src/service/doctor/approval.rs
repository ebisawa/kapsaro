// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! members.approval: whether the reader has approved the other active members' keys.
//! The severity follows from whether the reader can approve at a read's prompt; the stores it holds up are named.

use crate::model::public_key::PublicKey;
use crate::model::trust_store::KnownKey;
use crate::service::trust::VerifiedLocalTrustStore;

use super::catalog::CheckId;
use super::ci::DoctorStrictKeyChecking;
use super::finding::{DoctorMemberKey, MemberIssue};
use super::members::MemberFiles;
use super::reader::{DoctorKeySource, ReaderRole};
use super::secrets::StoreReading;
use super::types::{DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};

/// What members.approval reads besides the member files.
pub(super) struct ApprovalInput<'a> {
    pub(super) files: &'a MemberFiles,
    pub(super) role: ReaderRole,
    pub(super) owner: Option<&'a str>,
    /// The kid the reader reads with, which names the stores they read.
    pub(super) reader_kid: Option<&'a str>,
    pub(super) source: DoctorKeySource,
    pub(super) strict: &'a DoctorStrictKeyChecking,
    pub(super) approvals: &'a Gate<Option<VerifiedLocalTrustStore>>,
    pub(super) stores: &'a [StoreReading],
}

/// members.approval: the other active members whose kid and handle the
/// reader's trust store does not hold.
///
/// A reader with their own key approves at the prompt a read shows, so that
/// is to do. A reader with the environment key under strict key checking
/// cannot answer it, so every read of a store that names such a key fails.
/// With strict key checking off that reader is never asked. A reader waiting
/// to join is accepted by the members rather than the other way round. The
/// reader's own keys are trusted as their own and never asked about.
pub(super) fn check_members_approval(
    log: &mut DoctorCheckLog,
    input: &ApprovalInput<'_>,
) -> Gate<()> {
    let subject = DoctorSubject::General("members/active".to_string());
    if input.role == ReaderRole::Incoming {
        let message = "Approvals are judged once the reader has joined";
        return log.record_gate(
            DoctorCheck::not_applicable(CheckId::MembersApproval, subject, message),
            Some(()),
        );
    }
    let known_keys = match input.approvals {
        Ok(store) => store.as_ref().map_or(&[][..], |store| store.known_keys()),
        Err(blockers) => {
            return log.record_blocked(CheckId::MembersApproval, subject, blockers.clone())
        }
    };
    if input.source == DoctorKeySource::Environment && input.strict.skips_review() {
        let message = "Reads do not ask to approve keys while strict key checking is off";
        return log.record_gate(
            DoctorCheck::not_applicable(CheckId::MembersApproval, subject, message),
            Some(()),
        );
    }
    let unapproved = collect_unapproved(&input.files.active, input.owner, known_keys);
    // An active file that did not verify may be a member still to approve,
    // so every key being approved is only said of a complete set.
    if let (true, Err(blockers)) = (unapproved.is_empty(), &input.files.active_set) {
        return log.record_blocked(CheckId::MembersApproval, subject, blockers.clone());
    }
    if unapproved.is_empty() {
        let message = "Every other active member's key is approved";
        return log.record_gate(
            DoctorCheck::ok(CheckId::MembersApproval, subject, message),
            Some(()),
        );
    }
    log.record_gate(build_approval_check(unapproved, input), None)
}

fn collect_unapproved(
    active: &[PublicKey],
    owner: Option<&str>,
    known_keys: &[KnownKey],
) -> Vec<DoctorMemberKey> {
    (active.iter())
        .filter(|member| Some(member.protected.subject_handle.as_str()) != owner)
        .map(|member| DoctorMemberKey {
            member_handle: member.protected.subject_handle.clone(),
            kid: member.protected.kid.clone(),
        })
        .filter(|member| {
            !(known_keys.iter()).any(|known| {
                known.kid == member.kid && known.subject_handle == member.member_handle
            })
        })
        .collect()
}

/// A runner's unapproved keys must be fixed once they stop a read it makes;
/// while they name no store it reads, they are still to approve.
fn build_approval_check(members: Vec<DoctorMemberKey>, input: &ApprovalInput<'_>) -> DoctorCheck {
    let subject = DoctorSubject::General("members/active".to_string());
    let stores = collect_held_stores(&members, input.stores, input.reader_kid);
    if input.source == DoctorKeySource::Keystore || stores.is_empty() {
        let message = "Active member keys are not in the local approval record";
        return DoctorCheck::issue(
            CheckId::MembersApproval,
            MemberIssue::NotApproved { members },
            subject,
            message,
        );
    }
    DoctorCheck::issue(
        CheckId::MembersApproval,
        MemberIssue::ApprovalRequired {
            members,
            stores: stores.clone(),
        },
        subject,
        "Active member keys this runner has not approved stop its reads",
    )
    .with_reason_names(stores)
}

/// The stores the reader is a recipient of whose signer or recipients
/// include a key still to approve. A store that does not list the reader is
/// out of reach whatever is approved, and store.reader says so.
fn collect_held_stores(
    members: &[DoctorMemberKey],
    stores: &[StoreReading],
    reader_kid: Option<&str>,
) -> Vec<String> {
    let unapproved = |kid: &str| members.iter().any(|member| member.kid == kid);
    let lists_reader = |store: &&StoreReading| {
        store
            .recipient_kids()
            .iter()
            .any(|kid| Some(kid.as_str()) == reader_kid)
    };
    (stores.iter())
        .filter(lists_reader)
        .filter(|store| {
            unapproved(&store.proof.kid) || store.recipient_kids().iter().any(|kid| unapproved(kid))
        })
        .map(|store| store.name.clone())
        .collect()
}
