// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! members.approval: whether the reader's approval record holds the other active members' keys.
//! Judges each key as a read does, and hands on which keys hold a read up for the store checks.

use crate::feature::trust::judgment::{KnownKeyCache, KnownKeyMatch, TrustIdentity};
use crate::model::public_key::PublicKey;
use crate::model::trust_store::KnownKey;
use crate::service::trust::VerifiedLocalTrustStore;
use crate::Result;

use super::catalog::CheckId;
use super::ci::DoctorStrictKeyChecking;
use super::finding::{DoctorMemberKey, MemberIssue};
use super::format_one_line;
use super::keyring::ReaderKeyring;
use super::members::MemberFiles;
use super::reader::{DoctorKeySource, ReaderRole};
use super::store::StoreReading;
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate, MEMBERS_ACTIVE};

/// What members.approval reads besides the member files.
pub(super) struct ApprovalInput<'a> {
    pub(super) files: &'a MemberFiles,
    pub(super) role: ReaderRole,
    pub(super) owner: Option<&'a str>,
    /// The reader's keys, which name the stores they read.
    pub(super) reader: Option<&'a ReaderKeyring>,
    pub(super) source: DoctorKeySource,
    pub(super) strict: &'a DoctorStrictKeyChecking,
    pub(super) approvals: &'a Gate<Option<VerifiedLocalTrustStore>>,
    pub(super) stores: &'a [StoreReading],
}

/// Why a read stops at an active member's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldCause {
    /// The record lacks the key; `prompted` when the reader gets past it by
    /// approving it at a read's prompt.
    Unapproved { prompted: bool },
    /// The record holds the kid under another handle.
    Conflict,
    /// The reader's keystore holds the key under their handle but cannot
    /// read it.
    UnreadableKey,
}

/// One active member's key a read stops at, and the issue that names it.
#[derive(Debug, Clone)]
struct ApprovalHold {
    kid: String,
    issue: usize,
    cause: HoldCause,
}

/// The keys members.approval found a read stops at, for store.reader to
/// match against the keys each store names.
#[derive(Debug, Clone, Default)]
pub(super) struct ApprovalReading {
    holds: Vec<ApprovalHold>,
}

/// The approval issues a read of one store stops at.
pub(super) struct StoreHold {
    pub(super) blockers: Blockers,
    /// Whether the reader reads the store once they approve at the prompt.
    pub(super) readable: bool,
}

impl ApprovalReading {
    /// What holds up a read of `store`: the keys it is signed or encrypted
    /// with that the record lacks or names under another handle.
    pub(super) fn find_store_hold(&self, store: &StoreReading) -> Option<StoreHold> {
        let holds: Vec<&ApprovalHold> = (self.holds.iter())
            .filter(|hold| store.names_key(&hold.kid))
            .collect();
        if holds.is_empty() {
            return None;
        }
        Some(StoreHold {
            blockers: Blockers::from_indexes(holds.iter().map(|hold| hold.issue).collect()),
            readable: (holds.iter())
                .all(|hold| hold.cause == HoldCause::Unapproved { prompted: true }),
        })
    }

    /// Whether the key `kid` names is the reader's own key their keystore
    /// cannot read.
    pub(super) fn holds_unreadable_key(&self, kid: &str) -> bool {
        (self.holds.iter()).any(|hold| hold.kid == kid && hold.cause == HoldCause::UnreadableKey)
    }

    fn hold(&mut self, kids: impl IntoIterator<Item = String>, issue: usize, cause: HoldCause) {
        let holds = kids
            .into_iter()
            .map(|kid| ApprovalHold { kid, issue, cause });
        self.holds.extend(holds);
    }
}

/// How the approval record judges the active members' keys.
#[derive(Default)]
struct KeyJudgment {
    /// Other active members whose kid and handle the record does not hold.
    unapproved: Vec<DoctorMemberKey>,
    /// Active members whose kid the record holds under another handle.
    conflicting: Vec<(DoctorMemberKey, String)>,
    /// Active members' keys a read cannot judge as the reader's own or not:
    /// the keystore holds them under the reader's handle but cannot read them,
    /// with the error a read fails on.
    unreadable: Vec<(DoctorMemberKey, String)>,
}

impl KeyJudgment {
    fn is_empty(&self) -> bool {
        self.unapproved.is_empty() && self.conflicting.is_empty() && self.unreadable.is_empty()
    }

    /// Judge a key the record does not hold under another handle: a read
    /// takes it for the reader's own, never asking about it, fails on it, or
    /// asks about it when `asked`.
    fn judge_ownership(
        &mut self,
        key: DoctorMemberKey,
        identity: &TrustIdentity,
        input: &ApprovalInput<'_>,
        asked: bool,
    ) {
        match is_reader_key(input, identity) {
            Err(error) => {
                let reason = format_one_line(error.format_user_message());
                self.unreadable.push((key, reason));
            }
            Ok(false) if asked => self.unapproved.push(key),
            Ok(_) => {}
        }
    }
}

/// members.approval: the active members' keys the reader's approval record
/// does not hold as they stand in members/active.
///
/// A kid the record holds under another handle stops every read of a store
/// naming that key, whoever reads. A key the record lacks is asked about at
/// a read's prompt: a reader with their own key approves it there, so it is
/// to do, while a runner under strict key checking cannot, so the stores it
/// names are out of reach. With strict key checking off no read asks, with
/// either key. The reader's own keys are trusted as their own and never
/// asked about; a key of theirs the keystore cannot read fails every read of
/// the stores naming it, whoever reads and whether or not reads ask. A reader
/// waiting to join is accepted by the members rather than the other way
/// round, so no missing approval is judged for them: only a conflict and a
/// key of theirs the keystore cannot read, which stop a read of a store that
/// still lists them.
pub(super) fn check_members_approval(
    log: &mut DoctorCheckLog,
    input: &ApprovalInput<'_>,
) -> Gate<ApprovalReading> {
    let subject = DoctorSubject::General(MEMBERS_ACTIVE.to_string());
    let known_keys = match input.approvals {
        Ok(store) => store.as_ref().map_or(&[][..], |store| store.known_keys()),
        Err(blockers) => {
            return log.record_blocked(CheckId::MembersApproval, subject, blockers.clone())
        }
    };
    let incoming = input.role == ReaderRole::Incoming;
    let asks = !incoming && !input.strict.skips_review();
    let judgment = evaluate_member_keys(input.files.active_keys(), input, known_keys, asks);
    match (judgment.is_empty(), incoming) {
        (false, _) => Ok(record_holds(log, judgment, input)),
        (true, true) => {
            let message = "Approvals are judged once the reader has joined";
            log.record_gate(
                DoctorCheck::not_applicable(CheckId::MembersApproval, subject, message),
                Some(ApprovalReading::default()),
            )
        }
        (true, false) => record_nothing_held(log, input, asks),
    }
}

/// Nothing held up, which a member set only partly read cannot vouch for:
/// an active file that did not verify may be a key still to approve.
fn record_nothing_held(
    log: &mut DoctorCheckLog,
    input: &ApprovalInput<'_>,
    asks: bool,
) -> Gate<ApprovalReading> {
    let subject = DoctorSubject::General(MEMBERS_ACTIVE.to_string());
    if let Err(blockers) = &input.files.active_set {
        return log.record_blocked(CheckId::MembersApproval, subject, blockers.clone());
    }
    let check = match asks {
        true => DoctorCheck::ok(
            CheckId::MembersApproval,
            subject,
            "Every other active member's key is approved",
        ),
        false => DoctorCheck::not_applicable(
            CheckId::MembersApproval,
            subject,
            "Reads do not ask to approve keys while strict key checking is off",
        ),
    };
    log.record_gate(check, Some(ApprovalReading::default()))
}

/// Match every active member's key against the record as a read matches
/// it. A conflict stops a read whoever holds the key, the reader included;
/// any other key is first taken for the reader's own or not, which a read
/// does for every key, and a missing approval is asked about only for keys
/// that are not, and only when reads ask at all.
fn evaluate_member_keys<'a>(
    active: impl Iterator<Item = &'a PublicKey>,
    input: &ApprovalInput<'_>,
    known_keys: &[KnownKey],
    asks: bool,
) -> KeyJudgment {
    let cache = KnownKeyCache::new(known_keys);
    let mut judgment = KeyJudgment::default();
    for member in active {
        // A member file that verified always yields its identity; one that
        // did not is not among the active keys judged here.
        let Ok(identity) = TrustIdentity::from_public_key(member) else {
            continue;
        };
        let key = DoctorMemberKey {
            member_handle: member.protected.subject_handle.clone(),
            kid: member.protected.kid.clone(),
        };
        match cache.judge_identity_match(&identity) {
            KnownKeyMatch::MemberHandleMismatch {
                known_member_handle,
            } => judgment
                .conflicting
                .push((key, known_member_handle.into_string())),
            KnownKeyMatch::Exact => judgment.judge_ownership(key, &identity, input, false),
            KnownKeyMatch::Missing => judgment.judge_ownership(key, &identity, input, asks),
        }
    }
    judgment
}

/// Whether a read takes the key for the reader's own, or fails on it. A
/// reader whose keys did not load makes no read to match against, so only
/// their handle is left to tell their keys by.
fn is_reader_key(input: &ApprovalInput<'_>, identity: &TrustIdentity) -> Result<bool> {
    match input.reader {
        Some(reader) => reader.owns(identity),
        None => Ok(input.owner == Some(identity.member_handle())),
    }
}

fn record_holds(
    log: &mut DoctorCheckLog,
    judgment: KeyJudgment,
    input: &ApprovalInput<'_>,
) -> ApprovalReading {
    let mut reading = ApprovalReading::default();
    for (member, recorded) in judgment.conflicting {
        let kid = member.kid.clone();
        let issue = log.record(build_conflict_check(member, recorded));
        reading.hold([kid], issue, HoldCause::Conflict);
    }
    for (key, reason) in judgment.unreadable {
        let kid = key.kid.clone();
        let issue = log.record(build_unreadable_check(key, reason));
        reading.hold([kid], issue, HoldCause::UnreadableKey);
    }
    if !judgment.unapproved.is_empty() {
        let kids: Vec<String> = (judgment.unapproved.iter())
            .map(|member| member.kid.clone())
            .collect();
        let issue = log.record(build_approval_check(judgment.unapproved, input));
        let prompted = input.source == DoctorKeySource::Keystore;
        reading.hold(kids, issue, HoldCause::Unapproved { prompted });
    }
    reading
}

fn build_conflict_check(member: DoctorMemberKey, recorded: String) -> DoctorCheck {
    let reason = format!(
        "kid {} is recorded for {recorded} but members/active names {}",
        member.kid, member.member_handle
    );
    DoctorCheck::issue(
        CheckId::MembersApproval,
        MemberIssue::ApprovalConflict { member, recorded },
        DoctorSubject::General(MEMBERS_ACTIVE.to_string()),
        "The local approval record holds an active member's key under another handle",
    )
    .with_reason(reason)
}

fn build_unreadable_check(key: DoctorMemberKey, reason: String) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::MembersApproval,
        MemberIssue::ReaderKeyUnreadable { key },
        DoctorSubject::General(MEMBERS_ACTIVE.to_string()),
        "A key in the reader's keystore cannot be read",
    )
    .with_reason(reason)
}

/// A runner's unapproved keys must be fixed once they stop a read it makes;
/// while they name no store it reads, they are still to approve.
fn build_approval_check(members: Vec<DoctorMemberKey>, input: &ApprovalInput<'_>) -> DoctorCheck {
    let subject = DoctorSubject::General(MEMBERS_ACTIVE.to_string());
    let stores = collect_held_stores(&members, input.stores, input.reader);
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

/// The stores the reader opens whose signer or recipients include a key
/// still to approve. A store the reader does not open is out of reach
/// whatever is approved, and store.reader says so.
fn collect_held_stores(
    members: &[DoctorMemberKey],
    stores: &[StoreReading],
    reader: Option<&ReaderKeyring>,
) -> Vec<String> {
    let Some(reader) = reader else {
        return Vec::new();
    };
    let holds = |store: &&StoreReading| (members.iter()).any(|member| store.names_key(&member.kid));
    (stores.iter())
        .filter(|store| reader.opens(store))
        .filter(holds)
        .map(|store| store.name.clone())
        .collect()
}
