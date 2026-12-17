// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Who reads the doctor report: the reader's key and their standing in each workspace.
//! The standing decides which issues the reader can act on and which they wait on.

use super::action::DoctorFingerprint;
use super::finding::DoctorMemberKey;

/// Where the reader's key comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorKeySource {
    Keystore,
    /// KAPSARO_PRIVATE_KEY supplies the key.
    Environment,
}

/// The reader's standing in one workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderRole {
    /// The reader's kid is in members/active.
    Active,
    /// The reader's kid is in members/incoming and not in members/active.
    Incoming,
    /// The reader's key is in neither, or the reader has no key.
    NonMember,
    /// The reader reads with a key from the environment.
    Ci,
}

/// The members one workspace lists, from the member files that verified.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberRoster {
    pub active: Vec<RosterMember>,
    pub incoming: Vec<RosterMember>,
}

/// One member and the SSH fingerprint of the key that attested their keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterMember {
    pub key: DoctorMemberKey,
    /// Absent when the attestation key cannot be fingerprinted.
    pub fingerprint: Option<String>,
}

impl RosterMember {
    pub(crate) fn ssh_fingerprint(&self) -> Option<DoctorFingerprint> {
        Some(DoctorFingerprint {
            member_handle: self.key.member_handle.clone(),
            fingerprint: self.fingerprint.clone()?,
        })
    }
}

impl MemberRoster {
    pub(crate) fn find_active(&self, kid: &str) -> Option<&RosterMember> {
        self.active.iter().find(|member| member.key.kid == kid)
    }

    pub(crate) fn find_incoming(&self, kid: &str) -> Option<&RosterMember> {
        self.incoming.iter().find(|member| member.key.kid == kid)
    }

    /// The member waiting to join under this handle.
    ///
    /// Only members/incoming is searched: an active member under the same
    /// handle holds another key, and comparing its fingerprint would vouch for
    /// a key nobody compared.
    pub(crate) fn find_incoming_by_handle(&self, member_handle: &str) -> Option<&RosterMember> {
        (self.incoming.iter()).find(|member| member.key.member_handle == member_handle)
    }
}

/// What store.reader found about whether the reader reads one store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreReach {
    /// The reader reads the store, approving keys at the read's prompt if
    /// they have to.
    Readable,
    /// A read refuses the reader: the store is not encrypted for them, or
    /// their approval record stops the read.
    Unreadable,
    /// An issue store.reader rests on kept it from judging the store.
    Unjudged,
    /// A read refuses the store whoever reads it: for a label or a wrap its
    /// recipients hold, for a signer kid that belongs to another active
    /// member's handle, or for a signer key of the reader's own that the
    /// keystore cannot vouch for. Only a new encryption of the store fixes
    /// that, and re-encrypting reads the store first.
    Refused,
}

/// What one store whose signature verified says about who can read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoreFacts {
    pub(crate) name: String,
    /// The member who signed the store last.
    pub(crate) signer: DoctorMemberKey,
    pub(crate) recipient_kids: Vec<String>,
    /// The active members the store is not encrypted for, the reader
    /// included; empty when the recipients were not judged.
    pub(crate) left_out: Vec<DoctorMemberKey>,
    /// Whether a read finds a key of the reader's for the wrap the store
    /// addresses to them.
    pub(crate) opened_by_reader: bool,
    /// Whether store.reader found the reader can read it.
    pub(crate) reach: StoreReach,
}

impl StoreFacts {
    /// Whether the store is encrypted for the key `kid` names. Whether a
    /// member holding it can read the store also depends on their own
    /// approvals, which only the reader's are known for.
    pub(crate) fn lists_recipient(&self, kid: &str) -> bool {
        recipient_kids_include(&self.recipient_kids, kid)
    }
}

/// Whether `recipient_kids` names the key `kid` names.
pub(super) fn recipient_kids_include(recipient_kids: &[String], kid: &str) -> bool {
    recipient_kids.iter().any(|recipient| recipient == kid)
}

/// One opened workspace as the reader's issues see it.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceView {
    pub(crate) target: usize,
    pub(crate) role: ReaderRole,
    pub(crate) roster: MemberRoster,
    /// How many stores the listing found, verified or not.
    pub(crate) discovered: usize,
    /// The stores whose signature and recipients could be read.
    pub(crate) stores: Vec<StoreFacts>,
    pub(crate) global: bool,
}

impl WorkspaceView {
    pub(crate) fn find_store(&self, name: &str) -> Option<&StoreFacts> {
        self.stores.iter().find(|store| store.name == name)
    }

    /// How many of the stores whose signature verified store.reader found
    /// the reader can read, whatever their standing among the members.
    pub(crate) fn count_readable_stores(&self) -> usize {
        (self.stores.iter())
            .filter(|store| store.reach == StoreReach::Readable)
            .count()
    }

    /// The active member to ask for a re-encryption the reader cannot run.
    ///
    /// For one store that is whoever signed it last, when they are still an
    /// active member. Otherwise it is a member who can open every store, since
    /// re-encrypting reads each one, or failing that any other active member.
    /// The signer is named by members/active, because the handle a signature
    /// records is the signer's own claim.
    pub(crate) fn select_rewrap_member(
        &self,
        reader: Option<&str>,
        store: Option<&StoreFacts>,
    ) -> Option<String> {
        let is_other = |handle: &str| Some(handle) != reader;
        let signer = store
            .and_then(|store| self.roster.find_active(&store.signer.kid))
            .filter(|signer| is_other(&signer.key.member_handle));
        if let Some(signer) = signer {
            return Some(signer.key.member_handle.clone());
        }
        let others: Vec<&RosterMember> = (self.roster.active.iter())
            .filter(|member| is_other(&member.key.member_handle))
            .collect();
        let reads_all = |member: &RosterMember| {
            (self.stores.iter()).all(|store| store.lists_recipient(&member.key.kid))
        };
        let chosen = others
            .iter()
            .find(|member| reads_all(member))
            .or(others.first());
        chosen.map(|member| member.key.member_handle.clone())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_reader_test.rs"]
mod service_doctor_reader_test;
