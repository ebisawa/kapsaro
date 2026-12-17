// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! store.reader: whether the reader can read each store.
//! Decides from the reader's place among the recipients and what the checks it rests on found.

use super::super::approval::ApprovalReading;
use super::super::catalog::CheckId;
use super::super::finding::SecretIssue;
use super::super::reader::{DoctorKeySource, ReaderRole};
use super::super::types::{Blockers, DoctorCheck, DoctorCheckLog, Gate};
use super::StoreReading;

/// What store.reader reads besides the store.
pub(in crate::service::doctor) struct StoreReaderInput<'a> {
    pub(in crate::service::doctor) source: DoctorKeySource,
    pub(in crate::service::doctor) reader_kid: Option<&'a str>,
    /// The reader's standing, passed on only when they can read here.
    pub(in crate::service::doctor) role: &'a Gate<ReaderRole>,
    /// The keys members.approval found a read stops at.
    pub(in crate::service::doctor) approval: &'a Gate<ApprovalReading>,
}

/// store.reader: whether the reader can read this store.
///
/// The checks it rests on own every reason a read refuses: the signer, the
/// recipients and the approval record. Past them, a reader not among the
/// recipients waits for a member to re-encrypt the store, and a store naming
/// a key the approval check found a read stops at is that check's issue; the
/// reader reads on only when they approve at the read's prompt. Returns
/// whether the reader reads the store.
pub(in crate::service::doctor) fn check_store_reader(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    gates: (&Gate<()>, &Gate<()>),
    input: &StoreReaderInput<'_>,
) -> bool {
    let (signer, recipients) = gates;
    let approval = match (signer, recipients, input.role, input.approval) {
        (Err(blockers), _, _, _)
        | (_, Err(blockers), _, _)
        | (_, _, Err(blockers), _)
        | (_, _, _, Err(blockers)) => {
            let _: Gate<()> =
                log.record_blocked(CheckId::StoreReader, store.subject(), blockers.clone());
            return false;
        }
        (Ok(()), Ok(()), Ok(_), Ok(approval)) => approval,
    };
    let Some(kid) = input.reader_kid else {
        let _: Gate<()> =
            log.record_blocked(CheckId::StoreReader, store.subject(), Blockers::none());
        return false;
    };
    if !store
        .recipient_kids()
        .iter()
        .any(|recipient| recipient == kid)
    {
        log.record(build_not_recipient_check(store, input.source));
        return false;
    }
    record_approval_hold(log, store, approval)
}

/// A store naming a key the approval check found a read stops at points at
/// that check's issue, and is read only once the reader approves at the
/// prompt; any other store the reader is a recipient of is read.
fn record_approval_hold(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    approval: &ApprovalReading,
) -> bool {
    let Some(hold) = approval.find_store_hold(store) else {
        let message = "The reader can read the store";
        log.record(DoctorCheck::ok(
            CheckId::StoreReader,
            store.subject(),
            message,
        ));
        return true;
    };
    let _: Gate<()> = log.record_blocked(CheckId::StoreReader, store.subject(), hold.blockers);
    hold.readable
}

/// A reader with their own key waits for a member to share the store; a CI
/// job reading with the environment key cannot read it at all.
pub(in crate::service::doctor) fn build_not_recipient_check(
    store: &StoreReading,
    source: DoctorKeySource,
) -> DoctorCheck {
    let stores = vec![store.name.clone()];
    let kind = match source {
        DoctorKeySource::Keystore => SecretIssue::ReaderNotRecipient { stores },
        DoctorKeySource::Environment => SecretIssue::EnvKeyNotRecipient { stores },
    };
    DoctorCheck::issue(
        CheckId::StoreReader,
        kind,
        store.subject(),
        "The reader is not one of the store's recipients",
    )
}
