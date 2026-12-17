// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! store.reader: whether the reader can read each store.
//! Decides from the reader's place among the recipients and what the checks it rests on found.

use super::super::approval::{ApprovalReading, StoreHold};
use super::super::catalog::CheckId;
use super::super::finding::SecretIssue;
use super::super::keyring::ReaderKeyring;
use super::super::reader::{DoctorKeySource, StoreReach};
use super::super::store::StoreReading;
use super::super::types::{DoctorCheck, DoctorCheckLog, Gate};
use super::{RecipientReading, SignerReading};

/// What store.reader reads besides the store.
pub(in crate::service::doctor) struct StoreReaderInput<'a> {
    pub(in crate::service::doctor) source: DoctorKeySource,
    /// The reader's keys, as the key area read them.
    pub(in crate::service::doctor) reader: &'a Gate<ReaderKeyring>,
    /// Whether the reader's key pair loaded, which a read opens a wrap with.
    pub(in crate::service::doctor) key_pair: &'a Gate<()>,
    /// The keys members.approval found a read stops at.
    pub(in crate::service::doctor) approval: &'a Gate<ApprovalReading>,
}

/// store.reader: whether the reader can read this store.
///
/// The checks it rests on own every reason a read refuses: the signer, the
/// recipients, the approval record and the reader's key pair, which a read
/// opens the wrap with. Whether the reader is a member is not
/// one of them, as a read does not ask: a reader removed from the members
/// whom the store still lists reads it. Past them, an active member not among
/// the recipients waits for a member to re-encrypt the store, and a store
/// naming a key the approval check found a read stops at is that check's
/// issue; the reader reads on only when they approve at the read's prompt.
pub(in crate::service::doctor) fn check_store_reader(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    (signer, recipients): (&SignerReading, &RecipientReading),
    input: &StoreReaderInput<'_>,
) -> StoreReach {
    let gates = (
        &signer.gate,
        &recipients.gate,
        input.reader,
        input.key_pair,
        input.approval,
    );
    let (reader, approval) = match gates {
        (Err(blockers), _, _, _, _)
        | (_, Err(blockers), _, _, _)
        | (_, _, Err(blockers), _, _)
        | (_, _, _, Err(blockers), _)
        | (_, _, _, _, Err(blockers)) => {
            let _: Gate<()> =
                log.record_blocked(CheckId::StoreReader, store.subject(), blockers.clone());
            return match signer.refused || (signer.gate.is_ok() && recipients.refused) {
                true => StoreReach::Refused,
                false => StoreReach::Unjudged,
            };
        }
        (Ok(()), Ok(()), Ok(reader), Ok(()), Ok(approval)) => (reader, approval),
    };
    // A key of the reader's their keystore cannot read cannot open the wrap
    // either, so the store points at that key rather than at being unshared.
    let wrap_held = reader
        .wrap_kid(store)
        .is_some_and(|kid| approval.holds_unreadable_key(kid.as_str()));
    if !wrap_held && !reader.opens(store) {
        log.record(build_unlisted_reader_check(
            store,
            recipients,
            reader.kid(),
            input.source,
        ));
        return StoreReach::Unreadable;
    }
    record_approval_hold(log, store, approval.find_store_hold(store))
}

/// A store that does not list the reader. An active member it leaves out
/// waits for a member to share it, and a CI job reading with the environment
/// key cannot read it at all. A reader with their own key who is no active
/// member is shared no store; joining is members.reader's to offer.
fn build_unlisted_reader_check(
    store: &StoreReading,
    recipients: &RecipientReading,
    kid: &str,
    source: DoctorKeySource,
) -> DoctorCheck {
    let left_out = (recipients.left_out.iter()).any(|member| member.kid == kid);
    if source == DoctorKeySource::Keystore && !left_out {
        let message = "The store is not shared with the reader, who is not an active member";
        return DoctorCheck::not_applicable(CheckId::StoreReader, store.subject(), message);
    }
    build_not_recipient_check(store, source)
}

/// A store naming a key the approval check found a read stops at points at
/// that check's issue, and is read only once the reader approves at the
/// prompt; any other store the reader is a recipient of is read.
fn record_approval_hold(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    hold: Option<StoreHold>,
) -> StoreReach {
    let Some(hold) = hold else {
        let message = "The reader can read the store";
        log.record(DoctorCheck::ok(
            CheckId::StoreReader,
            store.subject(),
            message,
        ));
        return StoreReach::Readable;
    };
    let _: Gate<()> = log.record_blocked(CheckId::StoreReader, store.subject(), hold.blockers);
    match hold.readable {
        true => StoreReach::Readable,
        false => StoreReach::Unreadable,
    }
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
