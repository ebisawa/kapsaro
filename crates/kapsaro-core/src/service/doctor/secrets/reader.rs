// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! store.reader: whether the reader can read each store, by the rules a read applies.
//! The trust service judges the read for keystore and environment readers alike; this turns its answer into a check.

use std::collections::BTreeMap;

use crate::feature::trust::judgment::{SelfTrustSet, TrustIdentity};
use crate::model::public_key::PublicKey;
use crate::service::trust::{
    CurrentMemberSnapshot, KnownKeyReview, ReadTrustExceptions, RecipientSetSubject,
    TrustPolicyEvaluator, VerifiedLocalTrustStore,
};
use crate::Result;

use super::super::catalog::CheckId;
use super::super::finding::SecretIssue;
use super::super::format_one_line;
use super::super::reader::{DoctorKeySource, ReaderRole};
use super::super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};
use super::StoreReading;

/// The read rules as they stand for one workspace and one reader, built once
/// for every store: the evaluator a read would build, and the trust the
/// reader's key places in itself, or the error a read would refuse every
/// store with.
pub(in crate::service::doctor) struct ReadJudge {
    rules: Result<(TrustPolicyEvaluator, SelfTrustSet)>,
    review: KnownKeyReview,
}

impl ReadJudge {
    /// The reader is named by handle, and their signing key by the active
    /// member file that carries the kid they read with.
    pub(in crate::service::doctor) fn build(
        reader: (&str, &str),
        by_kid: &BTreeMap<String, PublicKey>,
        approvals: Option<&VerifiedLocalTrustStore>,
        review: KnownKeyReview,
    ) -> Self {
        let rules = build_read_rules(reader, by_kid, approvals);
        Self { rules, review }
    }

    /// How many keys a read would ask the reader to approve first, or why it
    /// would refuse the store, on one line.
    fn judge(&self, store: &StoreReading) -> std::result::Result<usize, String> {
        let one_line = |error: crate::Error| format_one_line(error.format_user_message());
        let (evaluator, self_trust) = match &self.rules {
            Ok(rules) => rules,
            Err(error) => return Err(format_one_line(error.format_user_message())),
        };
        let exceptions = ReadTrustExceptions::none().with_known_key_review(self.review);
        let subject = RecipientSetSubject::from_content(&store.content).map_err(one_line)?;
        let requests =
            (evaluator.evaluate_read_trust(&store.proof, &subject, self_trust, &exceptions))
                .map_err(one_line)?;
        Ok(requests.len())
    }
}

fn build_read_rules(
    (member_handle, kid): (&str, &str),
    by_kid: &BTreeMap<String, PublicKey>,
    approvals: Option<&VerifiedLocalTrustStore>,
) -> Result<(TrustPolicyEvaluator, SelfTrustSet)> {
    let members = CurrentMemberSnapshot::from_active_members(by_kid.values().cloned().collect())?;
    let own = by_kid
        .get(kid)
        .map(TrustIdentity::from_public_key)
        .transpose()?;
    let keys = own.map(|identity| identity.sig_public_key().clone());
    let self_trust = SelfTrustSet::try_new(member_handle, keys)?;
    Ok((
        TrustPolicyEvaluator::new(members, approvals.cloned()),
        self_trust,
    ))
}

/// What store.reader reads besides the store.
pub(in crate::service::doctor) struct StoreReaderInput<'a> {
    pub(in crate::service::doctor) source: DoctorKeySource,
    pub(in crate::service::doctor) reader_kid: Option<&'a str>,
    /// The reader's standing, passed on only when they can read here.
    pub(in crate::service::doctor) role: &'a Gate<ReaderRole>,
    /// The approvals members.approval judged, which a read asks for first.
    pub(in crate::service::doctor) approval: &'a Gate<()>,
    /// The read rules, built once the member set and approvals are known.
    pub(in crate::service::doctor) judge: Gate<&'a ReadJudge>,
}

/// store.reader: whether the reader can read this store.
///
/// A reader not among the recipients waits for a member to re-encrypt the
/// store. Past that the store is judged as a read judges it: keys still to
/// approve are members.approval's issue, and a refusal is this check's own
/// unless the signer or recipient checks already found its cause, in which
/// case the store does not get this far. Returns whether the reader reads it.
pub(in crate::service::doctor) fn check_store_reader(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    gates: (&Gate<()>, &Gate<()>),
    input: &StoreReaderInput<'_>,
) -> bool {
    let (signer, recipients) = gates;
    let judge = match (signer, recipients, input.role, &input.judge) {
        (Err(blockers), _, _, _)
        | (_, Err(blockers), _, _)
        | (_, _, Err(blockers), _)
        | (_, _, _, Err(blockers)) => {
            let _: Gate<()> =
                log.record_blocked(CheckId::StoreReader, store.subject(), blockers.clone());
            return false;
        }
        (Ok(()), Ok(()), Ok(_), Ok(judge)) => judge,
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
    match judge.judge(store) {
        Ok(0) => {
            log.record(DoctorCheck::ok(
                CheckId::StoreReader,
                store.subject(),
                "The reader can read the store",
            ));
            true
        }
        Ok(_) => record_approval_wait(log, store, input),
        Err(reason) => {
            log.record(build_refused_check(store, &reason));
            false
        }
    }
}

/// Keys a read asks to approve first are members.approval's issue. A reader
/// with their own key answers that prompt and reads on; a reader who cannot
/// answer it reads nothing until the keys are approved.
fn record_approval_wait(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    input: &StoreReaderInput<'_>,
) -> bool {
    match input.approval {
        Err(blockers) => {
            let _: Gate<()> =
                log.record_blocked(CheckId::StoreReader, store.subject(), blockers.clone());
            input.source == DoctorKeySource::Keystore
        }
        Ok(()) if input.source == DoctorKeySource::Keystore => {
            let message = "The reader can read the store after approving its keys";
            log.record(DoctorCheck::ok(
                CheckId::StoreReader,
                store.subject(),
                message,
            ));
            true
        }
        Ok(()) => {
            log.record(build_refused_check(
                store,
                "a read asks to approve keys first",
            ));
            false
        }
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

/// A read would fail outright, for a reason no other check names.
pub(in crate::service::doctor) fn build_refused_check(
    store: &StoreReading,
    reason: &str,
) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::StoreReader,
        SecretIssue::ReadRefused {
            stores: vec![store.name.clone()],
        },
        DoctorSubject::Artifact(store.name.clone()),
        "A read of the store is refused",
    )
    .with_reason(reason)
}
