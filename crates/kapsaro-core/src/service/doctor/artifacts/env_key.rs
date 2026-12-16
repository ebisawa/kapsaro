// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Whether the key in KAPSARO_PRIVATE_KEY can read each store, by the rules a read applies.
//! The trust service judges the read; this module turns its answer into a doctor check.

use std::collections::BTreeMap;

use crate::feature::trust::judgment::{SelfTrustSet, TrustIdentity};
use crate::format::content::EncContent;
use crate::model::public_key::PublicKey;
use crate::model::verification::SignatureVerificationProof;
use crate::service::trust::{
    CurrentMemberSnapshot, KnownKeyReview, ReadTrustExceptions, RecipientSetSubject,
    TrustPolicyEvaluator, TrustReviewRequest, VerifiedLocalTrustStore,
};
use crate::{Error, Result};

use super::super::finding::{DoctorArea, DoctorMemberKey, EnvKeyRefusedStore, SecretIssue};
use super::super::types::DoctorCheck;
use super::{ActiveMemberIndex, StoreFacts, StoreUnderCheck};

const CHECK_ID: &str = "artifact.env_key_readable";

/// The key from KAPSARO_PRIVATE_KEY, as far as judging which stores it reads needs it.
pub(crate) struct EnvKeyReader {
    pub(crate) member_handle: String,
    pub(crate) kid: String,
    /// Skipped while strict key checking is off, as a read skips it then.
    pub(crate) known_key_review: KnownKeyReview,
    /// The local trust store a read with this key would load.
    pub(crate) approvals: EnvKeyApprovals,
}

/// The local trust store a read with the environment key would load.
pub(crate) enum EnvKeyApprovals {
    /// A verified store, or none at all, which approves nobody.
    Loaded(Option<Box<VerifiedLocalTrustStore>>),
    /// The store could not be verified, or the local state could not be
    /// inspected, so what a read would accept is unknown.
    Unknown,
}

/// The read rules as they stand for one workspace, built once for its stores.
pub(super) struct EnvKeyRules<'a> {
    reader: &'a EnvKeyReader,
    judge: EnvKeyJudge,
}

enum EnvKeyJudge {
    /// The evaluator a read would build and the key's own trust, or the error
    /// with which a read would refuse every store.
    Ready(Box<Result<(TrustPolicyEvaluator, SelfTrustSet)>>),
    /// Something the rules need could not be read, and why.
    Unready(&'static str),
}

impl<'a> EnvKeyRules<'a> {
    pub(super) fn build(reader: &'a EnvKeyReader, members: &ActiveMemberIndex) -> Self {
        let judge = match (members, &reader.approvals) {
            (ActiveMemberIndex::Unreadable, _) => {
                EnvKeyJudge::Unready("the active members could not be read")
            }
            (_, EnvKeyApprovals::Unknown) => {
                EnvKeyJudge::Unready("the local trust store a read would use could not be verified")
            }
            (ActiveMemberIndex::Loaded(by_kid), EnvKeyApprovals::Loaded(store)) => {
                let rules = build_read_rules(reader, by_kid, store.as_deref());
                EnvKeyJudge::Ready(Box::new(rules))
            }
        };
        Self { reader, judge }
    }

    /// Judge whether the key reads one store whose signature verified.
    ///
    /// The key has to be a recipient before anything else matters. Past that,
    /// the store is judged by the trust service exactly as a read judges it:
    /// a refusal no approval lifts, keys still to approve, or a clean read.
    pub(super) fn evaluate_access(
        &self,
        store: &StoreUnderCheck<'_>,
        facts: &StoreFacts,
        content: &EncContent,
        proof: &SignatureVerificationProof,
    ) -> DoctorCheck {
        if !facts.recipient_kids.contains(&self.reader.kid) {
            let stores = vec![facts.name.clone()];
            return build_unreadable_check(store, SecretIssue::EnvKeyNotRecipient { stores });
        }
        let (evaluator, self_trust) = match &self.judge {
            EnvKeyJudge::Unready(reason) => return build_unjudged_check(store, reason),
            EnvKeyJudge::Ready(rules) => match rules.as_ref() {
                Err(error) => return build_rejected_check(store, error),
                Ok((evaluator, self_trust)) => (evaluator, self_trust),
            },
        };
        let exceptions =
            ReadTrustExceptions::none().with_known_key_review(self.reader.known_key_review);
        let judgment = RecipientSetSubject::from_content(content).and_then(|subject| {
            evaluator.evaluate_read_trust(proof, &subject, self_trust, &exceptions)
        });
        match judgment {
            Ok(requests) if requests.is_empty() => build_readable_check(store),
            Ok(requests) => {
                build_unreadable_check(store, build_refused_issue(&facts.name, &requests))
            }
            Err(error) => build_rejected_check(store, &error),
        }
    }
}

/// The evaluator a read would build from these members and this store, and
/// the trust the key places in itself.
fn build_read_rules(
    reader: &EnvKeyReader,
    by_kid: &BTreeMap<String, PublicKey>,
    store: Option<&VerifiedLocalTrustStore>,
) -> Result<(TrustPolicyEvaluator, SelfTrustSet)> {
    let members = CurrentMemberSnapshot::from_active_members(by_kid.values().cloned().collect())?;
    let self_trust = build_env_key_self_trust(reader, by_kid)?;
    let evaluator = TrustPolicyEvaluator::new(members, store.cloned());
    Ok((evaluator, self_trust))
}

/// The environment key trusts itself, named by the active member file that carries its kid.
fn build_env_key_self_trust(
    reader: &EnvKeyReader,
    by_kid: &BTreeMap<String, PublicKey>,
) -> Result<SelfTrustSet> {
    let own = by_kid
        .get(&reader.kid)
        .map(TrustIdentity::from_public_key)
        .transpose()?;
    let keys = own.map(|identity| identity.sig_public_key().clone());
    SelfTrustSet::try_new(reader.member_handle.as_str(), keys)
}

/// The keys a read would ask the runner to approve first, under the store they gate.
fn build_refused_issue(store: &str, requests: &[TrustReviewRequest]) -> SecretIssue {
    let members = (requests.iter())
        .filter_map(|request| {
            Some(DoctorMemberKey {
                member_handle: request.subject_handle()?.as_str().to_string(),
                kid: request.kid()?.as_str().to_string(),
            })
        })
        .collect();
    let store = store.to_string();
    let stores = vec![EnvKeyRefusedStore { store, members }];
    SecretIssue::EnvKeyRefused { stores }
}

fn build_readable_check(store: &StoreUnderCheck<'_>) -> DoctorCheck {
    DoctorCheck::ok(
        CHECK_ID,
        DoctorArea::Secrets,
        store.subject.clone(),
        "The environment key can read the store",
    )
}

fn build_unreadable_check(store: &StoreUnderCheck<'_>, issue: SecretIssue) -> DoctorCheck {
    DoctorCheck::issue(
        CHECK_ID,
        issue,
        store.subject.clone(),
        "The environment key cannot read the store",
    )
}

/// A read would fail outright; the error that names the rule it breaks is
/// the reason, joined into the one line a detail is shown on.
fn build_rejected_check(store: &StoreUnderCheck<'_>, error: &Error) -> DoctorCheck {
    let stores = vec![store.name.clone()];
    build_unreadable_check(store, SecretIssue::EnvKeyRejected { stores })
        .with_reason(format_one_line(error.format_user_message()))
}

/// Join the lines of an error message into clauses of one line.
fn format_one_line(message: &str) -> String {
    let clauses: Vec<&str> = (message.lines())
        .map(|line| line.trim().trim_end_matches('.'))
        .filter(|line| !line.is_empty())
        .collect();
    clauses.join("; ")
}

fn build_unjudged_check(store: &StoreUnderCheck<'_>, reason: &str) -> DoctorCheck {
    DoctorCheck::not_checked(
        CHECK_ID,
        DoctorArea::Secrets,
        store.subject.clone(),
        "Whether the environment key can read the store was not judged",
    )
    .with_reason(reason)
}
