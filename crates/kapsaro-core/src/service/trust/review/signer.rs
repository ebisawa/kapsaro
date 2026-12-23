// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Reviews a signer trust outcome.
//! Routes a known-key approval through online verification and the confirmation callback.

use crate::service::trust::approval::ApprovedKnownKey;
use crate::service::trust::{SignerTrustOutcome, TrustApprovalCandidate};
use crate::Result;

use super::error::build_trust_approval_rejection_error;
use super::online_verification::review_candidate_for_confirmation;

pub fn review_signer_trust_with_confirmation_verifier<VerifyOnline, ConfirmKnown>(
    outcome: &SignerTrustOutcome,
    context_label: &str,
    approval_subject: &str,
    mut verify_online: VerifyOnline,
    mut confirm_known: ConfirmKnown,
) -> Result<Vec<ApprovedKnownKey>>
where
    VerifyOnline: FnMut(&TrustApprovalCandidate) -> Result<TrustApprovalCandidate>,
    ConfirmKnown: FnMut(&TrustApprovalCandidate, &str) -> Result<bool>,
{
    match outcome {
        SignerTrustOutcome::Accepted => Ok(Vec::new()),
        SignerTrustOutcome::NeedsKnownKeyApproval(candidate) => review_known_key_approval(
            candidate,
            context_label,
            approval_subject,
            &mut verify_online,
            &mut confirm_known,
        ),
    }
}

fn review_known_key_approval<VerifyOnline, ConfirmKnown>(
    candidate: &TrustApprovalCandidate,
    context_label: &str,
    approval_subject: &str,
    verify_online: &mut VerifyOnline,
    confirm_known: &mut ConfirmKnown,
) -> Result<Vec<ApprovedKnownKey>>
where
    VerifyOnline: FnMut(&TrustApprovalCandidate) -> Result<TrustApprovalCandidate>,
    ConfirmKnown: FnMut(&TrustApprovalCandidate, &str) -> Result<bool>,
{
    let reviewed = review_candidate_for_confirmation(candidate, verify_online)?;
    if confirm_known(&reviewed, context_label)? {
        return Ok(vec![ApprovedKnownKey::from_candidate(&reviewed)?]);
    }
    Err(build_trust_approval_rejection_error(
        approval_subject,
        &reviewed,
    ))
}
