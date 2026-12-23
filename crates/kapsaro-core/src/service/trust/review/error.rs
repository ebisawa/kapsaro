// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Error builder for a signer key whose trust approval was rejected.
//! Names the rejected member and key in the error the review returns.

use crate::error::codes::TRUST_REJECTED_RULE;
use crate::service::trust::TrustApprovalCandidate;
use crate::Error;

pub(super) fn build_trust_approval_rejection_error(
    approval_subject: &str,
    reviewed: &TrustApprovalCandidate,
) -> Error {
    Error::build_verification_error(
        TRUST_REJECTED_RULE.to_string(),
        format!(
            "Trust approval rejected for {} '{}' ({})",
            approval_subject,
            reviewed.member_handle(),
            reviewed.kid()
        ),
    )
}
