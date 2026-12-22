// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Result and view types returned by the member service operations.
//! Plain data carriers; the conversions that populate them live with their producers.

use crate::io::workspace::members::ReviewedMemberDocument;
use crate::service::online::OnlineVerificationStatus;

#[derive(Debug)]
pub struct MemberListEntry {
    pub member_handle: String,
    pub kid: String,
    pub document: serde_json::Value,
}

#[derive(Debug)]
pub struct MemberListResult {
    pub active: Vec<MemberListEntry>,
    pub incoming: Vec<MemberListEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MemberGithubClaim {
    pub id: u64,
    pub login: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberDocumentStatus {
    Valid,
    Expired,
}

impl MemberDocumentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Expired => "expired",
        }
    }
}

#[derive(Debug)]
pub struct MemberDocumentView {
    pub member_handle: String,
    pub kid: String,
    pub expires_at: String,
    pub created_at: Option<String>,
    pub kem_algorithm: String,
    pub sig_algorithm: String,
    pub ssh_attestation_fingerprint: String,
    pub github_claim: Option<MemberGithubClaim>,
    pub verification_status: MemberDocumentStatus,
    pub verification_warnings: Vec<String>,
    pub document: serde_json::Value,
}

#[derive(Debug, Clone, Copy)]
pub enum MembershipStatus {
    Active,
    Incoming,
}

impl MembershipStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Incoming => "incoming",
        }
    }
}

impl From<crate::io::workspace::members::MemberStatus> for MembershipStatus {
    fn from(value: crate::io::workspace::members::MemberStatus) -> Self {
        match value {
            crate::io::workspace::members::MemberStatus::Active => Self::Active,
            crate::io::workspace::members::MemberStatus::Incoming => Self::Incoming,
        }
    }
}

#[derive(Debug)]
pub struct MemberShowResult {
    pub member: MemberDocumentView,
    pub status: MembershipStatus,
}

#[derive(Debug)]
pub struct MemberRemoveResult {
    pub member_handle: String,
}

#[derive(Debug)]
pub struct MemberRemovalReport {
    pub member_handle: String,
    pub affected_artifacts: Vec<std::path::PathBuf>,
    pub warnings: Vec<String>,
    /// The document this review read, held open for the removal that follows.
    ///
    /// The confirmation prompt sits between the review and the write, so what
    /// the operator approved travels with the report rather than being looked
    /// up again once they answer.
    pub(crate) reviewed: ReviewedMemberDocument,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MemberVerificationResult {
    pub member_handle: String,
    pub status: OnlineVerificationStatus,
    pub message: String,
    pub fingerprint: Option<String>,
    pub matched_key_id: Option<i64>,
}

impl MemberVerificationResult {
    /// Return whether the key failed a check or could not be checked.
    ///
    /// A member without a GitHub account is skipped rather than failed.
    pub fn is_failed(&self) -> bool {
        self.status == OnlineVerificationStatus::Failed
    }
}
