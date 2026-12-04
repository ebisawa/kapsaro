// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Recipient-set record construction and judgment.
//! Validates canonical kid lists, hashes, timestamps, and active-member hints.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::feature::trust::judgment::{SelfTrustSet, TrustIdentity};
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::jcs;
use crate::model::common::WrapItem;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::public_key::PublicKey;
use crate::model::trust_store::{RecipientHandleHint, RecipientSetApprovalVia, RecipientSetRecord};
use crate::model::wire::context::HASH_DOMAIN_RECIPIENT_SET_V1;
use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRecipientSet {
    sid: Uuid,
    recipient_kids: Vec<String>,
    recipient_set_hash: String,
    recipient_handle_hints: Vec<RecipientHandleHint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientSetJudgment {
    Accepted,
    Missing,
    Changed { approved: RecipientSetRecord },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientHandleMismatch {
    pub kid: String,
    pub artifact_recipient_handle: String,
    pub active_member_handle: String,
}

#[derive(Serialize)]
struct RecipientSetHashPayload<'a> {
    domain: &'a str,
    recipient_kids: &'a [String],
}

impl ArtifactRecipientSet {
    pub fn new(sid: Uuid, recipient_kids: Vec<String>) -> Result<Self> {
        let recipient_kids = normalize_recipient_kids(recipient_kids)?;
        let recipient_set_hash = compute_recipient_set_hash(&recipient_kids)?;
        Ok(Self {
            sid,
            recipient_kids,
            recipient_set_hash,
            recipient_handle_hints: Vec::new(),
        })
    }

    pub fn from_wrap_items(sid: Uuid, wrap_items: &[WrapItem]) -> Result<Self> {
        let mut set = Self::new(
            sid,
            wrap_items.iter().map(|item| item.kid.clone()).collect(),
        )?;
        set.recipient_handle_hints = build_recipient_handle_hints(wrap_items)?;
        Ok(set)
    }

    pub(crate) fn from_public_keys(sid: Uuid, public_keys: &[PublicKey]) -> Result<Self> {
        let mut set = Self::new(
            sid,
            public_keys
                .iter()
                .map(|key| key.protected.kid.clone())
                .collect(),
        )?;
        set.recipient_handle_hints = public_keys
            .iter()
            .map(|key| RecipientHandleHint {
                kid: key.protected.kid.clone(),
                recipient_handle: key.protected.subject_handle.clone(),
            })
            .collect();
        set.recipient_handle_hints
            .sort_by(|left, right| left.kid.cmp(&right.kid));
        Ok(set)
    }

    pub(crate) fn from_parts(
        sid: Uuid,
        recipient_kids: Vec<String>,
        recipient_handle_hints: Vec<RecipientHandleHint>,
    ) -> Result<Self> {
        let mut set = Self::new(sid, recipient_kids)?;
        validate_recipient_handle_hints(set.recipient_kids(), &recipient_handle_hints)?;
        set.recipient_handle_hints = recipient_handle_hints;
        set.recipient_handle_hints
            .sort_by(|left, right| left.kid.cmp(&right.kid));
        Ok(set)
    }

    pub fn sid(&self) -> Uuid {
        self.sid
    }

    pub fn sid_string(&self) -> String {
        self.sid.to_string()
    }

    pub fn recipient_kids(&self) -> &[String] {
        &self.recipient_kids
    }

    pub fn recipient_set_hash(&self) -> &str {
        &self.recipient_set_hash
    }

    pub fn recipient_handle_hints(&self) -> &[RecipientHandleHint] {
        &self.recipient_handle_hints
    }

    pub fn into_record(self, approved_at: String) -> RecipientSetRecord {
        RecipientSetRecord {
            sid: self.sid.to_string(),
            recipient_kids: self.recipient_kids,
            recipient_set_hash: self.recipient_set_hash,
            approved_at,
            approved_via: RecipientSetApprovalVia::ManualReview,
            recipient_handle_hints: non_empty_hints(self.recipient_handle_hints),
        }
    }
}

/// Sort one recipient set's key ids and refuse a repeated one.
///
/// The kids come from stored documents -- an artifact's wrap, a keystore public
/// key, an approval record -- and the set hash is computed over exactly these
/// strings, so each must already be canonical. Normalizing a display form here
/// would hash bytes no stored document carries and produce a set that matches
/// none of them.
pub fn normalize_recipient_kids(recipient_kids: Vec<String>) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    for kid in recipient_kids {
        let kid = Kid::from_canonical(kid)?.into_string();
        if !seen.insert(kid.clone()) {
            return Err(Error::build_verification_error(
                "E_RECIPIENT_SET_DUPLICATE_KID".to_string(),
                format!("Duplicate kid '{}' in recipient set", kid),
            ));
        }
    }
    Ok(seen.into_iter().collect())
}

pub fn compute_recipient_set_hash(recipient_kids: &[String]) -> Result<String> {
    let canonical = jcs::normalize(&RecipientSetHashPayload {
        domain: HASH_DOMAIN_RECIPIENT_SET_V1,
        recipient_kids,
    })?;
    let digest = Sha256::digest(&canonical);
    Ok(encode_base64url_nopad(&digest))
}

pub fn validate_recipient_set_record(record: &RecipientSetRecord) -> Result<()> {
    Uuid::parse_str(&record.sid).map_err(|e| {
        Error::build_verification_error(
            "E_RECIPIENT_SET_INVALID_SID".to_string(),
            format!("recipient_sets[].sid must be a UUID: {}", e),
        )
    })?;
    let normalized = normalize_recipient_kids(record.recipient_kids.clone())?;
    if normalized != record.recipient_kids {
        return Err(Error::build_verification_error(
            "E_RECIPIENT_SET_KIDS_NOT_CANONICAL".to_string(),
            format!(
                "recipient_sets entry for sid '{}' must use sorted canonical recipient_kids",
                record.sid
            ),
        ));
    }
    let expected_hash = compute_recipient_set_hash(&record.recipient_kids)?;
    if expected_hash != record.recipient_set_hash {
        return Err(Error::build_verification_error(
            "E_RECIPIENT_SET_HASH_MISMATCH".to_string(),
            format!("recipient_set_hash mismatch for sid '{}'", record.sid),
        ));
    }
    validate_approved_at(&record.approved_at)
}

pub fn judge_recipient_set(
    records: &[RecipientSetRecord],
    current: &ArtifactRecipientSet,
) -> RecipientSetJudgment {
    let Some(record) = records
        .iter()
        .find(|record| record.sid == current.sid_string())
    else {
        return RecipientSetJudgment::Missing;
    };
    if record.recipient_kids == current.recipient_kids {
        RecipientSetJudgment::Accepted
    } else {
        RecipientSetJudgment::Changed {
            approved: record.clone(),
        }
    }
}

pub fn find_recipient_handle_mismatch(
    current: &ArtifactRecipientSet,
    active_members_by_kid: &BTreeMap<String, PublicKey>,
) -> Option<RecipientHandleMismatch> {
    current.recipient_handle_hints().iter().find_map(|hint| {
        let active_member = active_members_by_kid.get(&hint.kid)?;
        let active_member_handle = &active_member.protected.subject_handle;
        if active_member_handle == &hint.recipient_handle {
            None
        } else {
            Some(RecipientHandleMismatch {
                kid: hint.kid.clone(),
                artifact_recipient_handle: hint.recipient_handle.clone(),
                active_member_handle: active_member_handle.clone(),
            })
        }
    })
}

/// The first recipient kid that no longer belongs to an active member.
///
/// An artifact wrapped for a key the workspace has dropped can no longer be
/// opened by the member it was meant for, so the kid itself is what a caller
/// has to name.
pub fn find_inactive_recipient_kid<'a>(
    current: &'a ArtifactRecipientSet,
    active_members_by_kid: &BTreeMap<String, PublicKey>,
) -> Option<&'a str> {
    current
        .recipient_kids()
        .iter()
        .map(String::as_str)
        .find(|kid| !active_members_by_kid.contains_key(*kid))
}

/// The first active member whose kid is not among the artifact's recipients.
///
/// A write that kept the artifact's content key would hand it to such a member,
/// who could then read earlier versions of the artifact.
pub fn find_active_member_missing_from_recipients<'a>(
    current: &ArtifactRecipientSet,
    active_members_by_kid: &'a BTreeMap<String, PublicKey>,
) -> Option<&'a PublicKey> {
    active_members_by_kid
        .iter()
        .find(|(kid, _)| !current.recipient_kids().contains(kid))
        .map(|(_, member)| member)
}

pub fn is_self_only_recipient_set(
    current: &ArtifactRecipientSet,
    active_members_by_kid: &BTreeMap<String, PublicKey>,
    self_trust: &SelfTrustSet,
) -> Result<bool> {
    let [kid] = current.recipient_kids() else {
        return Ok(false);
    };
    let Some(active_member) = active_members_by_kid.get(kid) else {
        return Ok(false);
    };
    let identity = TrustIdentity::from_public_key(active_member)?;
    self_trust.contains_identity(&identity)
}

pub(super) fn validate_approved_at(approved_at: &str) -> Result<()> {
    if !approved_at.ends_with('Z') {
        return Err(Error::build_verification_error(
            "E_TRUST_TIMESTAMP_NOT_UTC".to_string(),
            format!(
                "recipient_sets[].approved_at must end with 'Z' (UTC): '{}'",
                approved_at
            ),
        ));
    }
    OffsetDateTime::parse(approved_at, &Rfc3339).map_err(|e| {
        Error::build_verification_error(
            "E_TRUST_TIMESTAMP_INVALID".to_string(),
            format!(
                "recipient_sets[].approved_at must be a valid RFC 3339 UTC timestamp: '{}' ({})",
                approved_at, e
            ),
        )
    })?;
    Ok(())
}

fn build_recipient_handle_hints(wrap_items: &[WrapItem]) -> Result<Vec<RecipientHandleHint>> {
    let mut hints = Vec::with_capacity(wrap_items.len());
    for item in wrap_items {
        hints.push(RecipientHandleHint {
            kid: Kid::from_canonical(item.kid.clone())?.into_string(),
            recipient_handle: MemberHandle::try_from(item.recipient_handle.clone())?.into_string(),
        });
    }
    hints.sort_by(|left, right| left.kid.cmp(&right.kid));
    Ok(hints)
}

fn validate_recipient_handle_hints(
    recipient_kids: &[String],
    hints: &[RecipientHandleHint],
) -> Result<()> {
    let mut seen = BTreeSet::new();
    for hint in hints {
        let kid = Kid::from_canonical(hint.kid.clone())?.into_string();
        MemberHandle::try_from(hint.recipient_handle.clone())?;
        if !recipient_kids.contains(&kid) || !seen.insert(kid.clone()) {
            return Err(Error::build_invalid_argument_error(format!(
                "recipient handle hint does not identify one unique recipient kid: '{}'",
                kid
            )));
        }
    }
    Ok(())
}

fn non_empty_hints(hints: Vec<RecipientHandleHint>) -> Option<Vec<RecipientHandleHint>> {
    if hints.is_empty() {
        None
    } else {
        Some(hints)
    }
}
