// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Rewrap feature - re-encryption for kv-enc and file-enc formats.

pub(crate) mod file;
pub(crate) mod file_op;
pub(crate) mod kv;
pub(crate) mod kv_op;

use crate::feature::context::crypto::CryptoContext;
use crate::feature::envelope::suite::MasterKeyContinuity;
use crate::format::content::EncContent;
use crate::format::token::TokenCodec;
use crate::model::common::WrapItem;
use crate::model::public_key::VerifiedRecipientKey;
use crate::Result;
use tracing::debug;

/// Rewrap operation options.
#[derive(Debug, Clone)]
pub(crate) struct RewrapOptions {
    pub rotate_key: bool,
    pub clear_disclosure_history: bool,
    pub token_codec: Option<TokenCodec>,
}

/// Context for rewrap operations that provides common functionality.
pub(crate) struct RewrapContext<'a> {
    options: &'a RewrapOptions,
    member_handle: &'a str,
    key_ctx: &'a CryptoContext,
    target_members: &'a [VerifiedRecipientKey],
}

/// Request for rewrapping a single encrypted artifact.
#[derive(Clone)]
pub(crate) struct RewrapRequest<'a> {
    pub member_handle: &'a str,
    pub key_ctx: &'a CryptoContext,
    pub target_members: Vec<VerifiedRecipientKey>,
    pub rotate_key: bool,
    pub clear_disclosure_history: bool,
}

impl<'a> RewrapContext<'a> {
    pub(crate) fn new(
        options: &'a RewrapOptions,
        member_handle: &'a str,
        key_ctx: &'a CryptoContext,
        target_members: &'a [VerifiedRecipientKey],
    ) -> Self {
        Self {
            options,
            member_handle,
            key_ctx,
            target_members,
        }
    }

    pub(crate) fn options(&self) -> &'a RewrapOptions {
        self.options
    }

    pub(crate) fn key_ctx(&self) -> &'a CryptoContext {
        self.key_ctx
    }

    pub(crate) fn member_handle(&self) -> &'a str {
        self.member_handle
    }

    pub(crate) fn target_members(&self) -> &'a [VerifiedRecipientKey] {
        self.target_members
    }
}

/// Trait for rewrap executors that can perform rewrap operations.
pub(crate) trait RewrapExecutor {
    /// Add recipients to the encrypted file (wrap only, MK/DEK unchanged).
    ///
    /// `recipients` are plain member handle strings.
    fn add_recipients(&mut self, recipients: &[String]) -> Result<()>;

    /// Remove recipients from the encrypted file.
    ///
    /// `recipients` are plain member handle strings.
    fn remove_recipients(&mut self, recipients: &[String]) -> Result<()>;

    /// Rotate master key / content key (full re-encryption).
    fn rotate_key(&mut self) -> Result<()>;

    /// Clear the disclosure history.
    fn clear_disclosure_history(&mut self) -> Result<()>;

    /// Finalize and sign the encrypted file, returning the final content.
    fn finalize(self) -> Result<String>;
}

pub(crate) trait VerifiedRewrapDocument {
    fn current_wrap_items(&self) -> &[WrapItem];
}

pub(crate) trait RewrapDocumentAdapter {
    /// When this format regenerates its master key.
    const MASTER_KEY_RULE: MasterKeyRule;

    type Content;
    type Verified: VerifiedRewrapDocument;
    type Executor<'ctx>: RewrapExecutor;

    fn verify_content(content: &Self::Content) -> Result<Self::Verified>;

    fn build_executor<'ctx>(
        verified: Self::Verified,
        ctx: &'ctx RewrapContext<'ctx>,
    ) -> Result<Self::Executor<'ctx>>;

    /// Rewrite the wraps of recipients whose key was replaced while the master key is kept.
    ///
    /// A format whose rule regenerates the master key on any kid set change
    /// has no such wraps and implements this as a no-op.
    fn rewrite_kept_key_wraps(
        executor: &mut Self::Executor<'_>,
        recipients: &[String],
    ) -> Result<()>;
}

/// When an artifact format regenerates its master key.
///
/// Removing a recipient and an explicit key rotation always regenerate it.
/// A format whose earlier versions stay readable with the old master key
/// also regenerates it on any change of the recipient kid set, so a new
/// recipient cannot read earlier versions and a replaced key cannot read
/// what is written afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MasterKeyRule {
    RotatesOnRemoval,
    RotatesOnKidSetChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RewrapOperationPlan {
    master_key_rule: MasterKeyRule,
    remove_recipients: Vec<String>,
    stale_recipient_handles: Vec<String>,
    add_recipients: Vec<String>,
    rotate_key: bool,
    clear_disclosure_history: bool,
}

/// Build the rewrap operation plan from current and target recipients.
pub(crate) fn build_rewrap_operation_plan(
    current_recipients: &[String],
    target_recipients: &[String],
    stale_recipients: &[String],
    master_key_rule: MasterKeyRule,
    options: &RewrapOptions,
) -> RewrapOperationPlan {
    let remove_recipients: Vec<String> = current_recipients
        .iter()
        .filter(|recipient| !target_recipients.contains(recipient))
        .cloned()
        .collect();
    let add_recipients = target_recipients
        .iter()
        .filter(|recipient| !current_recipients.contains(*recipient))
        .cloned()
        .collect();

    RewrapOperationPlan {
        master_key_rule,
        remove_recipients,
        stale_recipient_handles: stale_recipients.to_vec(),
        add_recipients,
        rotate_key: options.rotate_key,
        clear_disclosure_history: options.clear_disclosure_history,
    }
}

impl RewrapOperationPlan {
    /// Whether applying the plan regenerates the master key.
    ///
    /// Removing a recipient and an explicit key rotation both do. A format
    /// that rotates on any kid set change also does when a recipient is added
    /// or a recipient's key was replaced under the same handle.
    pub(crate) fn master_key(&self) -> MasterKeyContinuity {
        let kid_set_changed =
            !self.add_recipients.is_empty() || !self.stale_recipient_handles.is_empty();
        let rotated_for_kid_change =
            kid_set_changed && self.master_key_rule == MasterKeyRule::RotatesOnKidSetChange;
        if self.rotate_key || !self.remove_recipients.is_empty() || rotated_for_kid_change {
            MasterKeyContinuity::Rotated
        } else {
            MasterKeyContinuity::Kept
        }
    }

    /// Handles whose wrap must be rewritten for a replaced key while the master key is kept.
    ///
    /// Empty when the master key is regenerated, as the regeneration wraps the
    /// new key for every recipient under its current key.
    fn kept_key_stale_handles(&self) -> &[String] {
        match self.master_key() {
            MasterKeyContinuity::Kept => &self.stale_recipient_handles,
            MasterKeyContinuity::Rotated => &[],
        }
    }
}

/// Plan a rewrap of an artifact from its stored wraps to the target members.
pub(crate) fn plan_rewrap_for_wraps(
    current_wrap: &[WrapItem],
    target_members: &[VerifiedRecipientKey],
    master_key_rule: MasterKeyRule,
    options: &RewrapOptions,
) -> RewrapOperationPlan {
    let current_recipients = current_wrap
        .iter()
        .map(|wrap| wrap.recipient_handle.clone())
        .collect::<Vec<_>>();
    build_rewrap_operation_plan(
        &current_recipients,
        &collect_target_member_handles(target_members),
        &collect_stale_recipient_handles(current_wrap, target_members),
        master_key_rule,
        options,
    )
}

/// What a rewrap of these wraps does to the master key, as the plan decides it.
pub(crate) fn rewrap_master_key_continuity(
    current_wrap: &[WrapItem],
    target_members: &[VerifiedRecipientKey],
    master_key_rule: MasterKeyRule,
    rotate_key: bool,
) -> MasterKeyContinuity {
    plan_for_assessment(current_wrap, target_members, master_key_rule, rotate_key).master_key()
}

fn plan_for_assessment(
    current_wrap: &[WrapItem],
    target_members: &[VerifiedRecipientKey],
    master_key_rule: MasterKeyRule,
    rotate_key: bool,
) -> RewrapOperationPlan {
    let options = RewrapOptions {
        rotate_key,
        clear_disclosure_history: false,
        token_codec: None,
    };
    plan_rewrap_for_wraps(current_wrap, target_members, master_key_rule, &options)
}

/// Apply a rewrap operation plan and return the signed rewritten content.
///
/// Rewriting stale wraps under a kept master key is not part of this step;
/// the caller does it through the format adapter before applying the plan.
pub(crate) fn rewrite_with_rewrap_operation_plan<E: RewrapExecutor>(
    mut executor: E,
    plan: RewrapOperationPlan,
) -> Result<String> {
    log_rewrap_operation_plan(&plan);
    apply_rewrap_operation_plan(&mut executor, &plan)?;
    log_rewrap_plan_step("finalize artifact");
    executor.finalize()
}

fn apply_rewrap_operation_plan<E: RewrapExecutor>(
    executor: &mut E,
    plan: &RewrapOperationPlan,
) -> Result<()> {
    apply_recipient_step(
        executor,
        &plan.remove_recipients,
        "remove recipients",
        RewrapExecutor::remove_recipients,
    )?;
    apply_key_step(executor, plan)?;
    apply_recipient_step(
        executor,
        &plan.add_recipients,
        "add recipients",
        RewrapExecutor::add_recipients,
    )?;
    apply_flag_step(
        plan.clear_disclosure_history,
        "clear disclosure history",
        || executor.clear_disclosure_history(),
    )
}

/// Regenerate the master key when the plan calls for it, before any recipient is added.
fn apply_key_step<E: RewrapExecutor>(executor: &mut E, plan: &RewrapOperationPlan) -> Result<()> {
    if plan.master_key() == MasterKeyContinuity::Rotated {
        log_rewrap_plan_step("rotate key");
        executor.rotate_key()?;
    }
    Ok(())
}

fn apply_recipient_step<E, Apply>(
    executor: &mut E,
    recipients: &[String],
    label: &str,
    apply: Apply,
) -> Result<()>
where
    E: RewrapExecutor,
    Apply: FnOnce(&mut E, &[String]) -> Result<()>,
{
    if recipients.is_empty() {
        return Ok(());
    }
    log_rewrap_recipient_step(label, recipients.len());
    apply(executor, recipients)
}

fn apply_flag_step<Apply>(enabled: bool, label: &str, apply: Apply) -> Result<()>
where
    Apply: FnOnce() -> Result<()>,
{
    if !enabled {
        return Ok(());
    }
    log_rewrap_plan_step(label);
    apply()
}

fn log_rewrap_operation_plan(plan: &RewrapOperationPlan) {
    debug!(
        "[REWRAP] plan: remove={}, stale={}, add={}, rotate_key={}, clear_disclosure_history={}",
        plan.remove_recipients.len(),
        plan.stale_recipient_handles.len(),
        plan.add_recipients.len(),
        plan.rotate_key,
        plan.clear_disclosure_history
    );
}

fn log_rewrap_recipient_step(label: &str, count: usize) {
    debug!("[REWRAP] plan: {label} count={count}");
}

fn log_rewrap_plan_step(label: &str) {
    debug!("[REWRAP] plan: {label}");
}

pub(crate) fn collect_stale_recipient_handles(
    current_wrap: &[WrapItem],
    target_members: &[VerifiedRecipientKey],
) -> Vec<String> {
    target_members
        .iter()
        .filter_map(|member| {
            let protected = &member.document().protected;
            current_wrap
                .iter()
                .find(|wrap| wrap.recipient_handle == protected.subject_handle)
                .filter(|wrap| wrap.kid != protected.kid)
                .map(|_| protected.subject_handle.clone())
        })
        .collect()
}

pub(crate) fn rewrap_document_with_common_skeleton<A>(
    options: &RewrapOptions,
    content: &A::Content,
    member_handle: &str,
    key_ctx: &CryptoContext,
    target_members: &[VerifiedRecipientKey],
) -> Result<String>
where
    A: RewrapDocumentAdapter,
{
    let verified = A::verify_content(content)?;
    let plan = plan_rewrap_for_wraps(
        verified.current_wrap_items(),
        target_members,
        A::MASTER_KEY_RULE,
        options,
    );

    let ctx = RewrapContext::new(options, member_handle, key_ctx, target_members);
    let mut executor = A::build_executor(verified, &ctx)?;
    apply_recipient_step(
        &mut executor,
        plan.kept_key_stale_handles(),
        "rewrite stale recipient wraps",
        A::rewrite_kept_key_wraps,
    )?;
    rewrite_with_rewrap_operation_plan(executor, plan)
}

fn collect_target_member_handles(target_members: &[VerifiedRecipientKey]) -> Vec<String> {
    let mut member_handles = target_members
        .iter()
        .map(|member| member.document().protected.subject_handle.clone())
        .collect::<Vec<_>>();
    member_handles.sort();
    member_handles
}

pub(crate) fn rewrap_content(content: &EncContent, request: &RewrapRequest<'_>) -> Result<String> {
    let options = RewrapOptions {
        rotate_key: request.rotate_key,
        clear_disclosure_history: request.clear_disclosure_history,
        token_codec: match content {
            EncContent::FileEnc(_) => None,
            EncContent::KvEnc(_) => Some(TokenCodec::JsonJcs),
        },
    };

    match content {
        EncContent::FileEnc(file_content) => file::rewrap_file_document(
            &options,
            file_content,
            request.member_handle,
            request.key_ctx,
            &request.target_members,
        ),
        EncContent::KvEnc(kv_content) => kv::rewrap_kv_document(
            &options,
            kv_content,
            request.member_handle,
            request.key_ctx,
            &request.target_members,
        ),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/internal/feature_rewrap_common_test.rs"]
mod feature_rewrap_common_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/feature_rewrap_file_op_test.rs"]
mod feature_rewrap_file_op_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/feature_rewrap_file_test.rs"]
mod feature_rewrap_file_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/feature_rewrap_kv_test.rs"]
mod feature_rewrap_kv_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/feature_rewrap_test.rs"]
mod feature_rewrap_test;
