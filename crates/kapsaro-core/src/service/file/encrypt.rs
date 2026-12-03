// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! File encryption use case.
//! Resolves recipients through fixed workspace directories, then encrypts and signs one file.

use std::path::Path;

use crate::feature::context::crypto::build_signing_context;
use crate::feature::encrypt::encrypt_file_content;
use crate::feature::envelope::suite::MasterKeyContinuity;
use crate::feature::envelope::suite::SuiteNotice;
use crate::format::content::{EncContent, FileEncContent};
use crate::service::artifact::readable_output::ensure_readable_output;
use crate::service::artifact::suite_notice::assess_recipient_suites;
use crate::service::artifact::verified::EncArtifactKind;
use crate::service::trust::review::{
    review_artifact_output_recipient_set, ArtifactOutputRecipientSetReviewInput,
};
use crate::service::trust::{
    ensure_workspace_members_match_snapshot, ArtifactRecipientTrustOutcome, RecipientTrustOutcome,
    ReviewedTrustStore, TrustCommandSession, TrustContext, WorkspaceMemberSnapshot,
    WriteRecipientTrustPlan, WriteTrustOptions,
};
use crate::service::workspace::{WorkspaceWriteCapabilities, WorkspaceWriteDirectories};
use crate::Result;

/// What an encrypt says when the member set it was authorized against moved.
const ENCRYPT_MEMBERS_CHANGED_MESSAGE: &str =
    "Encrypt active members changed since review and must be reviewed again.";

/// What an encrypt says when the trust store it was authorized against moved.
const ENCRYPT_TRUST_STORE_CHANGED_MESSAGE: &str =
    "Encrypt trust store changed since review and must be reviewed again.";

pub struct EncryptFileCommand<'a> {
    capabilities: WorkspaceWriteCapabilities<'a>,
    options: WriteTrustOptions,
    pub warnings: Vec<String>,
    /// The suites the encryption will leave on its output.
    pub suite_notice: SuiteNotice,
    input_bytes: Vec<u8>,
    members: WorkspaceMemberSnapshot,
    trust_store: ReviewedTrustStore,
    pub recipient_trust: RecipientTrustOutcome,
    trust_context: TrustContext,
}

impl EncryptFileCommand<'_> {
    /// Confirm the authorization this command was granted still holds.
    ///
    /// The operator decided against one member set and one trust store, and both
    /// are read again from the trees this command fixed rather than from the
    /// paths naming them. What the encryption writes is a new file, so there is
    /// no reviewed target to compare: the member set and the trust store are the
    /// whole of what the decision rested on.
    pub fn ensure_current_after_confirmation(&self) -> Result<()> {
        ensure_workspace_members_match_snapshot(
            self.capabilities.workspace(),
            &self.members,
            ENCRYPT_MEMBERS_CHANGED_MESSAGE,
        )?;
        self.trust_store.ensure_current(self.capabilities.trust())
    }

    pub fn trust_session(&self) -> &TrustCommandSession {
        self.capabilities.trust()
    }

    pub fn options(&self) -> WriteTrustOptions {
        self.options
    }
}

/// What the suite warnings call an artifact that is written to standard output.
const STDOUT_ARTIFACT_LABEL: &str = "standard output";

/// Resolve one file encryption against the identity the command already fixed.
///
/// `output_path` names the file the encryption will be saved to, or is absent
/// when it goes to standard output; it only labels the warnings.
pub fn resolve_encrypt_file_command<'a>(
    directories: &'a WorkspaceWriteDirectories,
    trust_session: &'a TrustCommandSession,
    options: WriteTrustOptions,
    input_bytes: Vec<u8>,
    output_path: Option<&Path>,
) -> Result<EncryptFileCommand<'a>> {
    let capabilities = WorkspaceWriteCapabilities::new(directories, trust_session);
    capabilities
        .key_context()
        .inner()
        .enforce_signing_key_not_expired()?;
    let trust_plan = WriteRecipientTrustPlan::load(
        &capabilities,
        options,
        Some(capabilities.key_context().inner().local_key_identity()),
    )?;
    let trust_store = ReviewedTrustStore::load(
        capabilities.trust(),
        trust_plan.trust_context(),
        ENCRYPT_TRUST_STORE_CHANGED_MESSAGE,
    )?;
    let mut warnings = capabilities
        .key_context()
        .inner()
        .build_signing_key_expiry_warning()?
        .into_iter()
        .collect::<Vec<_>>();
    warnings.extend(trust_plan.warnings().iter().cloned());
    let suite_notice = assess_recipient_suites(
        None,
        trust_plan.workspace_members().verified_recipients(),
        MasterKeyContinuity::Rotated,
    )?;
    warnings.extend(
        suite_notice.warnings(output_path.unwrap_or_else(|| Path::new(STDOUT_ARTIFACT_LABEL))),
    );

    Ok(EncryptFileCommand {
        capabilities,
        options,
        warnings,
        suite_notice,
        input_bytes,
        members: trust_plan.workspace_members().clone(),
        trust_store,
        recipient_trust: trust_plan.recipient_trust().clone(),
        trust_context: trust_plan.trust_context().clone(),
    })
}

pub fn execute_encrypt_file_command(command: &EncryptFileCommand) -> Result<String> {
    let signing = build_signing_context(command.capabilities.key_context().inner())?;
    let encrypted = encrypt_file_content(
        &command.input_bytes,
        command.members.verified_recipients(),
        &signing,
    )?;
    ensure_readable_output(EncArtifactKind::File, &encrypted)?;
    Ok(encrypted)
}

pub fn execute_encrypt_file_command_with_recipient_set_confirmation<ConfirmRecipientSet>(
    command: &EncryptFileCommand,
    confirm_recipient_set: ConfirmRecipientSet,
) -> Result<String>
where
    ConfirmRecipientSet: FnMut(&ArtifactRecipientTrustOutcome, &str) -> Result<bool>,
{
    let encrypted = execute_encrypt_file_command(command)?;
    let content = EncContent::FileEnc(FileEncContent::new_unchecked(encrypted.clone()));
    review_artifact_output_recipient_set(
        ArtifactOutputRecipientSetReviewInput {
            session: command.capabilities.trust(),
            trust_ctx: &command.trust_context,
            content: &content,
            context_label: "encrypt output member set",
        },
        confirm_recipient_set,
    )?;
    Ok(encrypted)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_file_encrypt_test.rs"]
mod service_file_encrypt_test;
