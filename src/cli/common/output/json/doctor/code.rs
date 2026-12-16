// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The stable code each doctor issue and note kind is published under.
//! Machine consumers key on these codes, so every kind maps to exactly one here.

use kapsaro_core::api::doctor::types::{
    DeviceIssue, DoctorIssueKind, DoctorNoteKind, KeyIssue, MemberIssue, SecretIssue,
    WorkspaceIssue,
};

pub(super) fn derive_issue_code(kind: &DoctorIssueKind) -> &'static str {
    match kind {
        DoctorIssueKind::Key(issue) => derive_key_code(issue),
        DoctorIssueKind::Members(issue) => derive_member_code(issue),
        DoctorIssueKind::Secrets(issue) => derive_secret_code(issue),
        DoctorIssueKind::Device(issue) => derive_device_code(issue),
        DoctorIssueKind::Workspace(issue) => derive_workspace_code(issue),
    }
}

/// A note that stands in for an issue other members act on keeps that
/// issue's code: it is the same event, shown to a reader who cannot act.
pub(super) fn derive_note_code(kind: &DoctorNoteKind) -> &'static str {
    match kind {
        DoctorNoteKind::GithubUnbound { .. } => "github_unbound",
        DoctorNoteKind::GitlessWorkspace { .. } => "gitless_workspace",
        DoctorNoteKind::AncestorOwner { .. } => "local_state_ancestor_owner",
        DoctorNoteKind::StrictKeyCheckingOff => "strict_key_checking_off",
        DoctorNoteKind::CiTrustUnproven => "ci_trust_unproven",
        DoctorNoteKind::ForOtherMembers { issue } => derive_issue_code(issue),
    }
}

fn derive_key_code(issue: &KeyIssue) -> &'static str {
    match issue {
        KeyIssue::NoKeystore { .. } => "no_keystore",
        KeyIssue::KeystoreRootUnsafe { .. } => "keystore_root_unsafe",
        KeyIssue::UnexpectedKeystoreEntries { .. } => "keystore_unexpected_entries",
        KeyIssue::KeystoreMemberUninspectable { .. } => "keystore_member_uninspectable",
        KeyIssue::OwnerUnresolvable => "owner_unresolvable",
        KeyIssue::EmptyKeystore { .. } => "keystore_empty",
        KeyIssue::NoMemberKey { .. } => "no_member_key",
        KeyIssue::NoActiveKey { .. } => "no_active_key",
        KeyIssue::ActiveKeySettingUnreadable { .. } => "active_key_setting_unreadable",
        KeyIssue::PrivateKeyExposed { .. } => "private_key_exposed",
        KeyIssue::PrivateKeyUnloadable { .. } => "private_key_unloadable",
        KeyIssue::ActiveKeyExpiring { .. } => "key_expiring",
        KeyIssue::ActiveKeyExpired { .. } => "key_expired",
        KeyIssue::ActiveKeyExpiryUnknown { .. } => "key_expiry_unknown",
        KeyIssue::EnvKeyUnloadable => "env_key_unloadable",
    }
}

fn derive_member_code(issue: &MemberIssue) -> &'static str {
    match issue {
        MemberIssue::MembersUninspectable => "members_uninspectable",
        MemberIssue::ApprovalsUninspectable => "approvals_uninspectable",
        MemberIssue::NoActiveMembers { .. } => "no_active_members",
        MemberIssue::ActiveMemberFileInvalid { .. } => "active_member_file_invalid",
        MemberIssue::IncomingMemberFileInvalid { .. } => "incoming_member_file_invalid",
        MemberIssue::IncomingMembersPending { .. } => "incoming_members_pending",
        MemberIssue::AwaitingApproval { .. } => "awaiting_approval",
        MemberIssue::NotAMember => "not_a_member",
        MemberIssue::DuplicateKid { .. } => "duplicate_kid",
        MemberIssue::KeyExpiring { .. } => "member_key_expiring",
        MemberIssue::KeyExpired { .. } => "member_key_expired",
        MemberIssue::KeyExpiryUnknown { .. } => "member_key_expiry_unknown",
        MemberIssue::GithubVerificationFailed { .. } => "github_verification_failed",
        MemberIssue::NotApproved { .. } => "members_not_approved",
    }
}

fn derive_secret_code(issue: &SecretIssue) -> &'static str {
    match issue {
        SecretIssue::ArtifactsUninspectable => "secrets_uninspectable",
        SecretIssue::ActiveMembersUnreadable { .. } => "active_members_unreadable",
        SecretIssue::EntryUninspectable => "secret_entry_uninspectable",
        SecretIssue::StoreDamaged { .. } => "store_damaged",
        SecretIssue::SignerNotActive { .. } => "store_signer_not_active",
        SecretIssue::SignerHandleConflict { .. } => "store_signer_handle_conflict",
        SecretIssue::RecipientsUninspectable { .. } => "store_recipients_uninspectable",
        SecretIssue::MissingRecipients { .. } => "store_missing_recipients",
        SecretIssue::StaleRecipients { .. } => "store_stale_recipients",
        SecretIssue::RecipientHandleConflict { .. } => "store_recipient_handle_conflict",
        SecretIssue::DisclosureHistory { .. } => "store_disclosure_history",
        SecretIssue::DisclosureHistoryUninspectable { .. } => {
            "store_disclosure_history_uninspectable"
        }
        SecretIssue::EnvKeyNotRecipient { .. } => "env_key_not_recipient",
        SecretIssue::EnvKeyRefused { .. } => "env_key_refused",
        SecretIssue::EnvKeyRejected { .. } => "env_key_rejected",
    }
}

fn derive_device_code(issue: &DeviceIssue) -> &'static str {
    match issue {
        DeviceIssue::LocalStateUnresolvable => "local_state_unresolvable",
        DeviceIssue::LocalStateUninspectable => "local_state_uninspectable",
        DeviceIssue::OwnerSettingUnreadable => "owner_setting_unreadable",
        DeviceIssue::ConfigInvalid { .. } => "config_invalid",
        DeviceIssue::TrustStoreUnverifiable { .. } => "trust_store_unverifiable",
        DeviceIssue::LocalStateExposed { .. } => "local_state_exposed",
        DeviceIssue::PrivateKeyFileExposed { .. } => "local_state_private_key_exposed",
        DeviceIssue::AncestorWritable { .. } => "local_state_ancestor_writable",
        DeviceIssue::ForeignOwner { .. } => "local_state_foreign_owner",
        DeviceIssue::UnsafeEntry { .. } => "local_state_unsafe_entry",
        DeviceIssue::WriteResidue { .. } => "local_state_write_residue",
        DeviceIssue::StrictKeyCheckingInvalid => "strict_key_checking_invalid",
    }
}

fn derive_workspace_code(issue: &WorkspaceIssue) -> &'static str {
    match issue {
        WorkspaceIssue::IdentityUnknown => "workspace_identity_unknown",
        WorkspaceIssue::SelectedWorkspaceMissing { .. } => "workspace_missing",
        WorkspaceIssue::Unresolvable => "workspace_unresolvable",
        WorkspaceIssue::Incomplete { .. } => "workspace_incomplete",
        WorkspaceIssue::GlobalPermissionsExposed { .. } => "global_workspace_exposed",
        WorkspaceIssue::GlobalAncestorWritable { .. } => "global_workspace_ancestor_writable",
        WorkspaceIssue::GlobalForeignOwner { .. } => "global_workspace_foreign_owner",
        WorkspaceIssue::GlobalEntryUnsafe { .. } => "global_workspace_unsafe_entry",
    }
}
