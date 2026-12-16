// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Short English wording for doctor issues and notes in the JSON report.
//! The text is for people reading the report; consumers that act on it key on the code instead.

use kapsaro_core::api::doctor::types::{
    DeviceIssue, DoctorIssueKind, DoctorMemberKey, DoctorNoteKind, KeyIssue, MemberIssue,
    SecretIssue, TrustStoreFault, UnsafeEntryReason, WorkspaceIssue,
};

/// The headline of an issue and the sentence that explains it.
pub(super) struct IssueText {
    pub(super) title: String,
    pub(super) explanation: String,
}

fn build_issue_text(title: impl Into<String>, explanation: impl Into<String>) -> IssueText {
    IssueText {
        title: title.into(),
        explanation: explanation.into(),
    }
}

/// Word an issue for `reader`, the member the report was made for, when known.
pub(super) fn format_issue_text(kind: &DoctorIssueKind, reader: Option<&str>) -> IssueText {
    match kind {
        DoctorIssueKind::Key(issue) => format_key_text(issue),
        DoctorIssueKind::Members(issue) => format_member_text(issue),
        DoctorIssueKind::Secrets(issue) => format_secret_text(issue, reader),
        DoctorIssueKind::Device(issue) => format_device_text(issue),
        DoctorIssueKind::Workspace(issue) => format_workspace_text(issue),
    }
}

pub(super) fn format_note_message(kind: &DoctorNoteKind, reader: Option<&str>) -> String {
    match kind {
        DoctorNoteKind::GithubUnbound { .. } => "Keys are not bound to GitHub accounts. Compare \
            SSH fingerprints in person before you approve a new member."
            .to_string(),
        DoctorNoteKind::GitlessWorkspace { path } => {
            format!("{path} is not in a Git repository, so its changes have no history.")
        }
        DoctorNoteKind::AncestorOwner { path, owner } => format!(
            "{path} belongs to another account (uid {owner}), which can replace what lies below it."
        ),
        DoctorNoteKind::StrictKeyCheckingOff => "KAPSARO_STRICT_KEY_CHECKING=no lets this key \
            read stores that name keys this runner has not approved."
            .to_string(),
        DoctorNoteKind::CiTrustUnproven => "doctor cannot prove that this runner, ref and \
            workflow are trusted. Check them before the job reads secrets."
            .to_string(),
        DoctorNoteKind::ForOtherMembers { issue } => {
            let title = format_issue_text(issue, reader).title;
            format!("{title}. Another member has to act on it.")
        }
    }
}

fn format_key_text(issue: &KeyIssue) -> IssueText {
    match issue {
        KeyIssue::NoKeystore { path } | KeyIssue::EmptyKeystore { path } => build_issue_text(
            "You have no key on this device",
            format!("{path} holds no member key, so no secret can be read or written."),
        ),
        KeyIssue::KeystoreRootUnsafe { path } => build_issue_text(
            "Your keystore can't be opened safely",
            format!("{path} is not a directory kapsaro can trust."),
        ),
        KeyIssue::UnexpectedKeystoreEntries { path, .. } => build_issue_text(
            "Your keystore holds entries kapsaro does not use",
            format!("kapsaro skips them in {path}. Check them and remove what you don't need."),
        ),
        KeyIssue::KeystoreMemberUninspectable { .. } => build_issue_text(
            "Your member key directory can't be inspected safely",
            "It holds an entry kapsaro never writes, so its keys are not used.",
        ),
        KeyIssue::OwnerUnresolvable => build_issue_text(
            "kapsaro can't tell which member you are",
            "No member handle is set and the keystore does not hold exactly one member.",
        ),
        KeyIssue::NoMemberKey { member } => build_issue_text(
            format!("You have no key as {member}"),
            format!("The keystore holds no key directory for {member}."),
        ),
        KeyIssue::NoActiveKey { member } => build_issue_text(
            format!("No key is active for {member}"),
            "Activate a key before reading or writing secrets.",
        ),
        KeyIssue::ActiveKeySettingUnreadable { member } => build_issue_text(
            format!("The active key setting of {member} can't be read"),
            "kapsaro can't tell which key to use until it is repaired.",
        ),
        KeyIssue::PrivateKeyExposed { .. } => build_issue_text(
            "Your private key can be read by other users",
            "kapsaro refuses to use it until only you can read it.",
        ),
        KeyIssue::PrivateKeyUnloadable { path } => build_issue_text(
            "Your private key can't be loaded",
            format!("Restore {path} from a backup, or create a new key and join again."),
        ),
        KeyIssue::ActiveKeyExpiring {
            expires_at,
            days_remaining,
        } => build_issue_text(
            format!("Your key expires in {days_remaining} days"),
            format!("It expires {expires_at}. Create a new key before then."),
        ),
        KeyIssue::ActiveKeyExpired { expires_at } => build_issue_text(
            "Your key has expired",
            format!("It expired {expires_at}. Commands that sign fail until you use a new key."),
        ),
        KeyIssue::ActiveKeyExpiryUnknown { .. } => build_issue_text(
            "Your key's expiry can't be read",
            "kapsaro treats a key whose expiry it can't read as unusable.",
        ),
        KeyIssue::EnvKeyUnloadable => build_issue_text(
            "The key in KAPSARO_PRIVATE_KEY can't be loaded",
            "Check KAPSARO_PRIVATE_KEY and KAPSARO_KEY_PASSWORD.",
        ),
    }
}

fn format_member_text(issue: &MemberIssue) -> IssueText {
    match issue {
        MemberIssue::MembersUninspectable => build_issue_text(
            "The member lists can't be read",
            "Members and stores of this workspace were not checked.",
        ),
        MemberIssue::ApprovalsUninspectable => build_issue_text(
            "Your approvals of the active members can't be checked",
            "The active members could not be listed.",
        ),
        MemberIssue::NoActiveMembers { .. } => build_issue_text(
            "The workspace has no active member",
            "Nobody can be a recipient of its stores.",
        ),
        MemberIssue::ActiveMemberFileInvalid { member, .. } => build_issue_text(
            format!("The member file of {member} is invalid"),
            "It does not parse, or its signature does not verify.",
        ),
        MemberIssue::IncomingMemberFileInvalid { member, .. } => build_issue_text(
            format!("The join request of {member} is invalid"),
            "It does not parse, or its signature does not verify.",
        ),
        MemberIssue::IncomingMembersPending { members } => build_issue_text(
            format!("{} waiting to join", format_subject_list(members)),
            "They can't read any secret until an active member approves them.",
        ),
        MemberIssue::AwaitingApproval { member } => build_issue_text(
            "Ask an active member to approve you",
            format!("Push members/incoming/{member}.json and open a pull request."),
        ),
        MemberIssue::NotAMember => build_issue_text(
            "You are not a member of this workspace",
            "Ask to join it so an active member can approve you.",
        ),
        MemberIssue::DuplicateKid { kid, first, second } => build_issue_text(
            "Two member files carry the same key ID",
            format!(
                "{first} and {second} both carry {kid}. Remove the one that should not be there."
            ),
        ),
        MemberIssue::GithubVerificationFailed { member } => build_issue_text(
            format!("The GitHub binding of {member} does not match"),
            "The GitHub account does not hold the SSH key that signed this member's keys.",
        ),
        MemberIssue::NotApproved { members } => build_issue_text(
            format!("You haven't approved {}", format_member_keys(members)),
            "Your local trust store does not hold their keys yet.",
        ),
        MemberIssue::KeyExpiring {
            member,
            expires_at,
            days_remaining,
        } => build_issue_text(
            format!("The key of {member} expires in {days_remaining} days"),
            format!("It expires {expires_at}. {member} needs a new key before then."),
        ),
        MemberIssue::KeyExpired { member, expires_at } => build_issue_text(
            format!("The key of {member} has expired"),
            format!("It expired {expires_at}. {member} needs a new key."),
        ),
        MemberIssue::KeyExpiryUnknown { member, .. } => build_issue_text(
            format!("The key expiry of {member} can't be read"),
            "kapsaro treats a key whose expiry it can't read as unusable.",
        ),
    }
}

fn format_secret_text(issue: &SecretIssue, reader: Option<&str>) -> IssueText {
    match issue {
        SecretIssue::ArtifactsUninspectable => build_issue_text(
            "secrets/ can't be read",
            "The stores of this workspace were not checked.",
        ),
        SecretIssue::ActiveMembersUnreadable { .. } => build_issue_text(
            "The active members can't be read",
            "Signers and recipients of the stores were not checked.",
        ),
        SecretIssue::EntryUninspectable => build_issue_text(
            "An entry in secrets/ can't be inspected",
            "It was not checked.",
        ),
        SecretIssue::StoreDamaged { store, .. } => build_issue_text(
            format!("secrets/{store} is damaged or was changed outside kapsaro"),
            "kapsaro refuses to read it until it is restored.",
        ),
        SecretIssue::SignerNotActive { store, signer } => build_issue_text(
            format!(
                "secrets/{store} was signed by {}, who is not an active member",
                signer.member_handle
            ),
            "Confirm who signed it, then re-encrypt it.",
        ),
        SecretIssue::SignerHandleConflict {
            store,
            signer,
            active_member,
        } => build_issue_text(
            format!("secrets/{store} names its signer {signer}, but the key is {active_member}'s"),
            "The signer label does not match the active member files.",
        ),
        SecretIssue::MissingRecipients { store, members } => {
            format_missing_recipients_text(store, members, reader)
        }
        SecretIssue::StaleRecipients { store, recipients } => build_issue_text(
            format!("Removed members can still read secrets/{store}"),
            format!(
                "{} no longer active, but the store is still encrypted for them.",
                format_subject_list(&collect_handles(recipients))
            ),
        ),
        SecretIssue::RecipientsUninspectable { store } => build_issue_text(
            format!("The recipients of secrets/{store} can't be read"),
            "Who can decrypt it is unknown.",
        ),
        SecretIssue::RecipientHandleConflict {
            store,
            artifact_handle,
            active_handle,
            ..
        } => build_issue_text(
            format!("secrets/{store} labels the key of {active_handle} as {artifact_handle}"),
            "The recipient label does not match the active member files.",
        ),
        SecretIssue::DisclosureHistory { store, removed } => build_issue_text(
            format!("Removed members may know the values in secrets/{store}"),
            format!(
                "{removed} removed recipient(s) could read it. Replace the values they saw, \
                 then clear the history."
            ),
        ),
        SecretIssue::DisclosureHistoryUninspectable { store } => build_issue_text(
            format!("The disclosure history of secrets/{store} can't be read"),
            "Who may know its values is unknown.",
        ),
        SecretIssue::EnvKeyNotRecipient { stores } => build_issue_text(
            format!("This key can't read {}", format_stores(stores)),
            "The stores were not encrypted for this key.",
        ),
        SecretIssue::EnvKeyRejected { stores } => build_issue_text(
            format!("This key can't read {}", format_stores(stores)),
            "kapsaro refuses to read the stores: their signer or recipients break a trust rule.",
        ),
        SecretIssue::EnvKeyRefused { stores } => {
            let names: Vec<String> = stores.iter().map(|entry| entry.store.clone()).collect();
            build_issue_text(
                format!(
                    "Strict key checking keeps this key out of {}",
                    format_stores(&names)
                ),
                "The stores name keys this runner has not approved.",
            )
        }
    }
}

fn format_missing_recipients_text(
    store: &str,
    members: &[DoctorMemberKey],
    reader: Option<&str>,
) -> IssueText {
    let left_out = |handle: &str| members.iter().any(|member| member.member_handle == handle);
    match reader.filter(|reader| left_out(reader)) {
        Some(_) => build_issue_text(
            format!("You can't read secrets/{store} yet"),
            "It was encrypted before you became a member.",
        ),
        None => build_issue_text(
            format!("{} can't read secrets/{store}", format_member_keys(members)),
            "It was encrypted before they became members.",
        ),
    }
}

fn format_device_text(issue: &DeviceIssue) -> IssueText {
    match issue {
        DeviceIssue::LocalStateUnresolvable => build_issue_text(
            "The local state directory can't be resolved",
            "Keys and approvals on this device were not checked.",
        ),
        DeviceIssue::LocalStateUninspectable => build_issue_text(
            "The local state can't be inspected",
            "Keys and approvals on this device were not checked.",
        ),
        DeviceIssue::OwnerSettingUnreadable => build_issue_text(
            "The member handle setting can't be read",
            "kapsaro can't tell from the configuration which member you are.",
        ),
        DeviceIssue::ConfigInvalid { path } => build_issue_text(
            "config.toml can't be loaded",
            format!("Fix or remove {path}."),
        ),
        DeviceIssue::TrustStoreUnverifiable { fault, .. } => build_issue_text(
            "Your local trust store can't be verified",
            format_trust_store_fault(*fault),
        ),
        DeviceIssue::LocalStateExposed { path } => build_issue_text(
            format!("{} can be read by other users", path.display()),
            "Local state should be reachable by you alone.",
        ),
        DeviceIssue::PrivateKeyFileExposed { path } => build_issue_text(
            format!("{} can be read by other users", path.display()),
            "Whoever can read a private key holds it, whether or not it is the active key.",
        ),
        DeviceIssue::AncestorWritable { path } => build_issue_text(
            format!("{path} can be written by other users"),
            "Another user could replace your local state below it.",
        ),
        DeviceIssue::ForeignOwner { path } => build_issue_text(
            format!("{path} belongs to another user"),
            "Its owner can change its permissions at any time.",
        ),
        DeviceIssue::UnsafeEntry { path, reason } => build_issue_text(
            format!("kapsaro can't vouch for {path}"),
            format_unsafe_entry_reason(*reason),
        ),
        DeviceIssue::WriteResidue { path } => build_issue_text(
            format!("An interrupted write left {} behind", path.display()),
            "kapsaro never reads it. Check that no other kapsaro command is running before \
             you remove it.",
        ),
        DeviceIssue::StrictKeyCheckingInvalid => build_issue_text(
            "KAPSARO_STRICT_KEY_CHECKING holds an invalid value",
            "Set it to yes or no.",
        ),
    }
}

fn format_workspace_text(issue: &WorkspaceIssue) -> IssueText {
    match issue {
        WorkspaceIssue::IdentityUnknown => build_issue_text(
            "Two workspace selections can't be compared",
            "kapsaro can't tell whether they are the same directory.",
        ),
        WorkspaceIssue::SelectedWorkspaceMissing { path } => build_issue_text(
            "The selected workspace does not exist",
            match path {
                Some(path) => format!("{path} was not found."),
                None => "No path was selected.".to_string(),
            },
        ),
        WorkspaceIssue::Unresolvable => build_issue_text(
            "The workspace can't be resolved",
            "Its members and stores were not checked.",
        ),
        WorkspaceIssue::Incomplete { path } => build_issue_text(
            "The workspace is incomplete",
            format!("{path} lacks members/active, members/incoming or secrets/."),
        ),
        WorkspaceIssue::GlobalPermissionsExposed { path } => build_issue_text(
            format!("{} can be read by other users", path.display()),
            "The global workspace should be reachable by you alone.",
        ),
        WorkspaceIssue::GlobalAncestorWritable { path } => build_issue_text(
            format!("{path} can be written by other users"),
            "Another user could replace the global workspace below it.",
        ),
        WorkspaceIssue::GlobalForeignOwner { path } => build_issue_text(
            format!("{path} belongs to another user"),
            "Its owner can change its permissions at any time.",
        ),
        WorkspaceIssue::GlobalEntryUnsafe { path, reason } => build_issue_text(
            format!("kapsaro can't vouch for {path}"),
            format_unsafe_entry_reason(*reason),
        ),
    }
}

fn format_trust_store_fault(fault: TrustStoreFault) -> &'static str {
    match fault {
        TrustStoreFault::KeystoreMissing => "The keystore holding your key is gone.",
        TrustStoreFault::SignerKeyMissing => "The public key that signed it is gone.",
        TrustStoreFault::UnsafePath => "A path leading to it is unsafe.",
        TrustStoreFault::Invalid => "Its signature, format or owner does not verify.",
    }
}

fn format_unsafe_entry_reason(reason: UnsafeEntryReason) -> &'static str {
    match reason {
        UnsafeEntryReason::UnexpectedType => "It is of a type kapsaro never writes.",
        UnsafeEntryReason::Replaced => "It was replaced while it was being inspected.",
        UnsafeEntryReason::UndecodableName => "Its name can't be decoded.",
        UnsafeEntryReason::Unreadable => "Its metadata can't be read.",
    }
}

fn collect_handles(members: &[DoctorMemberKey]) -> Vec<String> {
    members
        .iter()
        .map(|member| member.member_handle.clone())
        .collect()
}

fn format_member_keys(members: &[DoctorMemberKey]) -> String {
    collect_handles(members).join(", ")
}

/// Names followed by the verb that agrees with them.
fn format_subject_list(names: &[String]) -> String {
    let verb = if names.len() == 1 { "is" } else { "are" };
    format!("{} {verb}", names.join(", "))
}

fn format_stores(stores: &[String]) -> String {
    let names: Vec<String> = stores
        .iter()
        .map(|store| format!("secrets/{store}"))
        .collect();
    names.join(", ")
}
