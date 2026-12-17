// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Short English wording for doctor issues and notes in the JSON report.
//! The text is for people reading the report; consumers that act on it key on the code instead.

use kapsaro_core::api::doctor::types::{
    DeviceIssue, DoctorIssueKind, DoctorMemberKey, DoctorNoteKind, KeyIssue, MemberIssue,
    SecretIssue, TreeNesting, TrustStoreFault, UnsafeEntryReason, WorkspaceIssue,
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

pub(super) fn format_issue_text(kind: &DoctorIssueKind) -> IssueText {
    match kind {
        DoctorIssueKind::Key(issue) => format_key_text(issue),
        DoctorIssueKind::Members(issue) => format_member_text(issue),
        DoctorIssueKind::Secrets(issue) => format_secret_text(issue),
        DoctorIssueKind::Device(issue) => format_device_text(issue),
        DoctorIssueKind::Workspace(issue) => format_workspace_text(issue),
    }
}

pub(super) fn format_note_message(kind: &DoctorNoteKind) -> String {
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
        DoctorNoteKind::StrictKeyCheckingOff => {
            "KAPSARO_STRICT_KEY_CHECKING=no lets reads skip approving keys first.".to_string()
        }
        DoctorNoteKind::CiTrustUnproven => "doctor cannot prove that this runner, ref and \
            workflow are trusted. Check them before the job reads secrets."
            .to_string(),
    }
}

fn format_key_text(issue: &KeyIssue) -> IssueText {
    match issue {
        KeyIssue::NoKeystore { path } | KeyIssue::EmptyKeystore { path } => build_issue_text(
            "You have no key on this device",
            format!("{path} holds no member key, so no secret can be read or written."),
        ),
        KeyIssue::KeystoreUnusable { path } => build_issue_text(
            "Your keystore can't be opened",
            format!("{path} can't be read, so no secret can be read or written."),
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
        KeyIssue::KeyPairUnloadable { path } => build_issue_text(
            "Your key can't be loaded",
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
            format!(
                "It expired {expires_at}. kapsaro refuses to use an expired key unless you \
                 allow it explicitly."
            ),
        ),
        KeyIssue::ActiveKeyExpiryUnknown => build_issue_text(
            "Your key's expiry date can't be read",
            "kapsaro refuses to use a key whose expiry it can't read.",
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
                "{} and {} both carry {kid}. Remove the one that should not be there.",
                first.path, second.path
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
        MemberIssue::ApprovalConflict { member, recorded } => build_issue_text(
            format!(
                "Your local trust store records the key of {} as {recorded}",
                format_member_keys(std::slice::from_ref(member))
            ),
            "Reads refuse the stores that use this key until the record and members/active agree.",
        ),
        MemberIssue::ReaderKeyUnreadable { key } => build_issue_text(
            "A key in your keystore can't be read",
            format!(
                "Your keystore holds the key {} of {} but can't read it, so reads of the stores naming it fail until the key files are repaired.",
                key.kid, key.member_handle
            ),
        ),
        MemberIssue::ApprovalRequired { members, .. } => build_issue_text(
            format!(
                "This runner hasn't approved {}",
                format_member_keys(members)
            ),
            "With strict key checking, reads stop at keys the runner hasn't approved.",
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
        MemberIssue::KeyExpiryUnknown { member } => build_issue_text(
            format!("The key expiry of {member} can't be read"),
            "kapsaro treats a key whose expiry it can't read as unusable.",
        ),
    }
}

fn format_secret_text(issue: &SecretIssue) -> IssueText {
    match issue {
        SecretIssue::ArtifactsUninspectable => build_issue_text(
            "secrets/ can't be read",
            "The stores of this workspace were not checked.",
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
        SecretIssue::MissingRecipients { store, members } => build_issue_text(
            format!("{} can't read secrets/{store}", format_member_keys(members)),
            "It was encrypted before they became members.",
        ),
        SecretIssue::StaleRecipients { store, recipients } => build_issue_text(
            format!("Removed members can still read secrets/{store}"),
            format!(
                "{} no longer active, but the store is still encrypted for them.",
                format_subject_list(&collect_handles(recipients))
            ),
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
        SecretIssue::ReaderNotRecipient { stores } => build_issue_text(
            format!("You can't read {} yet", format_stores(stores)),
            "The stores were encrypted before you became a member.",
        ),
        SecretIssue::EnvKeyNotRecipient { stores } => build_issue_text(
            format!("This key can't read {}", format_stores(stores)),
            "The stores were not encrypted for this key.",
        ),
        SecretIssue::WrapSuiteMismatch { store, .. } => build_issue_text(
            format!("secrets/{store} wraps a recipient's key with a suite the key does not use"),
            "Reads refuse the store until a trusted version is restored.",
        ),
    }
}

fn format_device_text(issue: &DeviceIssue) -> IssueText {
    match issue {
        DeviceIssue::LocalStateUnresolvable => build_issue_text(
            "The local state directory can't be resolved",
            "Keys and approvals on this device were not checked.",
        ),
        DeviceIssue::ConfigInvalid { path } => build_issue_text(
            "config.toml can't be read",
            format!("kapsaro reads its settings from {path} before anything else."),
        ),
        DeviceIssue::TrustStoreUnverifiable { fault, .. } => build_issue_text(
            "Your local trust store can't be verified",
            format_trust_store_fault(*fault),
        ),
        DeviceIssue::LocalStateWritable { path } => build_issue_text(
            format!("{} can be changed by other users", path.display()),
            "Others could forge approvals or settings through it.",
        ),
        DeviceIssue::LocalStateExposed { path } => build_issue_text(
            format!("{} can be read by other users", path.display()),
            "Local state should be reachable by you alone.",
        ),
        DeviceIssue::PrivateKeyFileExposed { path } => build_issue_text(
            format!("{} is open to other users", path.display()),
            "kapsaro refuses to use a private key others can read or write.",
        ),
        DeviceIssue::AncestorWritable { path } => build_issue_text(
            format!("{} can be written by other users", path.display()),
            "Another user could replace your local state below it.",
        ),
        DeviceIssue::ForeignOwner { path } => build_issue_text(
            format!("{} belongs to another user", path.display()),
            "Its owner can change its permissions at any time.",
        ),
        DeviceIssue::UnsafeEntry { path, reason } => build_issue_text(
            format!("kapsaro can't vouch for {}", path.display()),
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
        WorkspaceIssue::GlobalWritable { path } => build_issue_text(
            format!("{} can be changed by other users", path.display()),
            "Others could replace members or secrets through it.",
        ),
        WorkspaceIssue::GlobalPermissionsExposed { path } => build_issue_text(
            format!("{} can be read by other users", path.display()),
            "The global workspace should be reachable by you alone.",
        ),
        WorkspaceIssue::GlobalForeignOwner { path } => build_issue_text(
            format!("{} belongs to another user", path.display()),
            "Its owner can change its permissions at any time.",
        ),
        WorkspaceIssue::GlobalEntryUnsafe { path, reason } => build_issue_text(
            format!("kapsaro can't vouch for {}", path.display()),
            format_unsafe_entry_reason(*reason),
        ),
        WorkspaceIssue::GlobalNested {
            path,
            local_state,
            nesting: TreeNesting::LocalStateInGlobal,
        } => build_issue_text(
            "The local state lies inside the global workspace",
            format!(
                "{} lies inside {}. Sharing or backing up the global workspace would carry \
                 the private keys and approvals in the local state.",
                local_state.display(),
                path.display()
            ),
        ),
        WorkspaceIssue::GlobalNested {
            path,
            local_state,
            nesting: TreeNesting::GlobalInLocalState,
        } => build_issue_text(
            "The global workspace lies inside the local state",
            format!(
                "{} lies inside {}. Keep the global workspace outside the local state.",
                path.display(),
                local_state.display()
            ),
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
