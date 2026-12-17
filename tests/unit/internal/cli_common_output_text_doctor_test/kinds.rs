// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use kapsaro_core::api::doctor::types::{
    DeviceIssue, DoctorIssueKind, DoctorMemberKey, KeyIssue, MemberIssue, OverallState,
    SecretIssue, TreeNesting, TrustStoreFault, UnsafeEntryReason, WorkspaceIssue,
};

use super::{issue, member_file, Parts, LOCAL_STATE, PROJECT, WORKSPACE};

fn alice() -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: "alice".into(),
        kid: "ALICEKID".into(),
    }
}

fn key_kinds() -> Vec<KeyIssue> {
    let keys = format!("{LOCAL_STATE}/keys");
    let private = format!("{keys}/alice/ALICEKID/private.json");
    vec![
        KeyIssue::NoKeystore { path: keys.clone() },
        KeyIssue::KeystoreUnusable { path: keys.clone() },
        KeyIssue::UnexpectedKeystoreEntries {
            path: keys.clone(),
            entries: vec!["notes.txt".into()],
        },
        KeyIssue::KeystoreMemberUninspectable {
            member: "alice".into(),
        },
        KeyIssue::OwnerUnresolvable,
        KeyIssue::EmptyKeystore { path: keys },
        KeyIssue::NoMemberKey {
            member: "alice".into(),
        },
        KeyIssue::NoActiveKey {
            member: "alice".into(),
        },
        KeyIssue::ActiveKeySettingUnreadable {
            member: "alice".into(),
        },
        KeyIssue::KeyPairUnloadable { path: private },
        KeyIssue::ActiveKeyExpiring {
            expires_at: "2027-01-10T09:00:00Z".into(),
            days_remaining: 12,
        },
        KeyIssue::ActiveKeyExpired {
            expires_at: "2026-01-10T09:00:00Z".into(),
        },
        KeyIssue::ActiveKeyExpiryUnknown,
        KeyIssue::EnvKeyUnloadable,
    ]
}

fn member_kinds() -> Vec<MemberIssue> {
    let file = ".kapsaro/members/active/alice.json".to_string();
    vec![
        MemberIssue::MembersUninspectable,
        MemberIssue::NoActiveMembers {
            path: format!("{WORKSPACE}/members/active"),
        },
        MemberIssue::ActiveMemberFileInvalid {
            member: "alice".into(),
            path: file.clone(),
        },
        MemberIssue::IncomingMemberFileInvalid {
            member: "bob".into(),
            path: file,
        },
        MemberIssue::IncomingMembersPending {
            members: vec!["bob".into(), "carol".into(), "dave".into()],
        },
        MemberIssue::AwaitingApproval {
            member: "bob".into(),
        },
        MemberIssue::NotAMember,
        MemberIssue::DuplicateKid {
            kid: "VPWS4KFZ316D13NTA4J440G96BZBD34W".into(),
            first: member_file("alice", ".kapsaro/members/active/alice.json"),
            second: member_file("bob", ".kapsaro/members/incoming/bob.json"),
        },
        MemberIssue::DuplicateKid {
            kid: "VPWS4KFZ316D13NTA4J440G96BZBD34W".into(),
            first: member_file("alice", ".kapsaro/members/active/alice.json"),
            second: member_file("alice", ".kapsaro/members/incoming/alice.json"),
        },
        MemberIssue::KeyExpiring {
            member: "bob".into(),
            expires_at: "2027-01-10T09:00:00Z".into(),
            days_remaining: 12,
        },
        MemberIssue::KeyExpired {
            member: "bob".into(),
            expires_at: "2026-01-10T09:00:00Z".into(),
        },
        MemberIssue::KeyExpiryUnknown {
            member: "bob".into(),
        },
        MemberIssue::GithubVerificationFailed {
            member: "bob".into(),
        },
        MemberIssue::NotApproved {
            members: vec![alice(), alice(), alice()],
        },
        MemberIssue::ApprovalRequired {
            members: vec![alice(), alice(), alice()],
            stores: vec!["default.kvenc".into(), "prod.kvenc".into()],
        },
        MemberIssue::ApprovalConflict {
            member: alice(),
            recorded: "mallory".into(),
        },
        MemberIssue::ReaderKeyUnreadable { key: alice() },
    ]
}

fn secret_kinds() -> Vec<SecretIssue> {
    let store = || "default.kvenc".to_string();
    vec![
        SecretIssue::ArtifactsUninspectable,
        SecretIssue::EntryUninspectable,
        SecretIssue::StoreDamaged {
            store: store(),
            path: format!("{WORKSPACE}/secrets/default.kvenc").into(),
        },
        SecretIssue::SignerNotActive {
            store: store(),
            signer: alice(),
        },
        SecretIssue::SignerHandleConflict {
            store: store(),
            signer: "alice".into(),
            active_member: "bob".into(),
        },
        SecretIssue::MissingRecipients {
            store: store(),
            members: vec![alice(), alice(), alice()],
        },
        SecretIssue::StaleRecipients {
            store: store(),
            recipients: vec![alice(), alice()],
        },
        SecretIssue::RecipientHandleConflict {
            store: store(),
            kid: "ALICEKID".into(),
            artifact_handle: "mallory".into(),
            active_handle: "alice".into(),
        },
        SecretIssue::DisclosureHistory {
            store: store(),
            removed: 2,
        },
        SecretIssue::ReaderNotRecipient {
            stores: vec![store()],
        },
        SecretIssue::ReaderNotRecipient {
            stores: vec![store(), "prod.kvenc".into()],
        },
        SecretIssue::EnvKeyNotRecipient {
            stores: vec![store(), "prod.kvenc".into(), "ci.kvenc".into()],
        },
        SecretIssue::WrapSuiteMismatch {
            store: store(),
            path: format!("{WORKSPACE}/secrets/default.kvenc").into(),
        },
    ]
}

fn device_kinds() -> Vec<DeviceIssue> {
    let config = format!("{LOCAL_STATE}/config.toml");
    vec![
        DeviceIssue::LocalStateUnresolvable,
        DeviceIssue::ConfigInvalid {
            path: config.clone(),
        },
        DeviceIssue::TrustStoreUnverifiable {
            path: format!("{LOCAL_STATE}/trust/alice.json"),
            fault: TrustStoreFault::SignerKeyMissing,
        },
        DeviceIssue::LocalStateWritable {
            path: format!("{LOCAL_STATE}/trust").into(),
        },
        DeviceIssue::LocalStateExposed {
            path: config.clone().into(),
        },
        DeviceIssue::PrivateKeyFileExposed {
            path: format!("{LOCAL_STATE}/keys/alice/{}/private.json", "K".repeat(32)).into(),
        },
        DeviceIssue::AncestorWritable {
            path: "/home/alice/.config".into(),
        },
        DeviceIssue::ForeignOwner {
            path: config.clone().into(),
        },
        DeviceIssue::UnsafeEntry {
            path: format!("{LOCAL_STATE}/keys").into(),
            reason: UnsafeEntryReason::UnexpectedType,
        },
        DeviceIssue::UnsafeEntry {
            path: config.clone().into(),
            reason: UnsafeEntryReason::Replaced,
        },
        DeviceIssue::UnsafeEntry {
            path: config.clone().into(),
            reason: UnsafeEntryReason::UndecodableName,
        },
        DeviceIssue::UnsafeEntry {
            path: config.into(),
            reason: UnsafeEntryReason::Unreadable,
        },
        DeviceIssue::WriteResidue {
            path: format!("{LOCAL_STATE}/keys/.tmp-1").into(),
        },
        DeviceIssue::StrictKeyCheckingInvalid,
    ]
}

fn workspace_kinds() -> Vec<WorkspaceIssue> {
    let global = std::path::PathBuf::from("/home/alice/.kapsaro/secrets");
    vec![
        WorkspaceIssue::IdentityUnknown,
        WorkspaceIssue::SelectedWorkspaceMissing {
            path: Some("/home/alice/src/other".into()),
        },
        WorkspaceIssue::Unresolvable,
        WorkspaceIssue::Incomplete {
            path: WORKSPACE.into(),
        },
        WorkspaceIssue::GlobalWritable {
            path: global.clone(),
        },
        WorkspaceIssue::GlobalPermissionsExposed {
            path: global.clone(),
        },
        WorkspaceIssue::GlobalForeignOwner {
            path: global.clone(),
        },
        WorkspaceIssue::GlobalEntryUnsafe {
            path: global,
            reason: UnsafeEntryReason::Replaced,
        },
        WorkspaceIssue::GlobalNested {
            path: "/home/alice/.kapsaro".into(),
            local_state: "/home/alice/.kapsaro/state".into(),
            nesting: TreeNesting::LocalStateInGlobal,
        },
        WorkspaceIssue::GlobalNested {
            path: "/home/alice/.kapsaro".into(),
            local_state: "/home/alice".into(),
            nesting: TreeNesting::GlobalInLocalState,
        },
    ]
}

fn all_kinds() -> Vec<(DoctorIssueKind, Option<usize>)> {
    let local = |kind: DoctorIssueKind| (kind, None);
    let project = |kind: DoctorIssueKind| (kind, Some(PROJECT));
    (key_kinds().into_iter().map(|kind| local(kind.into())))
        .chain(member_kinds().into_iter().map(|kind| project(kind.into())))
        .chain(secret_kinds().into_iter().map(|kind| project(kind.into())))
        .chain(device_kinds().into_iter().map(|kind| local(kind.into())))
        .chain(
            workspace_kinds()
                .into_iter()
                .map(|kind| project(kind.into())),
        )
        .collect()
}

/// Every issue kind is worded to fit an 80-column terminal with ordinary
/// names and paths, and none is left without a title.
#[test]
fn test_doctor_text_words_every_issue_kind_within_80_columns() {
    for (kind, workspace) in all_kinds() {
        let mut parts = Parts::alice();
        parts.issues = vec![issue(1, kind.clone(), workspace)];
        parts.state = OverallState::NotReady;

        let output = parts.format_plain();

        let title = output
            .lines()
            .find(|line| line.starts_with("  1  "))
            .unwrap_or_else(|| panic!("{kind:?} has no title:\n{output}"));
        assert!(title.len() > "  1  ".len(), "{kind:?}");
        for line in output.lines() {
            assert!(line.chars().count() <= 80, "{kind:?} is too wide:\n{line}");
        }
    }
}
