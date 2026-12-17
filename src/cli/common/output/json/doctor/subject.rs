// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The members, stores and paths each doctor issue, note and check is about.
//! A member named only by handle gets its kid from the workspace's member lists when they have it.

use std::borrow::Cow;
use std::path::Path;

use serde::Serialize;

use kapsaro_core::api::doctor::types::{
    DeviceIssue, DoctorIssueKind, DoctorKeySummary, DoctorMemberKey, DoctorNoteKind, DoctorReport,
    DoctorSubject, KeyIssue, MemberIssue, MemberRoster, SecretIssue, WorkspaceIssue,
};

/// One thing an issue or a note is about.
#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum SubjectOutput<'a> {
    Member {
        member_handle: &'a str,
        kid: Option<&'a str>,
    },
    Store {
        store: &'a str,
    },
    Path {
        path: Cow<'a, str>,
    },
    Environment {
        environment: &'a str,
    },
}

/// What a handle is looked up in to find its kid.
pub(super) struct SubjectContext<'a> {
    reader: &'a DoctorKeySummary,
    roster: Option<&'a MemberRoster>,
}

impl<'a> SubjectContext<'a> {
    pub(super) fn new(report: &'a DoctorReport, workspace: Option<usize>) -> Self {
        let roster = (report.workspaces().iter())
            .find(|summary| Some(summary.workspace) == workspace)
            .map(|summary| &summary.members);
        Self {
            reader: report.key(),
            roster,
        }
    }

    fn build_member_subject(&self, member_handle: &'a str) -> SubjectOutput<'a> {
        let listed = (self.roster.iter())
            .flat_map(|roster| roster.active.iter().chain(&roster.incoming))
            .find(|member| member.key.member_handle == member_handle)
            .map(|member| member.key.kid.as_str());
        let own = (self.reader.member_handle.as_deref() == Some(member_handle))
            .then_some(self.reader.kid.as_deref())
            .flatten();
        SubjectOutput::Member {
            member_handle,
            kid: listed.or(own),
        }
    }

    fn build_reader_subjects(&self) -> Vec<SubjectOutput<'a>> {
        let handle = self.reader.member_handle.as_deref();
        handle
            .map(|handle| self.build_member_subject(handle))
            .into_iter()
            .collect()
    }
}

fn build_member_key_subject(member: &DoctorMemberKey) -> SubjectOutput<'_> {
    SubjectOutput::Member {
        member_handle: &member.member_handle,
        kid: Some(&member.kid),
    }
}

fn build_store_subject(name: &str) -> SubjectOutput<'_> {
    SubjectOutput::Store { store: name }
}

fn build_path_subject(path: &str) -> SubjectOutput<'_> {
    SubjectOutput::Path {
        path: Cow::Borrowed(path),
    }
}

fn build_path_buf_subject(path: &Path) -> SubjectOutput<'_> {
    SubjectOutput::Path {
        path: path.to_string_lossy(),
    }
}

/// What one check looked at; a check that covers a scope as a whole names
/// no single member, store, path or variable.
pub(super) fn build_check_subject<'a>(
    subject: &'a DoctorSubject,
    context: &SubjectContext<'a>,
) -> Option<SubjectOutput<'a>> {
    match subject {
        DoctorSubject::Member(member) => Some(context.build_member_subject(member)),
        DoctorSubject::Artifact(name) => Some(build_store_subject(name)),
        DoctorSubject::Path(entry) => Some(build_path_subject(entry)),
        DoctorSubject::Environment(name) => Some(SubjectOutput::Environment { environment: name }),
        DoctorSubject::General(_) => None,
    }
}

pub(super) fn build_issue_subjects<'a>(
    kind: &'a DoctorIssueKind,
    context: &SubjectContext<'a>,
) -> Vec<SubjectOutput<'a>> {
    match kind {
        DoctorIssueKind::Key(issue) => build_key_subjects(issue, context),
        DoctorIssueKind::Members(issue) => build_member_subjects(issue, context),
        DoctorIssueKind::Secrets(issue) => build_secret_subjects(issue, context),
        DoctorIssueKind::Device(issue) => build_device_subjects(issue),
        DoctorIssueKind::Workspace(issue) => build_workspace_subjects(issue),
    }
}

pub(super) fn build_note_subjects<'a>(
    kind: &'a DoctorNoteKind,
    context: &SubjectContext<'a>,
) -> Vec<SubjectOutput<'a>> {
    match kind {
        DoctorNoteKind::GithubUnbound { members } => members
            .iter()
            .map(|member| context.build_member_subject(member))
            .collect(),
        DoctorNoteKind::GitlessWorkspace { path: entry }
        | DoctorNoteKind::AncestorOwner { path: entry, .. } => vec![build_path_subject(entry)],
        DoctorNoteKind::StrictKeyCheckingOff | DoctorNoteKind::CiTrustUnproven => Vec::new(),
    }
}

fn build_key_subjects<'a>(
    issue: &'a KeyIssue,
    context: &SubjectContext<'a>,
) -> Vec<SubjectOutput<'a>> {
    match issue {
        KeyIssue::NoKeystore { path: entry }
        | KeyIssue::KeystoreUnusable { path: entry }
        | KeyIssue::UnexpectedKeystoreEntries { path: entry, .. }
        | KeyIssue::EmptyKeystore { path: entry }
        | KeyIssue::KeyPairUnloadable { path: entry } => vec![build_path_subject(entry)],
        KeyIssue::KeystoreMemberUninspectable { member }
        | KeyIssue::NoMemberKey { member }
        | KeyIssue::NoActiveKey { member }
        | KeyIssue::ActiveKeySettingUnreadable { member } => {
            vec![context.build_member_subject(member)]
        }
        KeyIssue::ActiveKeyExpiring { .. }
        | KeyIssue::ActiveKeyExpired { .. }
        | KeyIssue::ActiveKeyExpiryUnknown => context.build_reader_subjects(),
        KeyIssue::OwnerUnresolvable | KeyIssue::EnvKeyUnloadable => Vec::new(),
    }
}

fn build_member_subjects<'a>(
    issue: &'a MemberIssue,
    context: &SubjectContext<'a>,
) -> Vec<SubjectOutput<'a>> {
    match issue {
        MemberIssue::MembersUninspectable => Vec::new(),
        MemberIssue::NoActiveMembers { path: entry } => vec![build_path_subject(entry)],
        MemberIssue::ActiveMemberFileInvalid {
            member,
            path: entry,
        }
        | MemberIssue::IncomingMemberFileInvalid {
            member,
            path: entry,
        } => vec![
            context.build_member_subject(member),
            build_path_subject(entry),
        ],
        MemberIssue::IncomingMembersPending { members } => members
            .iter()
            .map(|member| context.build_member_subject(member))
            .collect(),
        MemberIssue::AwaitingApproval { member }
        | MemberIssue::KeyExpiring { member, .. }
        | MemberIssue::KeyExpired { member, .. }
        | MemberIssue::KeyExpiryUnknown { member }
        | MemberIssue::GithubVerificationFailed { member } => {
            vec![context.build_member_subject(member)]
        }
        MemberIssue::NotAMember => context.build_reader_subjects(),
        MemberIssue::DuplicateKid { first, second, .. } => {
            vec![
                build_path_subject(&first.path),
                build_path_subject(&second.path),
            ]
        }
        MemberIssue::NotApproved { members } => {
            members.iter().map(build_member_key_subject).collect()
        }
        MemberIssue::ApprovalRequired { members, stores } => (members.iter())
            .map(build_member_key_subject)
            .chain(stores.iter().map(|name| build_store_subject(name)))
            .collect(),
        MemberIssue::ApprovalConflict { member, .. } => vec![build_member_key_subject(member)],
        MemberIssue::ReaderKeyUnreadable { key } => vec![build_member_key_subject(key)],
    }
}

fn build_secret_subjects<'a>(
    issue: &'a SecretIssue,
    context: &SubjectContext<'a>,
) -> Vec<SubjectOutput<'a>> {
    match issue {
        SecretIssue::ArtifactsUninspectable | SecretIssue::EntryUninspectable => Vec::new(),
        SecretIssue::StoreDamaged { store: name, .. }
        | SecretIssue::WrapSuiteMismatch { store: name, .. }
        | SecretIssue::DisclosureHistory { store: name, .. } => vec![build_store_subject(name)],
        SecretIssue::SignerNotActive {
            store: name,
            signer,
        } => vec![build_store_subject(name), build_member_key_subject(signer)],
        SecretIssue::SignerHandleConflict {
            store: name,
            signer,
            active_member,
        } => vec![
            build_store_subject(name),
            context.build_member_subject(signer),
            context.build_member_subject(active_member),
        ],
        SecretIssue::MissingRecipients {
            store: name,
            members,
        }
        | SecretIssue::StaleRecipients {
            store: name,
            recipients: members,
        } => std::iter::once(build_store_subject(name))
            .chain(members.iter().map(build_member_key_subject))
            .collect(),
        SecretIssue::RecipientHandleConflict {
            store: name,
            kid,
            active_handle,
            ..
        } => vec![
            build_store_subject(name),
            SubjectOutput::Member {
                member_handle: active_handle,
                kid: Some(kid),
            },
        ],
        SecretIssue::ReaderNotRecipient { stores } | SecretIssue::EnvKeyNotRecipient { stores } => {
            stores
                .iter()
                .map(|name| build_store_subject(name))
                .collect()
        }
    }
}

fn build_device_subjects(issue: &DeviceIssue) -> Vec<SubjectOutput<'_>> {
    match issue {
        DeviceIssue::LocalStateUnresolvable | DeviceIssue::StrictKeyCheckingInvalid => Vec::new(),
        DeviceIssue::ConfigInvalid { path: entry }
        | DeviceIssue::TrustStoreUnverifiable { path: entry, .. } => {
            vec![build_path_subject(entry)]
        }
        DeviceIssue::LocalStateWritable { path }
        | DeviceIssue::LocalStateExposed { path }
        | DeviceIssue::PrivateKeyFileExposed { path }
        | DeviceIssue::AncestorWritable { path }
        | DeviceIssue::ForeignOwner { path }
        | DeviceIssue::UnsafeEntry { path, .. }
        | DeviceIssue::WriteResidue { path } => vec![build_path_buf_subject(path)],
    }
}

fn build_workspace_subjects(issue: &WorkspaceIssue) -> Vec<SubjectOutput<'_>> {
    match issue {
        WorkspaceIssue::IdentityUnknown | WorkspaceIssue::Unresolvable => Vec::new(),
        WorkspaceIssue::SelectedWorkspaceMissing { path: entry } => entry
            .iter()
            .map(|entry| build_path_subject(entry))
            .collect(),
        WorkspaceIssue::Incomplete { path: entry } => vec![build_path_subject(entry)],
        WorkspaceIssue::GlobalWritable { path }
        | WorkspaceIssue::GlobalPermissionsExposed { path }
        | WorkspaceIssue::GlobalForeignOwner { path }
        | WorkspaceIssue::GlobalEntryUnsafe { path, .. } => vec![build_path_buf_subject(path)],
        WorkspaceIssue::GlobalNested {
            path, local_state, ..
        } => vec![
            build_path_buf_subject(path),
            build_path_buf_subject(local_state),
        ],
    }
}
