// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The actions each issue kind offers, chosen by what the reader can do.
//! A command is offered to the reader only when running it resolves the issue.

use super::action::{build_argv, ActionList, Argv, CommandOptions};
use super::finding::{
    DeviceIssue, DoctorIssueKind, KeyIssue, MemberIssue, SecretIssue, WorkspaceIssue,
};
use super::reader::{ReaderRole, StoreFacts, StoreReach, WorkspaceView};
use super::summary::DoctorKeySummary;

/// Takes group and other access away from the path that follows.
///
/// `--` comes before the mode because BSD chmod stops reading options at the
/// mode and would take a later `--` for a file name.
const RESTRICT_TO_OWNER: [&str; 3] = ["chmod", "--", "go-rwx"];

const ALLOW_NON_MEMBER: &str = "--allow-non-member";

/// What the actions of one issue depend on.
pub(super) struct RemedyContext<'a> {
    pub(super) reader: &'a DoctorKeySummary,
    /// Whether the reader's key loaded; commands that sign need it.
    pub(super) key_usable: bool,
    /// The workspace the issue is about, when it is about one the reader can see.
    pub(super) workspace: Option<&'a WorkspaceView>,
    /// The command that gives the reader a key here, if any does.
    pub(super) registration: Option<&'static str>,
    /// The options every offered kapsaro command repeats.
    pub(super) options: &'a CommandOptions,
}

pub(super) fn derive_actions(kind: &DoctorIssueKind, context: &RemedyContext<'_>) -> ActionList {
    let mut list = ActionList::default();
    match kind {
        DoctorIssueKind::Key(issue) => derive_key_actions(issue, context, &mut list),
        DoctorIssueKind::Members(issue) => derive_member_actions(issue, context, &mut list),
        DoctorIssueKind::Secrets(issue) => derive_secret_actions(issue, context, &mut list),
        DoctorIssueKind::Device(issue) => derive_device_actions(issue, context.options, &mut list),
        DoctorIssueKind::Workspace(issue) => {
            derive_workspace_actions(issue, context.options, &mut list)
        }
    }
    list
}

fn derive_key_actions(issue: &KeyIssue, context: &RemedyContext<'_>, list: &mut ActionList) {
    match issue {
        KeyIssue::NoKeystore { .. }
        | KeyIssue::EmptyKeystore { .. }
        | KeyIssue::NoMemberKey { .. } => {
            if let Some(command) = context.registration {
                let options = context.options.for_selected_workspace();
                list.run(build_kapsaro(&[command], options));
            }
        }
        KeyIssue::NoActiveKey { .. } => {
            let options = context.options.for_local_state();
            list.run(build_kapsaro(&["key", "activate"], options));
        }
        _ => {}
    }
}

fn derive_member_actions(issue: &MemberIssue, context: &RemedyContext<'_>, list: &mut ActionList) {
    let Some(workspace) = context.workspace else {
        return;
    };
    match issue {
        MemberIssue::IncomingMembersPending { members } => {
            derive_incoming_actions(members, context, workspace, list);
        }
        MemberIssue::AwaitingApproval { .. } => {
            ask_rewrap(context, workspace, None, &[], list);
            let own = context.reader.kid.as_deref();
            let roster_entry = own.and_then(|kid| workspace.roster.find_incoming(kid));
            if let Some(value) = roster_entry.and_then(|member| member.ssh_fingerprint()) {
                list.share(value);
            }
        }
        MemberIssue::NotAMember if context.key_usable => {
            list.run(build_scoped_kapsaro(context, workspace, &["join"]));
        }
        // A runner reading with the environment key cannot run commands
        // that record approvals.
        MemberIssue::NotApproved { .. }
            if context.key_usable && workspace.role != ReaderRole::Ci =>
        {
            let words = ["member", "verify", "--approve"];
            list.run(build_scoped_kapsaro(context, workspace, &words));
        }
        _ => {}
    }
}

/// An active member who can re-encrypt every store accepts the newcomers
/// after comparing their fingerprints; anybody else asks such a member.
fn derive_incoming_actions(
    members: &[String],
    context: &RemedyContext<'_>,
    workspace: &WorkspaceView,
    list: &mut ActionList,
) {
    if workspace.stores.iter().any(is_refused) {
        return;
    }
    let reads_all = (workspace.stores.iter()).all(reads_once_unblocked);
    if workspace.role == ReaderRole::Active && reads_all {
        if !context.key_usable {
            return;
        }
        let pending = members
            .iter()
            .filter_map(|member| workspace.roster.find_incoming_by_handle(member));
        for value in pending.filter_map(|member| member.ssh_fingerprint()) {
            list.verify(value);
        }
        list.run(build_scoped_kapsaro(context, workspace, &["rewrap"]));
        return;
    }
    ask_rewrap(context, workspace, None, &[], list);
}

fn derive_secret_actions(issue: &SecretIssue, context: &RemedyContext<'_>, list: &mut ActionList) {
    if let SecretIssue::StoreDamaged { path, .. } | SecretIssue::WrapSuiteMismatch { path, .. } =
        issue
    {
        let words = ["git", "log", "--oneline", "--"];
        list.find(context.options.build_path_command(&words, path));
        return;
    }
    let Some(workspace) = context.workspace else {
        return;
    };
    match issue {
        SecretIssue::MissingRecipients { store, .. }
        | SecretIssue::StaleRecipients { store, .. } => {
            derive_rewrap_actions(store, &[], context, workspace, list);
        }
        SecretIssue::SignerNotActive { store, .. } => {
            derive_rewrap_actions(store, &[ALLOW_NON_MEMBER], context, workspace, list);
        }
        SecretIssue::DisclosureHistory { store, .. } => {
            let flag = "--clear-disclosure-history";
            derive_rewrap_actions(store, &[flag], context, workspace, list);
        }
        SecretIssue::ReaderNotRecipient { stores } => {
            for store in stores {
                ask_rewrap(context, workspace, workspace.find_store(store), &[], list);
            }
        }
        SecretIssue::EnvKeyNotRecipient { stores } => {
            derive_env_key_actions(stores, context, workspace, list);
        }
        _ => {}
    }
}

/// Re-encrypting a store needs a key that can open it: a reader who can runs
/// it, and a reader who cannot asks a member who can.
fn derive_rewrap_actions(
    store: &str,
    flags: &[&str],
    context: &RemedyContext<'_>,
    workspace: &WorkspaceView,
    list: &mut ActionList,
) {
    let facts = workspace.find_store(store);
    // Nobody re-encrypts a store a read refuses, whoever is asked.
    if facts.is_some_and(is_refused) {
        return;
    }
    // A store a non-member signed is rewrapped only with --allow-non-member,
    // which its signer issue offers; any other rewrap of it fails until then.
    let signer_left = facts.is_some_and(|facts| !signed_by_active_member(workspace, facts));
    if signer_left && !flags.contains(&ALLOW_NON_MEMBER) {
        return;
    }
    let readable = facts.is_some_and(reads_once_unblocked);
    if workspace.role == ReaderRole::Active && readable {
        if context.key_usable {
            let words = [&["rewrap"], flags].concat();
            list.run(build_scoped_kapsaro(context, workspace, &words));
        }
        return;
    }
    ask_rewrap(context, workspace, facts, flags, list);
}

/// A store the environment key is not a recipient of is fixed by a member
/// re-encrypting it, once the key is a member's key at all. A store strict key
/// checking refuses is not fixed by re-encrypting, so it offers nothing here.
fn derive_env_key_actions(
    stores: &[String],
    context: &RemedyContext<'_>,
    workspace: &WorkspaceView,
    list: &mut ActionList,
) {
    let roster = &workspace.roster;
    let Some(kid) = context.reader.kid.as_deref() else {
        return;
    };
    if roster
        .find_active(kid)
        .or(roster.find_incoming(kid))
        .is_none()
    {
        return;
    }
    for store in stores {
        ask_rewrap(context, workspace, workspace.find_store(store), &[], list);
    }
}

fn ask_rewrap(
    context: &RemedyContext<'_>,
    workspace: &WorkspaceView,
    store: Option<&StoreFacts>,
    flags: &[&str],
    list: &mut ActionList,
) {
    let reader = context.reader.member_handle.as_deref();
    if let Some(member) = workspace.select_rewrap_member(reader, store) {
        let words = [&["rewrap"], flags].concat();
        list.ask(&member, build_asked_kapsaro(workspace, &words));
    }
}

fn signed_by_active_member(workspace: &WorkspaceView, store: &StoreFacts) -> bool {
    workspace.roster.find_active(&store.signer.kid).is_some()
}

fn is_refused(store: &StoreFacts) -> bool {
    store.reach == StoreReach::Refused
}

/// Whether the reader reads the store, or will once the issues that kept
/// store.reader from judging it are fixed: a store a key of theirs opens,
/// such as one whose signer only the rewrap that accepts it lets a read past.
fn reads_once_unblocked(store: &StoreFacts) -> bool {
    match store.reach {
        StoreReach::Readable => true,
        StoreReach::Unreadable | StoreReach::Refused => false,
        StoreReach::Unjudged => store.opened_by_reader,
    }
}

fn derive_device_actions(issue: &DeviceIssue, options: &CommandOptions, list: &mut ActionList) {
    match issue {
        DeviceIssue::LocalStateExposed { path }
        | DeviceIssue::LocalStateWritable { path }
        | DeviceIssue::PrivateKeyFileExposed { path } => {
            list.run(options.build_path_command(&RESTRICT_TO_OWNER, path));
        }
        DeviceIssue::WriteResidue { path } => {
            list.run(options.build_path_command(&["rm", "-r", "--"], path));
        }
        _ => {}
    }
}

fn derive_workspace_actions(
    issue: &WorkspaceIssue,
    options: &CommandOptions,
    list: &mut ActionList,
) {
    if let WorkspaceIssue::GlobalPermissionsExposed { path }
    | WorkspaceIssue::GlobalWritable { path } = issue
    {
        list.run(options.build_path_command(&RESTRICT_TO_OWNER, path));
    }
}

fn build_kapsaro(words: &[&str], options: Argv) -> Argv {
    let mut argv = vec!["kapsaro".to_string()];
    argv.extend(words.iter().map(ToString::to_string));
    argv.extend(options?);
    build_argv(argv)
}

/// A command the reader runs against the workspace the issue is about.
fn build_scoped_kapsaro(
    context: &RemedyContext<'_>,
    workspace: &WorkspaceView,
    words: &[&str],
) -> Argv {
    build_kapsaro(words, context.options.for_workspace(workspace.global))
}

/// A command another member runs from their own checkout and local state,
/// where only whether the workspace is the global one carries over.
fn build_asked_kapsaro(workspace: &WorkspaceView, words: &[&str]) -> Argv {
    let scope = if workspace.global {
        vec!["--global".to_string()]
    } else {
        Vec::new()
    };
    build_kapsaro(words, Ok(scope))
}
