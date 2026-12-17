// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Wording of the issues with the local state on this device and with the workspace layout.
//! Local state entries are named from the local state root, the way the reader set it up.

use std::path::Path;

use kapsaro_core::api::doctor::types::{
    DeviceIssue, TreeNesting, TrustStoreFault, UnsafeEntryReason, WorkspaceIssue,
};

use super::{FixedWording, IssueWording, WordingContext};

const LOCAL_STATE_MISSING: FixedWording =
    FixedWording::new("Your local state can't be found").phrase("local state can't be found");
const STRICT_CHECKING_INVALID: FixedWording =
    FixedWording::new("KAPSARO_STRICT_KEY_CHECKING has an invalid value")
        .explain("Set it to yes or no.")
        .phrase("KAPSARO_STRICT_KEY_CHECKING is invalid");
const IDENTITY_UNKNOWN: FixedWording =
    FixedWording::new("Two workspace selections can't be compared")
        .explain("kapsaro can't tell whether they are one directory.")
        .phrase("can't be compared");
const WORKSPACE_UNRESOLVABLE: FixedWording =
    FixedWording::new("The workspace can't be resolved").phrase("can't be resolved");
const WORKSPACE_INCOMPLETE: FixedWording = FixedWording::new("The workspace is incomplete")
    .explain("members/active, members/incoming or secrets/ is missing.")
    .phrase("incomplete");
/// The file is named by the chmod offered with it; a key directory path in
/// the title would not fit an 80-column terminal.
const PRIVATE_KEY_FILE_EXPOSED: FixedWording =
    FixedWording::new("Your private key is open to other users")
        .explain("kapsaro refuses to use a private key others can read or write.")
        .phrase("a private key is open to others");
const RESIDUE_PRECONDITION: &str =
    "Check that no other kapsaro command is running before you remove it.";
const LOCAL_STATE: &str = "its local state";
const GLOBAL_WORKSPACE: &str = "the global workspace";

/// The match names every kind, so a kind added to the report does not
/// compile until it is worded.
pub(super) fn build_device_wording(
    issue: &DeviceIssue,
    context: &WordingContext<'_>,
) -> IssueWording {
    match issue {
        DeviceIssue::LocalStateUnresolvable => LOCAL_STATE_MISSING.build(),
        DeviceIssue::ConfigInvalid { path } => build_config_wording(context, path),
        DeviceIssue::TrustStoreUnverifiable { fault, .. } => build_trust_store_wording(*fault),
        DeviceIssue::LocalStateExposed { path } => build_exposed_wording(context, path),
        DeviceIssue::LocalStateWritable { path } => build_writable_wording(context, path),
        DeviceIssue::PrivateKeyFileExposed { .. } => PRIVATE_KEY_FILE_EXPOSED.build(),
        DeviceIssue::AncestorWritable { path } => build_writable_ancestor_wording(context, path),
        DeviceIssue::ForeignOwner { path } => build_foreign_owner_wording(context, path),
        DeviceIssue::UnsafeEntry { path, reason } => {
            build_unsafe_entry_wording(context, path, *reason, LOCAL_STATE)
        }
        DeviceIssue::WriteResidue { path } => build_residue_wording(context, path),
        DeviceIssue::StrictKeyCheckingInvalid => STRICT_CHECKING_INVALID.build(),
    }
}

/// The match names every kind, so a kind added to the report does not
/// compile until it is worded.
pub(super) fn build_workspace_wording(
    issue: &WorkspaceIssue,
    context: &WordingContext<'_>,
) -> IssueWording {
    match issue {
        WorkspaceIssue::IdentityUnknown => IDENTITY_UNKNOWN.build(),
        WorkspaceIssue::SelectedWorkspaceMissing { path } => {
            build_missing_workspace_wording(context, path.as_deref())
        }
        WorkspaceIssue::Unresolvable => WORKSPACE_UNRESOLVABLE.build(),
        WorkspaceIssue::Incomplete { .. } => WORKSPACE_INCOMPLETE.build(),
        WorkspaceIssue::GlobalWritable { path } => {
            let path = context.text.paths.format_home(path);
            IssueWording::new(format!("{path} can be changed by other users"))
                .explain("Others could replace members or secrets through it.")
                .phrase("can be changed by other users")
        }
        WorkspaceIssue::GlobalPermissionsExposed { path } => {
            let path = context.text.paths.format_home(path);
            IssueWording::new(format!("{path} can be read by other users"))
                .phrase("can be read by other users")
        }
        WorkspaceIssue::GlobalForeignOwner { path } => build_foreign_owner_wording(context, path),
        WorkspaceIssue::GlobalEntryUnsafe { path, reason } => {
            build_unsafe_entry_wording(context, path, *reason, GLOBAL_WORKSPACE)
        }
        WorkspaceIssue::GlobalNested {
            path,
            local_state,
            nesting,
        } => build_nested_wording(context, path, local_state, *nesting),
    }
}

/// No command moves a tree for the reader, so the explanation says which one
/// has to move out of the other.
fn build_nested_wording(
    context: &WordingContext<'_>,
    global: &Path,
    local_state: &Path,
    nesting: TreeNesting,
) -> IssueWording {
    let paths = &context.text.paths;
    let (global, local_state) = (paths.format_home(global), paths.format_home(local_state));
    match nesting {
        TreeNesting::LocalStateInGlobal => {
            IssueWording::new("Your local state is inside the global workspace")
                .explain(format!(
                    "Sharing or backing up {global} would carry your private keys too."
                ))
                .phrase("holds your local state")
        }
        TreeNesting::GlobalInLocalState => {
            IssueWording::new("The global workspace is inside your local state")
                .explain(format!(
                    "Keep {global} outside your local state at {local_state}."
                ))
                .phrase("lies inside your local state")
        }
    }
}

fn build_config_wording(context: &WordingContext<'_>, path: &str) -> IssueWording {
    IssueWording::new(format!("{} can't be read", context.path(path)))
        .explain("kapsaro reads its settings from this file before anything else.")
        .phrase("config.toml can't be read")
}

fn build_trust_store_wording(fault: TrustStoreFault) -> IssueWording {
    IssueWording::new("Your approvals of members can't be verified")
        .explain(format_trust_store_fault(fault))
        .phrase("approvals can't be verified")
}

fn build_writable_ancestor_wording(context: &WordingContext<'_>, path: &Path) -> IssueWording {
    let path = context.text.paths.format_home(path);
    IssueWording::new(format!("{path} can be written by other users"))
        .explain("They could replace your local state through it.")
        .phrase("a parent directory is writable by others")
}

fn build_foreign_owner_wording(context: &WordingContext<'_>, path: &Path) -> IssueWording {
    let name = build_entry_name(context, path);
    let full = context.text.paths.format_home(path);
    IssueWording::new(format!("{full} is owned by another user"))
        .explain("That user can change it, so kapsaro can't trust it.")
        .phrase(format!("{} is owned by another user", name.row))
}

fn build_unsafe_entry_wording(
    context: &WordingContext<'_>,
    path: &Path,
    reason: UnsafeEntryReason,
    place: &str,
) -> IssueWording {
    let full = context.text.paths.format_home(path);
    let (title, explanation) = match reason {
        UnsafeEntryReason::UnexpectedType => (
            format!("{full} is not a file or directory kapsaro wrote"),
            format!("kapsaro refuses to follow links inside {place}."),
        ),
        UnsafeEntryReason::Replaced => (
            format!("{full} was replaced while doctor inspected it"),
            "Run doctor again once nothing else is changing it.".to_string(),
        ),
        UnsafeEntryReason::UndecodableName => (
            format!("{full} has a name kapsaro can't decode"),
            "kapsaro can't vouch for an entry it can't name.".to_string(),
        ),
        UnsafeEntryReason::Unreadable => (
            format!("{full} can't be inspected"),
            "kapsaro can't read its owner or permissions.".to_string(),
        ),
    };
    let name = build_entry_name(context, path);
    IssueWording::new(title)
        .explain(explanation)
        .phrase(format!("{} is not safe to use", name.row))
}

/// A write that is still running stages under the same kind of name, so the
/// removal is safe only while no other kapsaro command runs.
fn build_residue_wording(context: &WordingContext<'_>, path: &Path) -> IssueWording {
    let path = context.text.paths.format_home(path);
    IssueWording::new(format!("An interrupted write left {path} behind"))
        .explain(RESIDUE_PRECONDITION)
        .phrase("an interrupted write left an entry")
}

fn build_missing_workspace_wording(
    context: &WordingContext<'_>,
    path: Option<&str>,
) -> IssueWording {
    let title = match path {
        Some(path) => format!("{} does not exist", context.path(path)),
        None => "The selected workspace does not exist".to_string(),
    };
    IssueWording::new(title).phrase("not found")
}

fn build_exposed_wording(context: &WordingContext<'_>, path: &Path) -> IssueWording {
    let name = build_entry_name(context, path);
    IssueWording::new(format!("{} can be read by other users", name.title))
        .phrase(format!("{} can be read by other users", name.row))
}

/// Whoever can write local state can plant approvals or settings in it.
fn build_writable_wording(context: &WordingContext<'_>, path: &Path) -> IssueWording {
    let name = build_entry_name(context, path);
    IssueWording::new(format!("{} can be changed by other users", name.title))
        .explain("Others could forge approvals or settings through it.")
        .phrase(format!("{} can be changed by others", name.row))
}

/// How the output names an entry: a title spells the entries every local
/// state has by what they hold, and a row names an entry from the local state
/// root; anything outside it is named from `~`.
struct EntryName {
    title: String,
    row: String,
}

fn build_entry_name(context: &WordingContext<'_>, path: &Path) -> EntryName {
    let home = context.text.report.device().home.as_deref();
    let relative = home.and_then(|home| path.strip_prefix(home).ok());
    let relative = relative.map(|relative| relative.to_string_lossy());
    let full = || context.text.paths.format_home(path);
    let (title, row) = match relative.as_deref() {
        Some("") => ("Your local state".to_string(), "local state".to_string()),
        Some("keys") => ("Your key directory".to_string(), "keys/".to_string()),
        Some("trust") => ("Your approvals directory".to_string(), "trust/".to_string()),
        Some(relative) => (full(), context.name(relative)),
        None => (full(), full()),
    };
    EntryName { title, row }
}

fn format_trust_store_fault(fault: TrustStoreFault) -> &'static str {
    match fault {
        TrustStoreFault::KeystoreMissing => "The keystore that holds your key is gone.",
        TrustStoreFault::SignerKeyMissing => "The key that signed them is gone.",
        TrustStoreFault::UnsafePath => "A path on the way to them is unsafe.",
        TrustStoreFault::Invalid => "Their signature, format or owner doesn't verify.",
    }
}
