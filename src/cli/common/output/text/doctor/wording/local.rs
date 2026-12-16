// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Wording of the issues with the local state on this device and with the workspace layout.
//! Local state entries are named from the local state root, the way the reader set it up.

use std::path::Path;

use kapsaro_core::api::doctor::types::{
    DeviceIssue, TrustStoreFault, UnsafeEntryReason, WorkspaceIssue,
};

use super::{FixedWording, IssueWording, WordingContext};

const LOCAL_STATE_MISSING: FixedWording =
    FixedWording::new("Your local state can't be found").phrase("local state can't be found");
const LOCAL_STATE_UNINSPECTABLE: FixedWording =
    FixedWording::new("Your local state can't be inspected")
        .phrase("local state can't be inspected");
const OWNER_SETTING_UNREADABLE: FixedWording =
    FixedWording::new("Your member handle setting can't be read")
        .phrase("member handle setting can't be read");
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
    FixedWording::new("A private key file can be read by other users")
        .explain("Whoever can read a private key holds it, active or not.")
        .phrase("a private key can be read by other users");
const RESIDUE_PRECONDITION: &str =
    "Check that no other kapsaro command is running before you remove it.";

/// The match names every kind, so a kind added to the report does not
/// compile until it is worded.
pub(super) fn build_device_wording(
    issue: &DeviceIssue,
    context: &WordingContext<'_>,
) -> IssueWording {
    match issue {
        DeviceIssue::LocalStateUnresolvable => LOCAL_STATE_MISSING.build(),
        DeviceIssue::LocalStateUninspectable => LOCAL_STATE_UNINSPECTABLE.build(),
        DeviceIssue::OwnerSettingUnreadable => OWNER_SETTING_UNREADABLE.build(),
        DeviceIssue::ConfigInvalid { path } => build_config_wording(context, path),
        DeviceIssue::TrustStoreUnverifiable { fault, .. } => build_trust_store_wording(*fault),
        DeviceIssue::LocalStateExposed { path } => build_exposed_wording(context, path),
        DeviceIssue::PrivateKeyFileExposed { .. } => PRIVATE_KEY_FILE_EXPOSED.build(),
        DeviceIssue::AncestorWritable { path } => {
            build_writable_ancestor_wording(context, path, "your local state")
        }
        DeviceIssue::ForeignOwner { path } => build_foreign_owner_wording(context, path),
        DeviceIssue::UnsafeEntry { path, reason } => {
            build_unsafe_entry_wording(context, path, *reason)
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
        WorkspaceIssue::GlobalPermissionsExposed { path } => {
            let path = context.text.paths.format_home(path);
            IssueWording::new(format!("{path} can be read by other users"))
                .phrase("can be read by other users")
        }
        WorkspaceIssue::GlobalAncestorWritable { path } => {
            build_writable_ancestor_wording(context, path, "the global workspace")
        }
        WorkspaceIssue::GlobalForeignOwner { path } => build_foreign_owner_wording(context, path),
        WorkspaceIssue::GlobalEntryUnsafe { path, reason } => {
            build_unsafe_entry_wording(context, path, *reason)
        }
    }
}

fn build_config_wording(context: &WordingContext<'_>, path: &str) -> IssueWording {
    IssueWording::new(format!("{} can't be loaded", context.path(path)))
        .explain("Fix the file, or remove it to use the defaults.")
        .phrase("config.toml can't be loaded")
}

fn build_trust_store_wording(fault: TrustStoreFault) -> IssueWording {
    IssueWording::new("Your approvals of members can't be verified")
        .explain(format_trust_store_fault(fault))
        .phrase("approvals can't be verified")
}

fn build_writable_ancestor_wording(
    context: &WordingContext<'_>,
    path: &str,
    below: &str,
) -> IssueWording {
    IssueWording::new(format!(
        "{} can be written by other users",
        context.path(path)
    ))
    .explain(format!("They could replace {below} through it."))
    .phrase("a parent directory is writable by others")
}

fn build_foreign_owner_wording(context: &WordingContext<'_>, path: &str) -> IssueWording {
    IssueWording::new(format!("{} is owned by another user", context.path(path)))
        .explain("That user can change it, so kapsaro can't trust it.")
        .phrase("an entry is owned by another user")
}

fn build_unsafe_entry_wording(
    context: &WordingContext<'_>,
    path: &str,
    reason: UnsafeEntryReason,
) -> IssueWording {
    IssueWording::new(format!("{} is not safe to use", context.path(path)))
        .explain(format_unsafe_entry(reason))
        .phrase("an entry is not safe to use")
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

/// An exposed local state entry, named for what it holds when it is one of
/// the entries every local state has.
fn build_exposed_wording(context: &WordingContext<'_>, path: &Path) -> IssueWording {
    let home = context.text.view.device.home.as_deref();
    let relative = home.and_then(|home| path.strip_prefix(home).ok());
    let relative = relative.map(|relative| relative.to_string_lossy());
    let (title, phrase) = match relative.as_deref() {
        Some("") => ("Your local state".to_string(), "local state".to_string()),
        Some("keys") => ("Your key directory".to_string(), "keys/".to_string()),
        Some("trust") => ("Your approvals directory".to_string(), "trust/".to_string()),
        Some(relative) => {
            let name = context.name(relative);
            (context.text.paths.format_home(path), name)
        }
        None => {
            let name = context.text.paths.format_home(path);
            (name.clone(), name)
        }
    };
    IssueWording::new(format!("{title} can be read by other users"))
        .phrase(format!("{phrase} can be read by other users"))
}

fn format_trust_store_fault(fault: TrustStoreFault) -> &'static str {
    match fault {
        TrustStoreFault::KeystoreMissing => "The keystore that holds your key is gone.",
        TrustStoreFault::SignerKeyMissing => "The key that signed them is gone.",
        TrustStoreFault::UnsafePath => "A path on the way to them is unsafe.",
        TrustStoreFault::Invalid => "Their signature, format or owner doesn't verify.",
    }
}

fn format_unsafe_entry(reason: UnsafeEntryReason) -> &'static str {
    match reason {
        UnsafeEntryReason::UnexpectedType => "It is a kind of entry kapsaro never writes.",
        UnsafeEntryReason::Replaced => "It was replaced while doctor inspected it.",
        UnsafeEntryReason::UndecodableName => "Its name can't be decoded.",
        UnsafeEntryReason::Unreadable => "Its metadata can't be read.",
    }
}
