// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! workspace.* checks: which targets were selected, the global tree's files, the layout, and Git.
//! Every check reads through the descriptor the caller selected, never through the path again.

use std::path::Path;

use super::catalog::CheckId;
use super::files::{build_global_file_check, find_unusable_entries};
use super::finding::{DoctorNoteKind, WorkspaceIssue};
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};
use super::{DoctorWorkspaceResolution, DoctorWorkspaceSource};
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::permission::collect_local_state_tree_violations;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, ErrorKind};

/// workspace.target: whether this selection names a workspace to diagnose.
///
/// A workspace nobody asked for is simply not in use; one that was asked for
/// and is not there stops the reader. A selection read from config.toml that
/// failed because the file could not be read is that file's issue.
pub(super) fn check_workspace_target<'r>(
    log: &mut DoctorCheckLog,
    resolution: &'r DoctorWorkspaceResolution,
    config: &Gate<()>,
) -> Gate<&'r WorkspaceAccess> {
    match resolution {
        DoctorWorkspaceResolution::Selection { access, source } => {
            let shown = format_path_relative_to_cwd(access.path());
            let message = format!("Workspace resolved from {}", source.as_str());
            let check = DoctorCheck::ok(
                CheckId::WorkspaceTarget,
                DoctorSubject::Path(shown),
                message,
            );
            log.record_gate(check, Some(access))
        }
        DoctorWorkspaceResolution::Missing { path, source, .. } => log.record_gate(
            build_missing_workspace_check(path.as_deref(), *source),
            None,
        ),
        DoctorWorkspaceResolution::Failure { error, source, .. } => match (source, config) {
            (DoctorWorkspaceSource::Config, Err(blockers)) => {
                let subject = DoctorSubject::General("workspace".to_string());
                log.record_blocked(CheckId::WorkspaceTarget, subject, blockers.clone())
            }
            _ => log.record_gate(build_unresolvable_workspace_check(error), None),
        },
    }
}

/// A workspace nobody asked for is simply not in use; one that was asked for
/// and is not there stops the reader.
pub(super) fn build_missing_workspace_check(
    path: Option<&Path>,
    source: DoctorWorkspaceSource,
) -> DoctorCheck {
    let shown = path.map(format_path_relative_to_cwd);
    let subject = DoctorSubject::Path(shown.clone().unwrap_or_else(|| "(unresolved)".to_string()));
    match source {
        DoctorWorkspaceSource::AutoDetect | DoctorWorkspaceSource::Global => {
            DoctorCheck::not_applicable(
                CheckId::WorkspaceTarget,
                subject,
                "Workspace is not in use",
            )
        }
        DoctorWorkspaceSource::Cli
        | DoctorWorkspaceSource::Environment
        | DoctorWorkspaceSource::Config => DoctorCheck::issue(
            CheckId::WorkspaceTarget,
            WorkspaceIssue::SelectedWorkspaceMissing { path: shown },
            subject,
            "Selected workspace does not exist",
        ),
    }
}

pub(super) fn build_unresolvable_workspace_check(error: &Error) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::WorkspaceTarget,
        WorkspaceIssue::Unresolvable,
        DoctorSubject::General("workspace".to_string()),
        "Workspace could not be resolved",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

/// Two selections that could not be compared might be one directory checked twice.
pub(super) fn build_identity_unknown_check(error: &Error) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::WorkspaceTarget,
        WorkspaceIssue::IdentityUnknown,
        DoctorSubject::General("workspace".to_string()),
        "Workspace selections could not be compared",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

/// workspace.files: judge the global workspace tree as device.files judges
/// local state. Git keeps a regular workspace, so its tree is not judged.
///
/// When the local state root lies inside the global tree, device.files has
/// already judged what is below it, so those entries are left out here.
pub(super) fn check_workspace_files(
    log: &mut DoctorCheckLog,
    access: &WorkspaceAccess,
    local_root: Option<&Path>,
) {
    if access.kind() != WorkspaceKind::Global {
        return;
    }
    let root = access.path();
    let nested = |path: &Path| {
        local_root.is_some_and(|local| {
            local != root && local.starts_with(root) && path.starts_with(local)
        })
    };
    let recorded = log.checks().len();
    let violations = collect_local_state_tree_violations(access.directory());
    log.extend(
        (violations.iter())
            .filter(|violation| !nested(violation.path()))
            .map(build_global_file_check),
    );
    if log.checks().len() == recorded {
        let subject = DoctorSubject::Path(format_path_relative_to_cwd(root));
        let message = "Global workspace entries are owner-only";
        log.record(DoctorCheck::ok(CheckId::WorkspaceFiles, subject, message));
    }
}

const LAYOUT: [&[&str]; 3] = [
    &["members", "active"],
    &["members", "incoming"],
    &["secrets"],
];

/// workspace.layout: whether members/active, members/incoming and secrets/ are there.
///
/// A directory that exists but cannot be opened is left to members.files and
/// secrets.listing, which read it.
///
/// A directory workspace.files found unsafe is not opened; that finding is
/// why the layout cannot be used.
pub(super) fn check_workspace_layout(
    log: &mut DoctorCheckLog,
    access: &WorkspaceAccess,
) -> Gate<AnchoredDir> {
    let root = access.path();
    let shown = format_path_relative_to_cwd(root);
    let mut unusable = Vec::new();
    let mut failures = Vec::new();
    for components in LAYOUT {
        let path = components
            .iter()
            .fold(root.to_path_buf(), |path, name| path.join(name));
        unusable.extend(find_unusable_entries(log.checks(), &path));
        let opened = (components.iter()).try_fold(access.directory().clone(), |parent, name| {
            parent.open_child(name)
        });
        // A directory that is there but cannot be listed is the listing
        // check's to report; this check only judges what is missing.
        if let Err(error) = opened.as_ref().map(drop) {
            if error.kind() == ErrorKind::NotFound {
                failures.push(error.format_user_message().to_owned());
            }
        }
    }
    if !unusable.is_empty() {
        unusable.sort_unstable();
        unusable.dedup();
        let subject = DoctorSubject::Path(shown);
        return log.record_blocked(
            CheckId::WorkspaceLayout,
            subject,
            Blockers::from_indexes(unusable),
        );
    }
    if failures.is_empty() {
        let message = "Workspace has members/active, members/incoming, and secrets";
        let check = DoctorCheck::ok(
            CheckId::WorkspaceLayout,
            DoctorSubject::Path(shown),
            message,
        );
        return log.record_gate(check, Some(access.directory().clone()));
    }
    log.record_gate(build_incomplete_layout_check(&shown, failures), None)
}

pub(super) fn build_incomplete_layout_check(shown: &str, failures: Vec<String>) -> DoctorCheck {
    DoctorCheck::issue(
        CheckId::WorkspaceLayout,
        WorkspaceIssue::Incomplete {
            path: shown.to_string(),
        },
        DoctorSubject::Path(shown.to_string()),
        "Workspace directories are missing or could not be inspected",
    )
    .with_reason_names(failures)
}

/// workspace.gitless: a regular workspace outside Git is worth knowing; the
/// global workspace needs no Git.
pub(super) fn check_workspace_gitless(access: &WorkspaceAccess) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(access.path());
    let subject = DoctorSubject::Path(shown.clone());
    if access.kind() == WorkspaceKind::Global {
        let message = "Global workspace does not require a git checkout";
        return DoctorCheck::ok(CheckId::WorkspaceGitless, subject, message);
    }
    if !is_gitless_layout(access.path()) {
        let message = "Workspace is inside a git checkout";
        return DoctorCheck::ok(CheckId::WorkspaceGitless, subject, message);
    }
    DoctorCheck::note(
        CheckId::WorkspaceGitless,
        DoctorNoteKind::GitlessWorkspace { path: shown },
        subject,
        "Workspace is not inside a git checkout",
    )
}

fn is_gitless_layout(workspace_root: &Path) -> bool {
    !workspace_root
        .ancestors()
        .any(|path| path.join(".git").exists())
}
