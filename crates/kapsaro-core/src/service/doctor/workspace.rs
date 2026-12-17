// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! workspace.* checks: which targets were selected, the global tree's files, the layout, and Git.
//! The workspace's own files and layout are read through the descriptor the caller selected;
//! only the nesting judgment resolves paths.

use std::path::{Path, PathBuf};

use super::catalog::CheckId;
use super::files::{build_global_file_check, find_unusable_blockers};
use super::finding::{DoctorNoteKind, TreeNesting, WorkspaceIssue};
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};
use super::{DoctorWorkspaceResolution, DoctorWorkspaceSource};
use crate::io::workspace::members::{ACTIVE_DIR_NAME, INCOMING_DIR_NAME, MEMBERS_DIR_NAME};
use crate::io::workspace::setup::SECRETS_DIR_NAME;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::permission::collect_local_state_tree_violations;
use crate::support::path::format_path_relative_to_cwd;
use crate::{Error, ErrorKind};

/// What workspace.target found about one selection.
pub(super) enum TargetReading<'r> {
    /// The workspace opened, and its checks read it.
    Open(&'r WorkspaceAccess),
    /// There is no workspace to read: nobody asked for one, or the one asked
    /// for is missing or could not be resolved.
    Absent,
    /// The workspace opened but is not read; its checks point at why.
    Withheld(Blockers),
}

/// workspace.target: whether this selection names a workspace to diagnose.
///
/// A workspace nobody asked for is simply not in use; one that was asked for
/// and is not there stops the reader. A selection read from config.toml that
/// failed because the file could not be read is that file's issue.
pub(super) fn check_workspace_target<'r>(
    log: &mut DoctorCheckLog,
    resolution: &'r DoctorWorkspaceResolution,
    local_root: Option<&Path>,
    config: &Gate<()>,
) -> TargetReading<'r> {
    match resolution {
        DoctorWorkspaceResolution::Selection { access, source } => {
            check_selected_workspace(log, access, *source, local_root)
        }
        DoctorWorkspaceResolution::Missing { path, source, .. } => {
            log.record(build_missing_workspace_check(path.as_deref(), *source));
            TargetReading::Absent
        }
        DoctorWorkspaceResolution::Failure { error, source, .. } => {
            match (source, config) {
                (DoctorWorkspaceSource::Config, Err(blockers)) => {
                    let subject = DoctorSubject::General("workspace".to_string());
                    log.record_blocked_check(CheckId::WorkspaceTarget, subject, blockers.clone());
                }
                _ => {
                    log.record(build_unresolvable_workspace_check(error));
                }
            }
            TargetReading::Absent
        }
    }
}

/// A selection that opened is read, unless it is a global workspace that
/// lies inside the local state root or holds it. kapsaro does not expect that
/// layout: sharing or backing up the outer directory carries the inner one
/// along, private keys and approvals included.
fn check_selected_workspace<'r>(
    log: &mut DoctorCheckLog,
    access: &'r WorkspaceAccess,
    source: DoctorWorkspaceSource,
    local_root: Option<&Path>,
) -> TargetReading<'r> {
    let nested = (local_root.filter(|_| access.kind() == WorkspaceKind::Global))
        .and_then(|local| Some((local, find_tree_nesting(access.path(), local)?)));
    if let Some((local, nesting)) = nested {
        let check = build_nested_workspace_check(access.path(), local, nesting);
        return TargetReading::Withheld(Blockers::by(log.record(check)));
    }
    let shown = format_path_relative_to_cwd(access.path());
    let message = format!("Workspace resolved from {}", source.as_str());
    let subject = DoctorSubject::Path(shown);
    log.record(DoctorCheck::ok(CheckId::WorkspaceTarget, subject, message));
    TargetReading::Open(access)
}

/// How a global workspace at `global` and the local state root at `local`
/// nest, judged on the directories the two paths lead to, so that a link or
/// a `..` in either path does not hide the layout.
pub(super) fn find_tree_nesting(global: &Path, local: &Path) -> Option<TreeNesting> {
    let (global, local) = (resolve_path(global), resolve_path(local));
    if local.starts_with(&global) {
        Some(TreeNesting::LocalStateInGlobal)
    } else if global.starts_with(&local) {
        Some(TreeNesting::GlobalInLocalState)
    } else {
        None
    }
}

/// Where a global workspace at `global` lies below the local state root at
/// `local`, spelled below `local` the way the local state walks name the
/// entries they meet; none unless it lies strictly inside.
pub(super) fn locate_nested_global(global: &Path, local: &Path) -> Option<PathBuf> {
    let below = resolve_path(global)
        .strip_prefix(resolve_path(local))
        .ok()?
        .to_path_buf();
    (!below.as_os_str().is_empty()).then(|| local.join(below))
}

/// The path with its links and `..` resolved up to its deepest part that
/// exists, so that a local state root still to be created is placed where it
/// will be. A path none of whose parts resolves is taken as spelled.
fn resolve_path(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut existing = path;
    loop {
        if let Ok(resolved) = std::fs::canonicalize(existing) {
            return missing
                .iter()
                .rev()
                .fold(resolved, |path, name| path.join(name));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name);
                existing = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

pub(super) fn build_nested_workspace_check(
    global: &Path,
    local: &Path,
    nesting: TreeNesting,
) -> DoctorCheck {
    let (global_shown, local_shown) = (
        format_path_relative_to_cwd(global),
        format_path_relative_to_cwd(local),
    );
    let reason = match nesting {
        TreeNesting::GlobalInLocalState => {
            format!("{global_shown} lies inside the local state root {local_shown}")
        }
        TreeNesting::LocalStateInGlobal => {
            format!("the local state root {local_shown} lies inside {global_shown}")
        }
    };
    DoctorCheck::issue(
        CheckId::WorkspaceTarget,
        WorkspaceIssue::GlobalNested {
            path: global.to_path_buf(),
            local_state: local.to_path_buf(),
            nesting,
        },
        DoctorSubject::Path(global_shown),
        "Global workspace and local state lie one inside the other",
    )
    .with_reason(reason)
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
    .with_error_rule(error)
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
    .with_error_rule(error)
}

/// The workspace workspace.target opened, or the check `id` filed as not run
/// because workspace.target withheld it.
fn require_target<'a>(
    log: &mut DoctorCheckLog,
    target: &Gate<&'a WorkspaceAccess>,
    id: CheckId,
) -> Gate<&'a WorkspaceAccess> {
    match target {
        Ok(access) => Ok(*access),
        Err(blockers) => {
            let subject = DoctorSubject::General("workspace".to_string());
            log.record_blocked(id, subject, blockers.clone())
        }
    }
}

/// workspace.files: judge the global workspace tree as device.files judges
/// local state. Git keeps a regular workspace, so its tree is not judged.
pub(super) fn check_workspace_files(log: &mut DoctorCheckLog, target: &Gate<&WorkspaceAccess>) {
    let Ok(access) = require_target(log, target, CheckId::WorkspaceFiles) else {
        return;
    };
    if access.kind() != WorkspaceKind::Global {
        return;
    }
    let recorded = log.checks().len();
    let violations = collect_local_state_tree_violations(access.directory(), &[]);
    log.extend(violations.iter().map(build_global_file_check));
    if log.checks().len() == recorded {
        let subject = DoctorSubject::Path(format_path_relative_to_cwd(access.path()));
        let message = "Global workspace entries are owner-only";
        log.record(DoctorCheck::ok(CheckId::WorkspaceFiles, subject, message));
    }
}

const LAYOUT: [&[&str]; 3] = [
    &[MEMBERS_DIR_NAME, ACTIVE_DIR_NAME],
    &[MEMBERS_DIR_NAME, INCOMING_DIR_NAME],
    &[SECRETS_DIR_NAME],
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
    target: &Gate<&WorkspaceAccess>,
) -> Gate<AnchoredDir> {
    let access = require_target(log, target, CheckId::WorkspaceLayout)?;
    let root = access.path();
    let shown = format_path_relative_to_cwd(root);
    let paths: Vec<PathBuf> = (LAYOUT.iter())
        .map(|components| {
            (components.iter()).fold(root.to_path_buf(), |path, name| path.join(name))
        })
        .collect();
    let objects: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    if let Some(blockers) = find_unusable_blockers(log.checks(), &objects) {
        let subject = DoctorSubject::Path(shown);
        return log.record_blocked(CheckId::WorkspaceLayout, subject, blockers);
    }
    // A directory that is there but cannot be listed is the listing check's
    // to report; this check only judges what is missing.
    let failures: Vec<String> = (LAYOUT.iter())
        .filter_map(|components| {
            let opened = (components.iter())
                .try_fold(access.directory().clone(), |parent, name| {
                    parent.open_child(name)
                });
            let error = opened.err()?;
            (error.kind() == ErrorKind::NotFound).then(|| error.format_user_message().to_owned())
        })
        .collect();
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
pub(super) fn check_workspace_gitless(log: &mut DoctorCheckLog, target: &Gate<&WorkspaceAccess>) {
    if let Ok(access) = require_target(log, target, CheckId::WorkspaceGitless) {
        log.record(build_gitless_check(access));
    }
}

fn build_gitless_check(access: &WorkspaceAccess) -> DoctorCheck {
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
