// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Workspace diagnostics through the descriptor selected by the caller.
//! Distinguishes unused targets, invalid structures, and global permission findings.

use std::path::Path;

use super::finding::{DoctorArea, DoctorNoteKind, WorkspaceIssue};
use super::types::{DoctorCheck, DoctorSubject};
use super::{DoctorWorkspaceResolution, DoctorWorkspaceSource};
use crate::error::codes::GLOBAL_WORKSPACE_PERMISSIONS_RULE;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::anchor::AnchoredDir;
#[cfg(unix)]
use crate::support::fs::permission::PermissionViolationKind;
use crate::support::path::format_path_relative_to_cwd;
use crate::Error;

pub struct DoctorWorkspaceState {
    workspace_dir: Option<AnchoredDir>,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorWorkspaceState {
    pub(crate) fn scoped_workspace(&self) -> Option<&AnchoredDir> {
        self.workspace_dir.as_ref()
    }
}

pub fn check_workspace(resolution: &DoctorWorkspaceResolution) -> DoctorWorkspaceState {
    let check = match resolution {
        DoctorWorkspaceResolution::Selection { access, source } => {
            return inspect_workspace(access, *source)
        }
        DoctorWorkspaceResolution::Missing { path, source, .. } => {
            check_missing_workspace(path.as_deref(), *source)
        }
        DoctorWorkspaceResolution::Failure { error, .. } => resolution_failure(error),
    };
    DoctorWorkspaceState {
        workspace_dir: None,
        checks: vec![check],
    }
}

/// A workspace nobody asked for is simply not in use; one that was asked for
/// and is not there stops the reader.
fn check_missing_workspace(path: Option<&Path>, source: DoctorWorkspaceSource) -> DoctorCheck {
    let shown = path.map(format_path_relative_to_cwd);
    let subject = DoctorSubject::Path(shown.clone().unwrap_or_else(|| "(unresolved)".to_string()));
    match source {
        DoctorWorkspaceSource::AutoDetect | DoctorWorkspaceSource::Global => {
            DoctorCheck::not_applicable(
                "workspace.resolve",
                DoctorArea::Workspace,
                subject,
                "Workspace is not in use",
            )
        }
        DoctorWorkspaceSource::Cli
        | DoctorWorkspaceSource::Environment
        | DoctorWorkspaceSource::Config => DoctorCheck::issue(
            "workspace.resolve",
            WorkspaceIssue::SelectedWorkspaceMissing { path: shown },
            subject,
            "Selected workspace does not exist",
        ),
    }
}

fn inspect_workspace(
    access: &WorkspaceAccess,
    source: DoctorWorkspaceSource,
) -> DoctorWorkspaceState {
    let shown = format_path_relative_to_cwd(access.path());
    let mut checks = vec![DoctorCheck::ok(
        "workspace.resolve",
        DoctorArea::Workspace,
        DoctorSubject::Path(shown.clone()),
        format!("Workspace resolved from {}", source.as_str()),
    )];
    let directory = access.directory();
    let structure = check_structure(directory, access.path());
    let structure_ok = structure.outcome.severity().is_none();
    checks.push(structure);
    if access.kind() == WorkspaceKind::Global {
        checks.push(DoctorCheck::ok(
            "workspace.gitless",
            DoctorArea::Workspace,
            DoctorSubject::Path(shown),
            "Global workspace does not require a git checkout",
        ));
        checks.extend(check_global_permissions(directory));
    } else if is_gitless_layout(access.path()) {
        checks.push(DoctorCheck::note(
            "workspace.gitless",
            DoctorNoteKind::GitlessWorkspace {
                path: shown.clone(),
            },
            DoctorSubject::Path(shown),
            "Workspace is not inside a git checkout",
        ));
    }
    DoctorWorkspaceState {
        workspace_dir: structure_ok.then(|| directory.clone()),
        checks,
    }
}

fn check_structure(directory: &AnchoredDir, path: &Path) -> DoctorCheck {
    let mut failures = Vec::new();
    for components in [
        &["members", "active"][..],
        &["members", "incoming"][..],
        &["secrets"][..],
    ] {
        let result = components
            .iter()
            .try_fold(directory.clone(), |parent, name| parent.open_child(name));
        if let Err(error) = result {
            failures.push(error.format_user_message().to_owned());
        }
    }
    let shown = format_path_relative_to_cwd(path);
    if failures.is_empty() {
        DoctorCheck::ok(
            "workspace.structure",
            DoctorArea::Workspace,
            DoctorSubject::Path(shown),
            "Workspace has members/active, members/incoming, and secrets",
        )
    } else {
        DoctorCheck::issue(
            "workspace.structure",
            WorkspaceIssue::Incomplete {
                path: shown.clone(),
            },
            DoctorSubject::Path(shown),
            "Workspace directories are missing or could not be inspected",
        )
        .with_reason_names(failures)
    }
}

fn resolution_failure(error: &Error) -> DoctorCheck {
    DoctorCheck::issue(
        "workspace.resolve",
        WorkspaceIssue::Unresolvable,
        DoctorSubject::General("workspace".to_string()),
        "Workspace could not be resolved",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

#[cfg(unix)]
fn check_global_permissions(directory: &AnchoredDir) -> Vec<DoctorCheck> {
    use crate::support::fs::permission::collect_local_state_tree_violations;
    collect_local_state_tree_violations(directory)
        .iter()
        .map(|finding| {
            build_global_permission_check(finding.kind(), finding.path(), finding.message())
        })
        .collect()
}

#[cfg(not(unix))]
fn check_global_permissions(_directory: &AnchoredDir) -> Vec<DoctorCheck> {
    Vec::new()
}

/// Grade one global workspace permission finding.
///
/// A mode or an owner that lets someone else in is the deviation the global
/// workspace is checked for. An entry the walk could not judge says the check
/// did not reach it rather than that something is wrong there.
#[cfg(unix)]
pub(super) fn build_global_permission_check(
    kind: PermissionViolationKind,
    path: &Path,
    message: &str,
) -> DoctorCheck {
    let shown = format_path_relative_to_cwd(path);
    match kind {
        PermissionViolationKind::InsecureMode | PermissionViolationKind::ForeignOwner => {
            DoctorCheck::issue(
                "global_workspace.permissions",
                WorkspaceIssue::GlobalPermissionsExposed {
                    path: shown.clone(),
                },
                DoctorSubject::Path(shown),
                message,
            )
            .with_rule(Some(GLOBAL_WORKSPACE_PERMISSIONS_RULE))
        }
        PermissionViolationKind::Unreadable
        | PermissionViolationKind::UndecodableName
        | PermissionViolationKind::UnexpectedEntryType
        | PermissionViolationKind::ReplacedEntry
        | PermissionViolationKind::UnreadableAncestor
        | PermissionViolationKind::InsecureAncestor
        | PermissionViolationKind::UnresolvableAncestry
        | PermissionViolationKind::IncompleteScan => DoctorCheck::not_checked(
            "global_workspace.permissions",
            DoctorArea::Workspace,
            DoctorSubject::Path(shown),
            message,
        ),
    }
}

fn is_gitless_layout(workspace_root: &Path) -> bool {
    !workspace_root
        .ancestors()
        .any(|path| path.join(".git").exists())
}
