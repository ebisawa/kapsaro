// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Read-only diagnostics for independently resolved workspace and local state targets.
//! Preserves partial failures and reuses the caller's opened workspace capabilities.

pub mod artifacts;
pub mod ci;
pub mod finding;
pub mod local_state;
pub mod members;
pub mod types;
pub mod workspace;

use std::path::PathBuf;

use self::finding::{DeviceIssue, DoctorIssueKind, MemberIssue, SecretIssue, WorkspaceIssue};
use self::local_state::KeySource;
use self::types::{DoctorCheck, DoctorReport, DoctorSubject, DoctorTarget, DoctorTargetKind};
use crate::error::codes::LOCAL_STATE_PATH_UNSAFE_RECOVERY;
use crate::service::config::LocalStateSession;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::warning::clear_local_state_warnings;
use crate::{Error, ErrorKind, Result};

pub struct DoctorRequest {
    pub local_state: Result<LocalStateSession>,
    pub workspaces: Vec<DoctorWorkspaceResolution>,
    pub member_handle: Result<Option<String>>,
    pub ci: ci::DoctorCiReadiness,
}

impl std::fmt::Debug for DoctorRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DoctorRequest")
            .field(
                "local_state",
                &self.local_state.as_ref().map(LocalStateSession::base_dir),
            )
            .field("workspaces", &self.workspaces)
            .field("member_handle", &self.member_handle)
            .field("ci", &self.ci)
            .finish()
    }
}

/// Each selection retains either its opened directory or its resolution failure.
#[derive(Debug)]
pub enum DoctorWorkspaceResolution {
    Selection {
        access: WorkspaceAccess,
        source: DoctorWorkspaceSource,
    },
    Missing {
        path: Option<PathBuf>,
        source: DoctorWorkspaceSource,
        kind: WorkspaceKind,
    },
    Failure {
        error: Error,
        source: DoctorWorkspaceSource,
        kind: WorkspaceKind,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorWorkspaceSource {
    Cli,
    Environment,
    Config,
    AutoDetect,
    Global,
}

impl DoctorWorkspaceSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "CLI option",
            Self::Environment => "environment variable",
            Self::Config => "global configuration",
            Self::AutoDetect => "auto-detection",
            Self::Global => "HOME",
        }
    }
}

impl DoctorWorkspaceResolution {
    fn target(&self) -> DoctorTarget {
        let (kind, source, path) = match self {
            Self::Selection { access, source } => (access.kind(), *source, Some(access.path())),
            Self::Missing { path, source, kind } => (*kind, *source, path.as_deref()),
            Self::Failure { source, kind, .. } => (*kind, *source, None),
        };
        DoctorTarget {
            kind: if kind == WorkspaceKind::Global {
                DoctorTargetKind::GlobalWorkspace
            } else {
                DoctorTargetKind::Workspace
            },
            sources: vec![source],
            path: path.map(|path| path.to_string_lossy().into_owned()),
        }
    }
}

pub fn execute_doctor_command(request: DoctorRequest) -> Result<DoctorReport> {
    let report = build_doctor_report(request);
    clear_local_state_warnings();
    report
}

fn build_doctor_report(request: DoctorRequest) -> Result<DoctorReport> {
    let DoctorRequest {
        workspaces,
        local_state,
        member_handle,
        ci,
    } = request;
    let WorkspaceTargets {
        resolutions: workspaces,
        mut targets,
        failures,
    } = merge_workspace_targets(workspaces);
    let local_target = targets.len();
    targets.push(build_local_state_target(&local_state));
    let key_source = select_key_source(&ci);
    let mut report = DoctorReport::new(targets, count_opened_workspaces(&workspaces));
    report.select_target(local_target);
    let local = collect_local_state(&mut report, &local_state, &member_handle, key_source);
    for (index, resolution) in workspaces.iter().enumerate() {
        report.select_target(index);
        let identity_failures = failures.iter().filter(|(target, _)| *target == index);
        report.extend(identity_failures.map(|(_, error)| {
            let kind = WorkspaceIssue::IdentityUnknown;
            build_inspection_failure("workspace.identity", kind, "workspace", error)
        }));
        collect_workspace(&mut report, resolution, local.as_ref());
    }
    report.select_target(local_target);
    report.extend(ci::check_ci_readiness(ci));
    Ok(report)
}

fn build_local_state_target(local_state: &Result<LocalStateSession>) -> DoctorTarget {
    DoctorTarget {
        kind: DoctorTargetKind::LocalState,
        sources: Vec::new(),
        path: local_state
            .as_ref()
            .ok()
            .map(|state| state.base_dir().to_string_lossy().into_owned()),
    }
}

/// A key from the environment replaces the keystore for the whole diagnosis.
fn select_key_source(ci: &ci::DoctorCiReadiness) -> KeySource {
    match ci {
        ci::DoctorCiReadiness::Inactive => KeySource::Keystore,
        ci::DoctorCiReadiness::Active { .. } => KeySource::Environment,
    }
}

fn count_opened_workspaces(workspaces: &[DoctorWorkspaceResolution]) -> usize {
    workspaces
        .iter()
        .filter(|resolution| matches!(resolution, DoctorWorkspaceResolution::Selection { .. }))
        .count()
}

struct WorkspaceTargets {
    resolutions: Vec<DoctorWorkspaceResolution>,
    targets: Vec<DoctorTarget>,
    failures: Vec<(usize, Error)>,
}

fn find_duplicate_workspace(
    inputs: &[DoctorWorkspaceResolution],
    input: &DoctorWorkspaceResolution,
) -> Result<Option<usize>> {
    let DoctorWorkspaceResolution::Selection { access, .. } = input else {
        return Ok(None);
    };
    for (index, existing) in inputs.iter().enumerate() {
        if let DoctorWorkspaceResolution::Selection { access: other, .. } = existing {
            if access.same_directory(other)? {
                return Ok(Some(index));
            }
        }
    }
    Ok(None)
}

fn merge_workspace_targets(inputs: Vec<DoctorWorkspaceResolution>) -> WorkspaceTargets {
    let mut resolutions: Vec<DoctorWorkspaceResolution> = Vec::new();
    let mut targets: Vec<DoctorTarget> = Vec::new();
    let mut failures = Vec::new();
    for input in inputs {
        let duplicate = match find_duplicate_workspace(&resolutions, &input) {
            Ok(duplicate) => duplicate,
            Err(error) => {
                failures.push((targets.len(), error));
                None
            }
        };
        let target = input.target();
        if let Some(index) = duplicate {
            targets[index].sources.extend(target.sources);
            if target.kind == DoctorTargetKind::GlobalWorkspace {
                targets[index].kind = target.kind;
                resolutions[index] = input;
            }
        } else {
            targets.push(target);
            resolutions.push(input);
        }
    }
    WorkspaceTargets {
        resolutions,
        targets,
        failures,
    }
}

fn collect_local_state(
    report: &mut DoctorReport,
    local_state: &Result<LocalStateSession>,
    member_handle: &Result<Option<String>>,
    key_source: KeySource,
) -> Option<local_state::LocalStateDiagnostics> {
    report.extend(member_handle.as_ref().err().map(|error| {
        let kind = DeviceIssue::OwnerSettingUnreadable;
        build_inspection_failure("local_state.owner.resolve", kind, "local state", error)
    }));
    let session = match local_state {
        Ok(session) => session,
        Err(error) => {
            report.extend([build_local_state_resolution_failure(error)]);
            return None;
        }
    };
    match local_state::check_local_state(session, member_handle, key_source) {
        Ok(mut local) => {
            report.extend(std::mem::take(&mut local.checks));
            report.extend(local_state::check_trust_store(
                session.base_dir(),
                &mut local,
                key_source,
            ));
            Some(local)
        }
        Err(error) => {
            report.extend([build_inspection_failure(
                "local_state.inspect",
                DeviceIssue::LocalStateUninspectable,
                "local state",
                &error,
            )]);
            None
        }
    }
}

/// A local state root that could not be resolved names the route out of an
/// unsafe path when the failure came from the filesystem.
fn build_local_state_resolution_failure(error: &Error) -> DoctorCheck {
    let check = build_inspection_failure(
        "local_state.resolve",
        DeviceIssue::LocalStateUnresolvable,
        "local state",
        error,
    );
    if matches!(error.kind(), ErrorKind::Io | ErrorKind::InvalidOperation) {
        return check.with_rule(
            error
                .recovery()
                .or_else(|| error.rule())
                .or(Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY)),
        );
    }
    check
}

fn collect_workspace(
    report: &mut DoctorReport,
    resolution: &DoctorWorkspaceResolution,
    local: Option<&local_state::LocalStateDiagnostics>,
) {
    let mut state = workspace::check_workspace(resolution);
    report.extend(std::mem::take(&mut state.checks));
    let Some(directory) = state.scoped_workspace() else {
        return;
    };
    extend_diagnostic_result(
        report,
        ("members.inspect", "members"),
        MemberIssue::MembersUninspectable,
        members::check_members(directory),
    );
    let approvals =
        local.and_then(|local| Some((local.owner.as_ref()?, local.approvals.known_keys()?)));
    if let Some((owner, known_keys)) = approvals {
        extend_diagnostic_result(
            report,
            ("trust.inspect", "member approvals"),
            MemberIssue::ApprovalsUninspectable,
            local_state::check_active_member_approvals(directory, owner.as_str(), known_keys),
        );
    }
    extend_diagnostic_result(
        report,
        ("artifacts.inspect", "artifacts"),
        SecretIssue::ArtifactsUninspectable,
        artifacts::check_artifacts(directory),
    );
}

/// Add a diagnosis's checks, or the failure of its entry point under `(id, scope)`.
fn extend_diagnostic_result(
    report: &mut DoctorReport,
    (id, scope): (&'static str, &str),
    kind: impl Into<DoctorIssueKind>,
    checks: Result<Vec<DoctorCheck>>,
) {
    match checks {
        Ok(checks) => report.extend(checks),
        Err(error) => report.extend([build_inspection_failure(id, kind, scope, &error)]),
    }
}

/// Report that a diagnosis could not get past its entry point; whatever it
/// would have checked after that point goes unchecked.
fn build_inspection_failure(
    id: &'static str,
    kind: impl Into<DoctorIssueKind>,
    scope: &str,
    error: &Error,
) -> DoctorCheck {
    DoctorCheck::issue(
        id,
        kind,
        DoctorSubject::General(scope.to_string()),
        "Diagnostic input or inspection failed",
    )
    .with_reason(error.format_user_message())
    .with_rule(error.recovery().or_else(|| error.rule()))
}

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_test.rs"]
mod service_doctor_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_classification_test.rs"]
mod service_doctor_classification_test;
