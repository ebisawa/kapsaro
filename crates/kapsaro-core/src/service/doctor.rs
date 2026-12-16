// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Read-only diagnostics for independently resolved workspace and local state targets.
//! Preserves partial failures and reuses the caller's opened workspace capabilities.

pub mod action;
pub mod artifacts;
pub mod ci;
pub mod finding;
pub mod issues;
pub mod local_state;
pub mod members;
pub mod reader;
mod remedy;
pub mod summary;
pub mod types;
pub mod workspace;

use std::path::PathBuf;

use self::action::CommandOptions;
use self::artifacts::{EnvKeyApprovals, EnvKeyReader};
use self::finding::{DeviceIssue, DoctorIssueKind, MemberIssue, SecretIssue, WorkspaceIssue};
use self::issues::{assemble_issues, derive_overall_state, AssemblyInput};
use self::local_state::{ApprovalBasis, KeySource, LocalStateDiagnostics};
use self::reader::{derive_reader_role, MemberRoster, ReaderRole, WorkspaceView};
use self::summary::{build_key_summary, summarize_device, summarize_workspace, DoctorKeySummary};
use self::types::{
    DoctorCheck, DoctorCheckLog, DoctorReport, DoctorSubject, DoctorTarget, DoctorTargetKind,
};
use crate::error::codes::LOCAL_STATE_PATH_UNSAFE_RECOVERY;
use crate::service::config::LocalStateSession;
use crate::service::trust::KnownKeyReview;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::anchor::AnchoredDir;
use crate::support::warning::clear_local_state_warnings;
use crate::{Error, ErrorKind, Result};

pub struct DoctorRequest {
    pub local_state: Result<LocalStateSession>,
    pub workspaces: Vec<DoctorWorkspaceResolution>,
    pub member_handle: Result<Option<String>>,
    pub ci: ci::DoctorCiReadiness,
    pub selection: DoctorSelection,
    /// Whether `kapsaro init`, run from the same place with no workspace
    /// option, finds where to create the workspace. Outside a Git repository
    /// it does not, so it is not offered there.
    pub workspace_creatable: bool,
    /// The working directory the caller started in. Paths in the offered
    /// commands are spelled against it, and in full when it is absent.
    pub current_dir: Option<PathBuf>,
}

/// The targets the caller named on its command line.
///
/// Every kapsaro command the report offers repeats them, so that the command,
/// copied and run, acts on what was diagnosed. Targets taken from the
/// environment are left out: a copied command runs in that same environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DoctorSelection {
    pub home: Option<PathBuf>,
    pub member_handle: Option<String>,
    pub workspace: Option<PathBuf>,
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
            .field("selection", &self.selection)
            .field("workspace_creatable", &self.workspace_creatable)
            .field("current_dir", &self.current_dir)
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
        selection,
        workspace_creatable,
        current_dir,
    } = request;
    let mut merged = merge_workspace_targets(workspaces);
    let local_target = merged.targets.len();
    merged.targets.push(build_local_state_target(&local_state));
    let mut log = DoctorCheckLog::new();
    log.select_target(local_target);
    let key_source = select_key_source(&ci);
    let owner = select_diagnostic_owner(&ci, member_handle);
    let local = collect_local_state(&mut log, &local_state, &owner, key_source);
    let reader = build_key_summary(local.as_ref(), &ci);
    let env_key = build_env_key_reader(&ci, local.as_ref());
    let context = WorkspaceContext {
        local: local.as_ref(),
        reader: &reader,
        env_key: env_key.as_ref(),
    };
    let views = collect_workspaces(&mut log, &merged, &context);
    log.select_target(local_target);
    log.extend(ci::check_ci_readiness(ci));
    let parts = ReportParts {
        workspaces_opened: count_opened_workspaces(&merged.resolutions),
        targets: merged.targets,
        local_target,
        home: local_state.ok().map(|state| state.base_dir().to_path_buf()),
        options: CommandOptions::derive(&selection, current_dir.as_deref()),
        workspace_creatable,
    };
    Ok(assemble_report(log, parts, views, reader))
}

/// Diagnose every workspace target, filing each target's checks under it.
fn collect_workspaces(
    log: &mut DoctorCheckLog,
    merged: &WorkspaceTargets,
    context: &WorkspaceContext<'_>,
) -> Vec<WorkspaceView> {
    let mut views = Vec::new();
    for (index, resolution) in merged.resolutions.iter().enumerate() {
        log.select_target(index);
        let identity_failures = merged
            .failures
            .iter()
            .filter(|(target, _)| *target == index);
        log.extend(identity_failures.map(|(_, error)| {
            let kind = WorkspaceIssue::IdentityUnknown;
            build_inspection_failure("workspace.identity", kind, "workspace", error)
        }));
        let target = (index, &merged.targets[index]);
        views.extend(collect_workspace(log, resolution, target, context));
    }
    views
}

/// Everything about the run the report needs besides its checks and readings.
struct ReportParts {
    targets: Vec<DoctorTarget>,
    local_target: usize,
    workspaces_opened: usize,
    home: Option<PathBuf>,
    options: CommandOptions,
    workspace_creatable: bool,
}

/// Read the collected checks for this reader and sum them up.
fn assemble_report(
    log: DoctorCheckLog,
    parts: ReportParts,
    views: Vec<WorkspaceView>,
    reader: DoctorKeySummary,
) -> DoctorReport {
    let checks = log.into_checks();
    let (issues, notes) = assemble_issues(&AssemblyInput {
        checks: &checks,
        local_target: parts.local_target,
        reader: &reader,
        views: &views,
        options: &parts.options,
        workspace_creatable: parts.workspace_creatable,
    });
    let state = derive_overall_state(&issues, parts.workspaces_opened, &views, &reader);
    DoctorReport {
        targets: parts.targets,
        device: summarize_device(parts.home, &checks),
        workspaces: (views.iter())
            .map(|view| summarize_workspace(view, &reader))
            .collect(),
        checks,
        issues,
        notes,
        key: reader,
        state,
    }
}

/// The key from the environment, for judging which stores it reads, when it loaded.
fn build_env_key_reader(
    ci: &ci::DoctorCiReadiness,
    local: Option<&LocalStateDiagnostics>,
) -> Option<EnvKeyReader> {
    let ci::DoctorCiReadiness::Active {
        strict_key_checking,
        env_key: Ok(identity),
    } = ci
    else {
        return None;
    };
    let known_key_review = match strict_key_checking {
        ci::DoctorStrictKeyChecking::Disabled => KnownKeyReview::Skipped,
        _ => KnownKeyReview::Required,
    };
    Some(EnvKeyReader {
        member_handle: identity.member_handle.clone(),
        kid: identity.kid.clone(),
        known_key_review,
        approvals: select_env_key_approvals(local),
    })
}

/// The local trust store a read with the environment key would load.
///
/// A runner with a verified store reads with the approvals it holds, and a
/// runner without one has approved nobody. A store that could not be verified,
/// or local state that could not be inspected, leaves the approvals unknown.
fn select_env_key_approvals(local: Option<&LocalStateDiagnostics>) -> EnvKeyApprovals {
    match local.map(|local| &local.approvals) {
        Some(ApprovalBasis::Verified(store)) => EnvKeyApprovals::Loaded(Some(store.clone())),
        Some(ApprovalBasis::NoTrustStore | ApprovalBasis::NotUsed) => EnvKeyApprovals::Loaded(None),
        Some(ApprovalBasis::Unavailable) | None => EnvKeyApprovals::Unknown,
    }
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

/// The member whose local trust store the diagnosis reads.
///
/// A key from the environment is read with the trust store of that key's own
/// member, as the read path does, so the handle the caller gave is set aside.
fn select_diagnostic_owner(
    ci: &ci::DoctorCiReadiness,
    member_handle: Result<Option<String>>,
) -> Result<Option<String>> {
    match ci {
        ci::DoctorCiReadiness::Active {
            env_key: Ok(identity),
            ..
        } => Ok(Some(identity.member_handle.clone())),
        _ => member_handle,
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
    log: &mut DoctorCheckLog,
    local_state: &Result<LocalStateSession>,
    member_handle: &Result<Option<String>>,
    key_source: KeySource,
) -> Option<local_state::LocalStateDiagnostics> {
    log.extend(member_handle.as_ref().err().map(|error| {
        let kind = DeviceIssue::OwnerSettingUnreadable;
        build_inspection_failure("local_state.owner.resolve", kind, "local state", error)
    }));
    let session = match local_state {
        Ok(session) => session,
        Err(error) => {
            log.extend([build_local_state_resolution_failure(error)]);
            return None;
        }
    };
    match local_state::check_local_state(session, member_handle, key_source) {
        Ok(mut local) => {
            log.extend(std::mem::take(&mut local.checks));
            log.extend(local_state::check_trust_store(
                session.base_dir(),
                &mut local,
                key_source,
            ));
            Some(local)
        }
        Err(error) => {
            log.extend([build_inspection_failure(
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

/// What diagnosing each workspace target reads besides the workspace itself.
struct WorkspaceContext<'a> {
    local: Option<&'a LocalStateDiagnostics>,
    reader: &'a DoctorKeySummary,
    env_key: Option<&'a EnvKeyReader>,
}

/// Diagnose one workspace target, and describe it for the reader when its
/// members could be read.
fn collect_workspace(
    log: &mut DoctorCheckLog,
    resolution: &DoctorWorkspaceResolution,
    target: (usize, &DoctorTarget),
    context: &WorkspaceContext<'_>,
) -> Option<WorkspaceView> {
    let mut state = workspace::check_workspace(resolution);
    log.extend(std::mem::take(&mut state.checks));
    let directory = state.scoped_workspace()?;
    let roster = record_diagnosis(
        log,
        ("members.inspect", "members"),
        MemberIssue::MembersUninspectable,
        members::check_members(directory).map(|members| (members.checks, members.roster)),
    );
    let reader = context.reader;
    let role = (roster.as_ref())
        .map(|roster| derive_reader_role(reader.source, reader.kid.as_deref(), roster));
    collect_member_approvals(log, directory, context, role);
    let artifacts = record_diagnosis(
        log,
        ("artifacts.inspect", "artifacts"),
        SecretIssue::ArtifactsUninspectable,
        artifacts::check_artifacts(directory, context.env_key).map(|found| {
            let stores = (found.discovered, found.stores);
            (found.checks, stores)
        }),
    );
    let found = artifacts.unwrap_or_default();
    Some(build_workspace_view(target, (roster?, role?), found))
}

/// Judge the reader's approval of the active members.
///
/// A reader waiting to join is accepted by the active members rather than the
/// other way round, so their approvals are judged once they have joined.
fn collect_member_approvals(
    log: &mut DoctorCheckLog,
    directory: &AnchoredDir,
    context: &WorkspaceContext<'_>,
    role: Option<ReaderRole>,
) {
    if role == Some(ReaderRole::Incoming) {
        log.extend([local_state::build_incoming_reader_approval_check()]);
        return;
    }
    let approvals = context
        .local
        .and_then(|local| Some((local.owner.as_ref()?, local.approvals.known_keys()?)));
    if let Some((owner, known_keys)) = approvals {
        let checks =
            local_state::check_active_member_approvals(directory, owner.as_str(), known_keys);
        let checks = checks.map(|checks| (checks, ()));
        let id = ("trust.inspect", "member approvals");
        record_diagnosis(log, id, MemberIssue::ApprovalsUninspectable, checks);
    }
}

fn build_workspace_view(
    (target, descriptor): (usize, &DoctorTarget),
    (roster, role): (MemberRoster, ReaderRole),
    (discovered, stores): (usize, Vec<artifacts::StoreFacts>),
) -> WorkspaceView {
    WorkspaceView {
        target,
        role,
        roster,
        discovered,
        stores,
        global: descriptor.kind == DoctorTargetKind::GlobalWorkspace,
    }
}

/// Add a diagnosis's checks and keep what it found, or record the failure of
/// its entry point under `(id, scope)`.
fn record_diagnosis<T>(
    log: &mut DoctorCheckLog,
    (id, scope): (&'static str, &str),
    kind: impl Into<DoctorIssueKind>,
    diagnosis: Result<(Vec<DoctorCheck>, T)>,
) -> Option<T> {
    match diagnosis {
        Ok((checks, found)) => {
            log.extend(checks);
            Some(found)
        }
        Err(error) => {
            log.extend([build_inspection_failure(id, kind, scope, &error)]);
            None
        }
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

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_report_test.rs"]
mod service_doctor_report_test;
