// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Read-only diagnostics for independently resolved workspace and local state targets.
//! Preserves partial failures and reuses the caller's opened workspace capabilities.

pub mod action;
mod approval;
pub mod catalog;
pub mod ci;
mod device;
mod diagnosis;
mod files;
pub mod finding;
pub mod issues;
mod key;
mod local;
mod members;
pub mod reader;
mod remedy;
mod secrets;
pub mod summary;
pub mod types;
mod workspace;

use std::path::{Path, PathBuf};

use self::action::CommandOptions;
use self::diagnosis::{collect_workspace, WorkspaceContext};
use self::issues::{assemble_issues, derive_overall_state, AssemblyInput};
use self::local::{collect_local_state, LocalInput, LocalReading};
use self::reader::WorkspaceView;
use self::summary::{build_key_summary, summarize_device, summarize_workspace};
use self::types::{DoctorCheckLog, DoctorReport, DoctorTarget, DoctorTargetKind};
use self::workspace::build_identity_unknown_check;
use crate::service::config::LocalStateSession;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::warning::clear_local_state_warnings;
use crate::{Error, Result};

pub struct DoctorRequest {
    pub local_state: Result<LocalStateSession>,
    pub workspaces: Vec<DoctorWorkspaceResolution>,
    pub member_handle: Result<Option<String>>,
    pub ci: ci::DoctorCiReadiness,
    /// KAPSARO_STRICT_KEY_CHECKING as the caller read it, in either key mode.
    pub strict_key_checking: ci::DoctorStrictKeyChecking,
    pub selection: DoctorSelection,
    /// Whether `kapsaro init`, run from the same place with the same
    /// options, would find where to create the workspace.
    ///
    /// The caller answers it by resolving init's target the way init does:
    /// the workspace named by option, environment or configuration when one
    /// is, and otherwise the place init picks from the working directory,
    /// which outside a Git repository there is none of. `kapsaro init` is
    /// offered only when the answer is yes.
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
            .field("strict_key_checking", &self.strict_key_checking)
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
        strict_key_checking,
        selection,
        workspace_creatable,
        current_dir,
    } = request;
    let mut merged = merge_workspace_targets(workspaces);
    let local_target = merged.targets.len();
    merged.targets.push(build_local_state_target(&local_state));
    let mut log = DoctorCheckLog::new();
    log.select_target(local_target);
    let local = collect_local_state(
        &mut log,
        LocalInput {
            local_state: &local_state,
            member_handle: &member_handle,
            ci: &ci,
            strict: &strict_key_checking,
            global_roots: merged.collect_global_roots(),
        },
    );
    let views = collect_workspaces(&mut log, &merged, &local);
    let parts = ReportParts {
        workspaces_opened: count_opened_workspaces(&merged.resolutions),
        targets: merged.targets,
        local_target,
        options: CommandOptions::derive(&selection, current_dir.as_deref()),
        workspace_creatable,
    };
    Ok(assemble_report(log, parts, views, &local))
}

/// Diagnose every workspace target, filing each target's checks under it.
fn collect_workspaces(
    log: &mut DoctorCheckLog,
    merged: &WorkspaceTargets,
    local: &LocalReading,
) -> Vec<WorkspaceView> {
    let context = WorkspaceContext::new(local);
    let mut views = Vec::new();
    for (index, resolution) in merged.resolutions.iter().enumerate() {
        log.select_target(index);
        let identity_failures = (merged.failures.iter()).filter(|(target, _)| *target == index);
        log.extend(identity_failures.map(|(_, error)| build_identity_unknown_check(error)));
        let global = merged.targets[index].kind == DoctorTargetKind::GlobalWorkspace;
        views.extend(collect_workspace(
            log,
            resolution,
            (index, global),
            &context,
        ));
    }
    views
}

/// Everything about the run the report needs besides its checks and readings.
struct ReportParts {
    targets: Vec<DoctorTarget>,
    local_target: usize,
    workspaces_opened: usize,
    options: CommandOptions,
    workspace_creatable: bool,
}

/// Read the collected checks for this reader and sum them up.
fn assemble_report(
    log: DoctorCheckLog,
    parts: ReportParts,
    views: Vec<WorkspaceView>,
    local: &LocalReading,
) -> DoctorReport {
    let checks = log.into_checks();
    let reader = build_key_summary(local);
    let (issues, notes) = assemble_issues(&AssemblyInput {
        checks: &checks,
        local_target: parts.local_target,
        reader: &reader,
        views: &views,
        options: &parts.options,
        workspace_creatable: parts.workspace_creatable,
        key_usable: local.key_usable,
    });
    let state = derive_overall_state(&issues, parts.workspaces_opened, &views, &reader);
    DoctorReport {
        targets: parts.targets,
        device: summarize_device(local.home.clone(), &checks),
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

impl WorkspaceTargets {
    /// The global workspaces that opened, whose trees workspace.files judges.
    fn collect_global_roots(&self) -> Vec<&Path> {
        (self.resolutions.iter())
            .filter_map(|resolution| match resolution {
                DoctorWorkspaceResolution::Selection { access, .. }
                    if access.kind() == WorkspaceKind::Global =>
                {
                    Some(access.path())
                }
                _ => None,
            })
            .collect()
    }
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

/// Join the lines of an error message into clauses of the one line a detail
/// is shown on, leaving out the source excerpt a parse error quotes.
fn format_one_line(message: &str) -> String {
    let clauses: Vec<&str> = (message.lines())
        .filter(|line| !is_source_excerpt(line))
        .map(|line| line.trim().trim_end_matches('.'))
        .filter(|line| !line.is_empty())
        .collect();
    clauses.join("; ")
}

/// A line of the quoted source a parse error points into, such as `2 | foo`
/// or the `|    ^` beneath it.
fn is_source_excerpt(line: &str) -> bool {
    let rest = line
        .trim_start()
        .trim_start_matches(|c: char| c.is_ascii_digit());
    rest.trim_start().starts_with('|')
}

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_fixtures.rs"]
pub(crate) mod service_doctor_fixtures;

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_scenario_test.rs"]
mod service_doctor_scenario_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_test.rs"]
mod service_doctor_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_classification_test.rs"]
mod service_doctor_classification_test;

#[cfg(test)]
#[path = "../../tests/unit/internal/service_doctor_report_test.rs"]
mod service_doctor_report_test;
