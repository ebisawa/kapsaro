// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! JSON rendering for the doctor command, in the kapsaro-doctor/2 format.
//! Lays out the reader, workspaces, areas, numbered issues, notes and every check of one report.

mod area;
mod check;
mod code;
mod issue;
mod subject;
mod wording;

use serde::Serialize;

use self::area::{build_areas, AreaOutput};
use self::check::{build_checks, CheckOutput};
use self::issue::{build_issues, build_notes, IssueOutput, NoteOutput};
use crate::cli::common::output::json::print_json_output;
use kapsaro_core::api::doctor::types::{
    DoctorArea, DoctorReport, DoctorTargetKind, OverallState, ReaderRole, Severity,
};
use kapsaro_core::api::doctor::DoctorWorkspaceSource;
use kapsaro_core::Result;

const FORMAT: &str = "kapsaro-doctor/2";

#[derive(Serialize)]
struct DoctorReportOutput<'a> {
    format: &'static str,
    status: &'static str,
    exit_code: i32,
    reader: ReaderOutput<'a>,
    workspaces: Vec<WorkspaceOutput<'a>>,
    areas: Vec<AreaOutput<'a>>,
    issues: Vec<IssueOutput<'a>>,
    notes: Vec<NoteOutput<'a>>,
    checks: Vec<CheckOutput<'a>>,
}

#[derive(Serialize)]
struct ReaderOutput<'a> {
    member_handle: Option<&'a str>,
    kid: Option<&'a str>,
}

#[derive(Serialize)]
struct WorkspaceOutput<'a> {
    /// The number checks, areas, issues and notes name this workspace by.
    id: usize,
    kind: &'static str,
    path: Option<&'a str>,
    /// How the workspace was selected. A workspace selected on the regular side
    /// that is also the global one has kind global and the regular source.
    source: Option<&'static str>,
    /// The reader's standing, when the workspace's members could be read.
    role: Option<&'static str>,
}

pub(crate) fn print_doctor_report(report: &DoctorReport) -> Result<()> {
    let key = report.key();
    let output = DoctorReportOutput {
        format: FORMAT,
        status: state_name(report.overall_state()),
        exit_code: report.exit_code(),
        reader: ReaderOutput {
            member_handle: key.member_handle.as_deref(),
            kid: key.kid.as_deref(),
        },
        workspaces: build_workspaces(report),
        areas: build_areas(report),
        issues: build_issues(report),
        notes: build_notes(report),
        checks: build_checks(report),
    };
    print_json_output(&output)
}

/// Every workspace target, whether or not it was opened, since checks and
/// issues about a missing or failed workspace name it too.
fn build_workspaces(report: &DoctorReport) -> Vec<WorkspaceOutput<'_>> {
    (report.targets().iter().enumerate())
        .filter_map(|(id, target)| {
            let kind = match target.kind {
                DoctorTargetKind::Workspace => "project",
                DoctorTargetKind::GlobalWorkspace => "global",
                DoctorTargetKind::LocalState => return None,
            };
            let role = (report.workspaces().iter())
                .find(|summary| summary.workspace == id)
                .map(|summary| role_name(summary.role));
            Some(WorkspaceOutput {
                id,
                kind,
                path: target.path.as_deref(),
                source: target.sources.first().copied().map(source_name),
                role,
            })
        })
        .collect()
}

fn state_name(state: OverallState) -> &'static str {
    match state {
        OverallState::Ready => "ready",
        OverallState::ReadyWithActions(_) => "ready_with_actions",
        OverallState::PartlyReady => "partly_ready",
        OverallState::Waiting => "waiting",
        OverallState::NotReady => "not_ready",
        OverallState::NoWorkspace => "no_workspace",
    }
}

fn role_name(role: ReaderRole) -> &'static str {
    match role {
        ReaderRole::Active => "active",
        ReaderRole::Incoming => "incoming",
        ReaderRole::NonMember => "non_member",
        ReaderRole::Ci => "ci",
    }
}

fn source_name(source: DoctorWorkspaceSource) -> &'static str {
    match source {
        DoctorWorkspaceSource::Cli => "cli",
        DoctorWorkspaceSource::Environment => "environment",
        DoctorWorkspaceSource::Config => "config",
        DoctorWorkspaceSource::AutoDetect => "current_directory",
        DoctorWorkspaceSource::Global => "home",
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::MustFix => "must_fix",
        Severity::ToDo => "to_do",
        Severity::Waiting => "waiting",
    }
}

fn area_name(area: DoctorArea) -> &'static str {
    match area {
        DoctorArea::Key => "key",
        DoctorArea::Members => "members",
        DoctorArea::Secrets => "secrets",
        DoctorArea::Device => "device",
        DoctorArea::Workspace => "workspace",
    }
}
