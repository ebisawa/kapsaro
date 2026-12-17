// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The area list of a doctor JSON report, each area with its status, summary and issue numbers.
//! Key and device describe local state once; members and secrets describe each workspace.

use serde::Serialize;

use super::{area_name, severity_name};
use kapsaro_core::api::doctor::types::{
    DoctorArea, DoctorDeviceSummary, DoctorKeySource, DoctorKeySummary, DoctorMemberKey,
    DoctorReport, DoctorWorkspaceSummary, MemberRoster, ReaderRole, RosterMember,
};

#[derive(Serialize)]
pub(super) struct AreaOutput<'a> {
    area: &'static str,
    workspace: Option<usize>,
    status: &'static str,
    /// Absent for an area that has issues but nothing the report sums up.
    summary: Option<SummaryOutput<'a>>,
    /// The issues the area points at: its own, those of the checks that kept
    /// its checks from running, and those on the reader's standing it waits
    /// on, so one issue may sit in several areas.
    issues: Vec<usize>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum SummaryOutput<'a> {
    Key(KeySummaryOutput<'a>),
    Device(DeviceSummaryOutput),
    Members(MembersSummaryOutput<'a>),
    Secrets(SecretsSummaryOutput<'a>),
}

#[derive(Serialize)]
struct KeySummaryOutput<'a> {
    source: &'static str,
    member_handle: Option<&'a str>,
    kid: Option<&'a str>,
    expires_at: Option<&'a str>,
    days_remaining: Option<i64>,
}

#[derive(Serialize)]
struct DeviceSummaryOutput {
    home: Option<String>,
    owner_only: Option<bool>,
}

#[derive(Serialize)]
struct MembersSummaryOutput<'a> {
    active: Vec<RosterMemberOutput<'a>>,
    incoming: Vec<RosterMemberOutput<'a>>,
}

#[derive(Serialize)]
struct RosterMemberOutput<'a> {
    member_handle: &'a str,
    kid: &'a str,
    fingerprint: Option<&'a str>,
}

#[derive(Serialize)]
struct SecretsSummaryOutput<'a> {
    stores: usize,
    /// Stores some active members cannot read, with those members.
    unreadable: Vec<StoreReadersOutput<'a>>,
    /// How many stores the environment key reads, in environment-key mode.
    env_key_readable: Option<usize>,
}

#[derive(Serialize)]
struct StoreReadersOutput<'a> {
    store: &'a str,
    members: Vec<MemberKeyOutput<'a>>,
}

#[derive(Serialize)]
struct MemberKeyOutput<'a> {
    member_handle: &'a str,
    kid: &'a str,
}

/// Every area the report has something to say about: key and device once,
/// members and secrets for each opened workspace, any other area an issue is
/// filed under, so that every issue sits in its own area, and any area whose
/// checks another area's issue kept from running.
pub(super) fn build_areas(report: &DoctorReport) -> Vec<AreaOutput<'_>> {
    let mut slots = vec![(DoctorArea::Key, None), (DoctorArea::Device, None)];
    for summary in report.workspaces() {
        let workspace = Some(summary.workspace);
        slots.extend([
            (DoctorArea::Members, workspace),
            (DoctorArea::Secrets, workspace),
        ]);
    }
    let filed = (report.issues().iter()).map(|issue| (issue.area(), issue.workspace));
    let blocked = (report.checks().iter())
        .filter(|check| check.points_at_issue())
        .map(|check| (check.area(), report.workspace_of(check)));
    for slot in filed.chain(blocked) {
        if !slots.contains(&slot) {
            slots.push(slot);
        }
    }
    slots.sort_by_key(|(area, workspace)| (*workspace, area_rank(*area)));
    (slots.into_iter())
        .map(|(area, workspace)| build_area(report, area, workspace))
        .collect()
}

fn build_area(report: &DoctorReport, area: DoctorArea, workspace: Option<usize>) -> AreaOutput<'_> {
    let awaited = report.area_awaited_issues(area, workspace);
    let mut issues: Vec<usize> = (report.area_issues(area, workspace).into_iter())
        .chain(awaited)
        .map(|issue| issue.number)
        .collect();
    issues.sort_unstable();
    issues.dedup();
    let status = (report.area_severity(area, workspace)).map_or("ok", severity_name);
    AreaOutput {
        area: area_name(area),
        workspace,
        status,
        summary: build_summary(report, area, workspace),
        issues,
    }
}

fn build_summary(
    report: &DoctorReport,
    area: DoctorArea,
    workspace: Option<usize>,
) -> Option<SummaryOutput<'_>> {
    let opened =
        || (report.workspaces().iter()).find(|summary| Some(summary.workspace) == workspace);
    match area {
        DoctorArea::Key => Some(SummaryOutput::Key(build_key_summary(report.key()))),
        DoctorArea::Device => Some(SummaryOutput::Device(build_device_summary(report.device()))),
        DoctorArea::Members => {
            opened().map(|summary| SummaryOutput::Members(build_members_summary(&summary.members)))
        }
        DoctorArea::Secrets => {
            opened().map(|summary| SummaryOutput::Secrets(build_secrets_summary(summary)))
        }
        DoctorArea::Workspace => None,
    }
}

fn build_key_summary(key: &DoctorKeySummary) -> KeySummaryOutput<'_> {
    KeySummaryOutput {
        source: match key.source {
            DoctorKeySource::Keystore => "keystore",
            DoctorKeySource::Environment => "environment",
        },
        member_handle: key.member_handle.as_deref(),
        kid: key.kid.as_deref(),
        expires_at: key.expiry.as_ref().map(|expiry| expiry.expires_at.as_str()),
        days_remaining: key.expiry.as_ref().map(|expiry| expiry.days_remaining),
    }
}

fn build_device_summary(device: &DoctorDeviceSummary) -> DeviceSummaryOutput {
    DeviceSummaryOutput {
        home: (device.home.as_ref()).map(|home| home.to_string_lossy().into_owned()),
        owner_only: device.owner_only,
    }
}

fn build_members_summary(roster: &MemberRoster) -> MembersSummaryOutput<'_> {
    MembersSummaryOutput {
        active: build_roster_members(&roster.active),
        incoming: build_roster_members(&roster.incoming),
    }
}

fn build_roster_members(members: &[RosterMember]) -> Vec<RosterMemberOutput<'_>> {
    (members.iter())
        .map(|member| RosterMemberOutput {
            member_handle: &member.key.member_handle,
            kid: &member.key.kid,
            fingerprint: member.fingerprint.as_deref(),
        })
        .collect()
}

fn build_secrets_summary(summary: &DoctorWorkspaceSummary) -> SecretsSummaryOutput<'_> {
    let secrets = &summary.secrets;
    SecretsSummaryOutput {
        stores: secrets.stores,
        unreadable: (secrets.unreadable.iter())
            .map(|entry| StoreReadersOutput {
                store: &entry.store,
                members: entry.members.iter().map(build_member_key).collect(),
            })
            .collect(),
        env_key_readable: (summary.role == ReaderRole::Ci).then_some(secrets.readable),
    }
}

fn build_member_key(member: &DoctorMemberKey) -> MemberKeyOutput<'_> {
    MemberKeyOutput {
        member_handle: &member.member_handle,
        kid: &member.kid,
    }
}

/// The order areas are listed in within one workspace or local state.
fn area_rank(area: DoctorArea) -> u8 {
    match area {
        DoctorArea::Key => 0,
        DoctorArea::Device => 1,
        DoctorArea::Workspace => 2,
        DoctorArea::Members => 3,
        DoctorArea::Secrets => 4,
    }
}
