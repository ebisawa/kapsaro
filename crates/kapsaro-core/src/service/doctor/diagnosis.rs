// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Runs the workspace.*, members.*, secrets.* and store.* checks of one workspace target in prerequisite order.
//! The members are read once and the stores once; every later check of the target uses those readings.

use std::collections::BTreeMap;

use crate::feature::trust::judgment::SelfTrustSet;
use crate::model::public_key::PublicKey;
use crate::support::fs::anchor::AnchoredDir;

use super::approval::{check_members_approval, ApprovalInput, ApprovalReading};
use super::catalog::CheckId;
use super::local::LocalReading;
use super::members::{
    check_members_expiry, check_members_files, check_members_github, check_members_incoming,
    check_members_key_kinds, check_members_present, check_members_reader, check_members_unique,
    derive_unknown_role, index_active_members, MemberFiles, ReaderKey,
};
use super::reader::{ReaderRole, StoreFacts, WorkspaceView};
use super::secrets::{
    check_secrets_listing, check_store_algorithms, check_store_disclosure, check_store_integrity,
    check_store_reader, check_store_recipients, check_store_signer, record_unread_store,
    StoreReaderInput,
};
use super::store::StoreReading;
use super::types::{DoctorCheckLog, DoctorSubject, Gate};
use super::workspace::{
    check_workspace_files, check_workspace_gitless, check_workspace_layout, check_workspace_target,
    TargetReading,
};
use super::DoctorWorkspaceResolution;

/// What every workspace target's checks read from local state.
pub(super) struct WorkspaceContext<'a> {
    local: &'a LocalReading,
}

impl<'a> WorkspaceContext<'a> {
    pub(super) fn new(local: &'a LocalReading) -> Self {
        Self { local }
    }

    fn reader(&self) -> ReaderKey<'_> {
        ReaderKey {
            source: self.local.source,
            handle: self.local.owner.as_deref(),
            kid: &self.local.reader_kid,
        }
    }

    fn reader_kid(&self) -> Option<&str> {
        self.local.reader_kid.as_ref().ok().map(String::as_str)
    }
}

/// What the member checks of one target read and judged.
struct MemberReading {
    unique: Gate<()>,
    present: Gate<()>,
    role: ReaderRole,
}

/// Diagnose one workspace target, and describe it for the reader when its
/// members could be listed.
pub(super) fn collect_workspace(
    log: &mut DoctorCheckLog,
    resolution: &DoctorWorkspaceResolution,
    (target, global): (usize, bool),
    context: &WorkspaceContext<'_>,
) -> Option<WorkspaceView> {
    let local = context.local;
    let access = match check_workspace_target(log, resolution, local.home.as_deref(), &local.config)
    {
        TargetReading::Open(access) => Ok(access),
        TargetReading::Withheld(blockers) => Err(blockers),
        TargetReading::Absent => return None,
    };
    check_workspace_files(log, &access);
    let layout = check_workspace_layout(log, &access);
    check_workspace_gitless(log, &access);
    let files = check_members_files(log, &layout);
    let members = collect_member_checks(log, &files, context);
    let (discovered, stores) = collect_store_checks(log, &layout, &files, &members, context);
    let files = files.ok()?;
    Some(WorkspaceView {
        target,
        role: members.role,
        roster: files.roster(),
        discovered,
        stores,
        global,
    })
}

const MEMBER_CHECKS: [CheckId; 7] = [
    CheckId::MembersUnique,
    CheckId::MembersPresent,
    CheckId::MembersReader,
    CheckId::MembersIncoming,
    CheckId::MembersExpiry,
    CheckId::MembersGithub,
    CheckId::MembersKeyKinds,
];

fn collect_member_checks(
    log: &mut DoctorCheckLog,
    files: &Gate<MemberFiles>,
    context: &WorkspaceContext<'_>,
) -> MemberReading {
    let files = match files {
        Ok(files) => files,
        Err(blockers) => {
            for id in MEMBER_CHECKS {
                let subject = DoctorSubject::General("members".to_string());
                let _: Gate<()> = log.record_blocked(id, subject, blockers.clone());
            }
            return MemberReading {
                unique: Err(blockers.clone()),
                present: Err(blockers.clone()),
                role: derive_unknown_role(context.local.source),
            };
        }
    };
    let unique = check_members_unique(log, files);
    let present = check_members_present(log, files);
    let role = check_members_reader(log, files, &present, &context.reader());
    check_members_incoming(log, files, &unique, context.reader_kid());
    check_members_expiry(log, files, context.reader_kid());
    check_members_github(log, files);
    check_members_key_kinds(log, files);
    MemberReading {
        unique,
        present,
        role,
    }
}

/// Read every store once, judge the reader's approvals against them, then
/// judge each store's signer, recipients and readability.
fn collect_store_checks(
    log: &mut DoctorCheckLog,
    layout: &Gate<AnchoredDir>,
    files: &Gate<MemberFiles>,
    members: &MemberReading,
    context: &WorkspaceContext<'_>,
) -> (usize, Vec<StoreFacts>) {
    let listing = check_secrets_listing(log, layout);
    let artifacts = listing
        .as_ref()
        .map_or(&[][..], |listing| listing.artifacts.as_slice());
    let integrity: Vec<(&str, Gate<StoreReading>)> = (artifacts.iter())
        .map(|artifact| (artifact.name(), check_store_integrity(log, artifact)))
        .collect();
    let mut readings = Vec::new();
    let mut unread = Vec::new();
    for (name, gate) in integrity {
        match gate {
            Ok(store) => readings.push(store),
            Err(blockers) => unread.push((name, blockers)),
        }
    }
    let approval = record_approval(log, files, members, &readings, context);
    let index = index_active_members(files, &members.unique, &members.present);
    let input = StoreReaderInput {
        source: context.local.source,
        reader_kid: &context.local.reader_kid,
        approval: &approval,
    };
    let self_trust = context.local.self_trust.as_ref();
    let facts = (readings.iter())
        .map(|store| collect_store_facts(log, store, (&index, self_trust), &input))
        .collect();
    for (name, blockers) in &unread {
        record_unread_store(log, name, blockers);
    }
    (artifacts.len(), facts)
}

fn record_approval(
    log: &mut DoctorCheckLog,
    files: &Gate<MemberFiles>,
    members: &MemberReading,
    stores: &[StoreReading],
    context: &WorkspaceContext<'_>,
) -> Gate<ApprovalReading> {
    let files = match files {
        Ok(files) => files,
        Err(blockers) => {
            let subject = DoctorSubject::General("members/active".to_string());
            return log.record_blocked(CheckId::MembersApproval, subject, blockers.clone());
        }
    };
    let input = ApprovalInput {
        files,
        role: members.role,
        owner: context.local.owner.as_deref(),
        reader_kid: context.reader_kid(),
        source: context.local.source,
        strict: &context.local.strict,
        approvals: &context.local.approvals,
        stores,
    };
    check_members_approval(log, &input)
}

/// Judge one verified store against the active members and the keys a read
/// takes for the reader's own, and record who can read it.
fn collect_store_facts(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    (index, self_trust): (&Gate<BTreeMap<String, PublicKey>>, Option<&SelfTrustSet>),
    input: &StoreReaderInput<'_>,
) -> StoreFacts {
    let reader_kid = input.reader_kid.as_ref().ok().map(String::as_str);
    let signer = check_store_signer(log, store, index, self_trust);
    let recipients = check_store_recipients(log, store, &signer, index, reader_kid);
    let readable = check_store_reader(log, store, (&signer, &recipients), input);
    check_store_disclosure(log, store);
    check_store_algorithms(log, store);
    StoreFacts {
        name: store.name.clone(),
        signer: store.signer(),
        recipient_kids: store.recipient_kids().to_vec(),
        left_out: recipients.left_out,
        readable,
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_read_equivalence_test.rs"]
mod service_doctor_read_equivalence_test;
