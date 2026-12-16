// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Runs the workspace.*, members.*, secrets.* and store.* checks of one workspace target in prerequisite order.
//! The members are read once and the stores once; every later check of the target uses those readings.

use std::collections::BTreeMap;

use crate::model::public_key::PublicKey;
use crate::service::trust::KnownKeyReview;
use crate::support::fs::anchor::AnchoredDir;

use super::approval::{check_members_approval, ApprovalInput};
use super::catalog::CheckId;
use super::local::LocalReading;
use super::members::{
    check_members_expiry, check_members_files, check_members_github, check_members_incoming,
    check_members_key_kinds, check_members_present, check_members_reader, check_members_unique,
    index_active_members, MemberFiles, ReaderKey,
};
use super::reader::{DoctorKeySource, ReaderRole, StoreFacts, WorkspaceView};
use super::secrets::{
    check_secrets_listing, check_store_algorithms, check_store_disclosure, check_store_integrity,
    check_store_reader, check_store_recipients, check_store_signer, record_unread_store, ReadJudge,
    StoreReaderInput, StoreReading,
};
use super::types::{Blockers, DoctorCheckLog, DoctorSubject, Gate};
use super::workspace::{
    check_workspace_files, check_workspace_gitless, check_workspace_layout, check_workspace_target,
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
    role_gate: Gate<ReaderRole>,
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
    let access = check_workspace_target(log, resolution, &context.local.config).ok()?;
    check_workspace_files(log, access, context.local.home.as_deref());
    let layout = check_workspace_layout(log, access);
    log.record(check_workspace_gitless(access));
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
            let role = match context.local.source {
                DoctorKeySource::Environment => ReaderRole::Ci,
                DoctorKeySource::Keystore => ReaderRole::NonMember,
            };
            return MemberReading {
                unique: Err(Blockers::none()),
                present: Err(Blockers::none()),
                role_gate: Err(Blockers::none()),
                role,
            };
        }
    };
    let unique = check_members_unique(log, files);
    let present = check_members_present(log, files);
    let (role_gate, role) = check_members_reader(log, files, &present, &context.reader());
    check_members_incoming(log, files, &unique, context.reader_kid());
    check_members_expiry(log, files, context.reader_kid());
    check_members_github(log, files);
    check_members_key_kinds(log, files);
    MemberReading {
        unique,
        present,
        role_gate,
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
    let judge = build_read_judge(&index, context);
    let input = StoreReaderInput {
        source: context.local.source,
        reader_kid: context.reader_kid(),
        role: &members.role_gate,
        approval: &approval,
        // The member set's own blockers already stop store.signer; the
        // reader check rests on that, not on the set directly.
        judge: judge.as_ref().map_err(|_| Blockers::none()),
    };
    let facts = (readings.iter())
        .map(|store| collect_store_facts(log, store, &index, &input))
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
) -> Gate<()> {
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

/// The read rules for this target's reader, once the member set and the
/// approvals they read with are known.
fn build_read_judge(
    index: &Gate<BTreeMap<String, PublicKey>>,
    context: &WorkspaceContext<'_>,
) -> Gate<ReadJudge> {
    let by_kid = index.as_ref().map_err(Clone::clone)?;
    let approvals = (context.local.approvals.as_ref()).map_err(|_| Blockers::none())?;
    let (Some(handle), Some(kid)) = (context.local.owner.as_deref(), context.reader_kid()) else {
        return Err(Blockers::none());
    };
    let review = match context.local.strict.skips_review() {
        true => KnownKeyReview::Skipped,
        false => KnownKeyReview::Required,
    };
    Ok(ReadJudge::build(
        (handle, kid),
        by_kid,
        approvals.as_ref(),
        review,
    ))
}

/// Judge one verified store, and record who can read it.
fn collect_store_facts(
    log: &mut DoctorCheckLog,
    store: &StoreReading,
    index: &Gate<BTreeMap<String, PublicKey>>,
    input: &StoreReaderInput<'_>,
) -> StoreFacts {
    let signer = check_store_signer(log, store, index);
    let recipients = check_store_recipients(log, store, &signer, index, input.reader_kid);
    let readable = check_store_reader(log, store, (&signer, &recipients.gate), input);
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
