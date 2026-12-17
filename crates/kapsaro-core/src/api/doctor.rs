// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Public local and workspace diagnostics API.
//! Re-exports the stable service contract without implementation logic.

pub use crate::service::doctor::action::format_command_path;
pub use crate::service::doctor::ci::{
    DoctorCiReadiness, DoctorEnvironmentKey, DoctorStrictKeyChecking,
};
pub use crate::service::doctor::{
    execute_doctor_command, DoctorRequest, DoctorSelection, DoctorWorkspaceResolution,
    DoctorWorkspaceSource,
};

pub mod types {
    pub use crate::service::doctor::action::{ActionWithheld, DoctorAction, DoctorFingerprint};
    pub use crate::service::doctor::catalog::CheckId;
    pub use crate::service::doctor::finding::{
        DeviceIssue, DoctorArea, DoctorFinding, DoctorIssueKind, DoctorMemberFile, DoctorMemberKey,
        DoctorNoteKind, IssueStage, KeyIssue, MemberIssue, SecretIssue, Severity, TreeNesting,
        TrustStoreFault, UnsafeEntryReason, WorkspaceIssue,
    };
    pub use crate::service::doctor::issues::{DoctorIssue, DoctorNote};
    pub use crate::service::doctor::reader::{
        DoctorKeySource, MemberRoster, ReaderRole, RosterMember,
    };
    pub use crate::service::doctor::summary::{
        DoctorDeviceSummary, DoctorKeyExpiry, DoctorKeySummary, DoctorSecretsSummary,
        DoctorStoreReaders, DoctorWorkspaceSummary,
    };
    pub use crate::service::doctor::types::{
        CheckOutcome, DoctorCheck, DoctorReason, DoctorReport, DoctorSubject, DoctorTarget,
        DoctorTargetKind, OverallState,
    };
}
