// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Public local and workspace diagnostics API.
//! Re-exports the stable service contract without implementation logic.

pub use crate::service::doctor::ci::{DoctorCiReadiness, DoctorStrictKeyChecking};
pub use crate::service::doctor::{
    execute_doctor_command, DoctorRequest, DoctorWorkspaceResolution, DoctorWorkspaceSource,
};

pub mod types {
    pub use crate::service::doctor::finding::{
        DeviceIssue, DoctorArea, DoctorFinding, DoctorIssueKind, DoctorMemberKey, DoctorNoteKind,
        KeyIssue, MemberIssue, SecretIssue, Severity, TrustStoreFault, UnsafeEntryReason,
        WorkspaceIssue,
    };
    pub use crate::service::doctor::types::{
        CheckOutcome, DoctorCheck, DoctorReason, DoctorReport, DoctorSubject, DoctorTarget,
        DoctorTargetKind, OverallState,
    };
}
