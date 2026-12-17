// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Reads a doctor check outcome as the one grade a test expects of it.

use kapsaro_core::api::doctor::types::{CheckOutcome, DoctorFinding, Severity};

/// The result a reader sees for a check: clean, an issue at its severity, a
/// note, or a check that did not apply or did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    Ok,
    MustFix,
    ToDo,
    Waiting,
    Note,
    NotApplicable,
    NotChecked,
}

pub fn grade(outcome: &CheckOutcome) -> Grade {
    match outcome {
        CheckOutcome::Ok => Grade::Ok,
        CheckOutcome::Finding(DoctorFinding::Issue(kind)) => match kind.severity() {
            Severity::MustFix => Grade::MustFix,
            Severity::ToDo => Grade::ToDo,
            Severity::Waiting => Grade::Waiting,
        },
        CheckOutcome::Finding(DoctorFinding::Note(_)) => Grade::Note,
        CheckOutcome::NotApplicable => Grade::NotApplicable,
        CheckOutcome::NotChecked => Grade::NotChecked,
    }
}
