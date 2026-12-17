// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! File safety for doctor: grades what the permission walks found in local state and the global workspace.
//! device.files and workspace.files are the only checks that judge an entry's mode, owner and type.

use std::path::Path;

use crate::error::codes::{
    GLOBAL_WORKSPACE_PERMISSIONS_RULE, LOCAL_STATE_ANCESTOR_OWNER_RULE,
    LOCAL_STATE_PERMISSIONS_RULE,
};
use crate::support::fs::permission::{PermissionViolation, PermissionViolationKind};
use crate::support::path::format_finding_path;

use super::catalog::CheckId;
use super::finding::{
    DeviceIssue, DoctorIssueKind, DoctorNoteKind, UnsafeEntryReason, WorkspaceIssue,
};
use super::types::{Blockers, DoctorCheck, DoctorSubject};

/// What one permission finding means for the reader.
///
/// A mode that lets others write an entry lets them forge what kapsaro reads
/// from it, approvals and settings included, so it must be fixed; a mode that
/// only lets them read is for the operator to tighten. An entry
/// another account owns is not protected whatever its mode says, and an entry
/// the walk cannot vouch for is unsafe for the same reason; neither is fixed
/// by chmod. A walk that could not reach entries leaves them unchecked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileGrade {
    Writable,
    Readable,
    ForeignOwner,
    Unsafe(UnsafeEntryReason),
    AncestorWritable,
    Unreached,
}

fn grade_violation(violation: &PermissionViolation) -> FileGrade {
    match violation.kind() {
        PermissionViolationKind::InsecureMode if violation.is_writable_by_others() => {
            FileGrade::Writable
        }
        PermissionViolationKind::InsecureMode => FileGrade::Readable,
        PermissionViolationKind::ForeignOwner => FileGrade::ForeignOwner,
        PermissionViolationKind::InsecureAncestor => FileGrade::AncestorWritable,
        PermissionViolationKind::UnexpectedEntryType => {
            FileGrade::Unsafe(UnsafeEntryReason::UnexpectedType)
        }
        PermissionViolationKind::ReplacedEntry => FileGrade::Unsafe(UnsafeEntryReason::Replaced),
        PermissionViolationKind::UndecodableName => {
            FileGrade::Unsafe(UnsafeEntryReason::UndecodableName)
        }
        PermissionViolationKind::Unreadable => FileGrade::Unsafe(UnsafeEntryReason::Unreadable),
        PermissionViolationKind::UnreadableAncestor
        | PermissionViolationKind::UnresolvableAncestry
        | PermissionViolationKind::IncompleteScan => FileGrade::Unreached,
    }
}

/// Grade one local state finding as device.files reports it.
///
/// `private_key` says whether the entry is a private key file, which the
/// caller tells from where it lies in the keystore. A mode the key's loader
/// refuses exposes the key, whatever the bits; anything else is graded as
/// any other entry.
pub(super) fn build_local_file_check(
    violation: &PermissionViolation,
    private_key: bool,
) -> DoctorCheck {
    let path = violation.path().to_path_buf();
    if private_key && exposes_private_key(violation) {
        let issue = DeviceIssue::PrivateKeyFileExposed { path }.into();
        return build_file_check(CheckId::DeviceFiles, violation, Some(issue))
            .with_rule(Some(LOCAL_STATE_PERMISSIONS_RULE));
    }
    let issue: Option<DoctorIssueKind> = match grade_violation(violation) {
        FileGrade::Writable => Some(DeviceIssue::LocalStateWritable { path }.into()),
        FileGrade::Readable => Some(DeviceIssue::LocalStateExposed { path }.into()),
        FileGrade::ForeignOwner => Some(DeviceIssue::ForeignOwner { path }.into()),
        FileGrade::Unsafe(reason) => Some(DeviceIssue::UnsafeEntry { path, reason }.into()),
        FileGrade::AncestorWritable => Some(DeviceIssue::AncestorWritable { path }.into()),
        FileGrade::Unreached => None,
    };
    build_file_check(CheckId::DeviceFiles, violation, issue)
        .with_rule(Some(LOCAL_STATE_PERMISSIONS_RULE))
}

/// Grade one global workspace finding as workspace.files reports it; the
/// workspace holds no private key.
pub(super) fn build_global_file_check(violation: &PermissionViolation) -> DoctorCheck {
    let path = violation.path().to_path_buf();
    let issue: Option<DoctorIssueKind> = match grade_violation(violation) {
        // An ancestor others can write lets them swap the entry, which is as
        // open as writing it.
        FileGrade::Writable | FileGrade::AncestorWritable => {
            Some(WorkspaceIssue::GlobalWritable { path }.into())
        }
        FileGrade::Readable => Some(WorkspaceIssue::GlobalPermissionsExposed { path }.into()),
        FileGrade::ForeignOwner => Some(WorkspaceIssue::GlobalForeignOwner { path }.into()),
        FileGrade::Unsafe(reason) => {
            Some(WorkspaceIssue::GlobalEntryUnsafe { path, reason }.into())
        }
        FileGrade::Unreached => None,
    };
    build_file_check(CheckId::WorkspaceFiles, violation, issue)
        .with_rule(Some(GLOBAL_WORKSPACE_PERMISSIONS_RULE))
}

/// Whether a private key file's mode is one its loader refuses.
fn exposes_private_key(violation: &PermissionViolation) -> bool {
    violation.kind() == PermissionViolationKind::InsecureMode && violation.refuses_private_key()
}

fn build_file_check(
    id: CheckId,
    violation: &PermissionViolation,
    issue: Option<DoctorIssueKind>,
) -> DoctorCheck {
    let subject = DoctorSubject::Path(format_finding_path(violation.path()));
    let message = violation_message(violation.kind());
    let check = match issue {
        Some(issue) => DoctorCheck::issue(id, issue, subject, message),
        None => DoctorCheck::not_checked(id, subject, message),
    };
    check.with_reason(violation.message())
}

/// Note an ancestor a third account owns. It is worth knowing rather than a
/// permission violation, so it never moves the file verdict.
pub(super) fn build_ancestor_owner_check(path: &Path, owner: u32) -> DoctorCheck {
    let shown = format_finding_path(path);
    DoctorCheck::note(
        CheckId::DeviceFiles,
        DoctorNoteKind::AncestorOwner {
            path: shown.clone(),
            owner,
        },
        DoctorSubject::Path(shown.clone()),
        "Local state ancestor directory is owned by another account",
    )
    .with_reason(format!(
        "Ancestor directory {shown} is owned by uid {owner}, which is neither the current user \
         nor the machine administrator; that account can replace the local state path"
    ))
    .with_rule(Some(LOCAL_STATE_ANCESTOR_OWNER_RULE))
}

/// The file findings that make any of `objects` unusable, as the blockers of
/// the check that would read them: findings on an object itself or on a
/// directory holding it. None when every object may be read.
///
/// An object one of these checks judged unsafe is not read, and the check
/// that would read it points at that issue instead of naming the same entry
/// again. Only findings a read refuses count: an entry others can merely read
/// or write is still read.
pub(super) fn find_unusable_blockers(
    checks: &[DoctorCheck],
    objects: &[&Path],
) -> Option<Blockers> {
    find_blockers(checks, |path| {
        objects.iter().any(|object| object.starts_with(path))
    })
}

/// The file findings on entries inside `dir`, which a listing of `dir` fails
/// on, as the blockers of the check that lists it.
pub(super) fn find_unusable_child_blockers(checks: &[DoctorCheck], dir: &Path) -> Option<Blockers> {
    find_blockers(checks, |path| path.parent() == Some(dir))
}

fn find_blockers(checks: &[DoctorCheck], covers: impl Fn(&Path) -> bool) -> Option<Blockers> {
    let indexes: Vec<usize> = (checks.iter().enumerate())
        .filter_map(|(index, check)| Some((index, unusable_entry(check)?)))
        .filter(|(_, path)| covers(path))
        .map(|(index, _)| index)
        .collect();
    (!indexes.is_empty()).then(|| Blockers::from_indexes(indexes))
}

/// Every entry a file finding judged unusable.
pub(super) fn collect_unusable_paths(checks: &[DoctorCheck]) -> Vec<std::path::PathBuf> {
    (checks.iter())
        .filter_map(unusable_entry)
        .map(Path::to_path_buf)
        .collect()
}

fn unusable_entry(check: &DoctorCheck) -> Option<&Path> {
    match check.issue_kind()? {
        DoctorIssueKind::Device(
            DeviceIssue::PrivateKeyFileExposed { path }
            | DeviceIssue::ForeignOwner { path }
            | DeviceIssue::UnsafeEntry { path, .. },
        ) => Some(path),
        DoctorIssueKind::Workspace(
            WorkspaceIssue::GlobalForeignOwner { path }
            | WorkspaceIssue::GlobalEntryUnsafe { path, .. },
        ) => Some(path),
        _ => None,
    }
}

fn violation_message(kind: PermissionViolationKind) -> &'static str {
    match kind {
        PermissionViolationKind::InsecureMode => "Entry is reachable by other users",
        PermissionViolationKind::ForeignOwner => "Entry is owned by another user",
        PermissionViolationKind::Unreadable => "Entry permissions could not be checked",
        PermissionViolationKind::UndecodableName => "Entry name cannot be decoded",
        PermissionViolationKind::UnexpectedEntryType => "Entry is of a type kapsaro never writes",
        PermissionViolationKind::ReplacedEntry => {
            "Entry was replaced while its permissions were being checked"
        }
        PermissionViolationKind::UnreadableAncestor => {
            "Ancestor directory permissions could not be checked"
        }
        PermissionViolationKind::InsecureAncestor => {
            "Ancestor directory is writable by other users"
        }
        PermissionViolationKind::UnresolvableAncestry => "Ancestry could not be resolved",
        PermissionViolationKind::IncompleteScan => {
            "Permissions were not checked across the whole tree"
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_files_test.rs"]
mod service_doctor_files_test;
