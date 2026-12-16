// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Local state permission diagnostics for the doctor command.
//! Turns every entry and ancestor another user can reach into one check.

use std::path::Path;

use crate::error::codes::{LOCAL_STATE_ANCESTOR_OWNER_RULE, LOCAL_STATE_PERMISSIONS_RULE};
use crate::io::keystore::paths::{get_keystore_root_from_base, is_private_key_file_path};
use crate::service::doctor::finding::{DeviceIssue, DoctorArea, DoctorNoteKind, UnsafeEntryReason};
use crate::service::doctor::types::{DoctorCheck, DoctorSubject, LocalStateHome};
use crate::support::fs::permission::{
    collect_local_state_tree_violations, walk_local_state_ancestry, AncestorOwnerFinding,
    LocalStateAncestryScan, PermissionViolation, PermissionViolationKind,
};
use crate::support::fs::relative::DirectoryFd;
use crate::support::path::{format_finding_path, format_path_relative_to_cwd};

pub(in crate::service::doctor) const CHECK_ID: &str = "local_state.permissions";
const ANCESTOR_OWNER_CHECK_ID: &str = "local_state.ancestor_owner";

/// One reading of the chain of directories leading to the local state root.
///
/// The permission verdict and the ancestor-ownership finding are two questions
/// about the same directories, and both are answered from the one `stat` the
/// walk takes of each. Walking a second time would cost another pass and give
/// the two answers a chance to describe different trees, so the chain is read
/// once here and each check takes the view it needs.
pub(super) struct LocalStateAncestry(std::result::Result<LocalStateAncestryScan, String>);

impl LocalStateAncestry {
    pub(super) fn walk(base_dir: &Path) -> Self {
        Self(walk_local_state_ancestry(base_dir))
    }

    /// Every exposed ancestor the walk found.
    ///
    /// A chain that could not be resolved at all is not a finding about any one
    /// directory, and is reported through [`Self::unresolvable_reason`] instead.
    fn violations(&self) -> &[PermissionViolation] {
        match &self.0 {
            Ok(scan) => &scan.violations,
            Err(_) => &[],
        }
    }

    /// Why the chain could not be resolved at all, when it could not be.
    fn unresolvable_reason(&self) -> Option<&str> {
        self.0.as_ref().err().map(String::as_str)
    }

    /// Every ancestor a third account owns, or why the question went unanswered.
    ///
    /// An ancestor the walk could not stat is exactly the one that may belong to
    /// somebody else, so a walk that did not reach every directory answers
    /// nothing rather than answering from the part it did reach.
    fn owners(&self) -> std::result::Result<&[AncestorOwnerFinding], &str> {
        let scan = self.0.as_ref().map_err(String::as_str)?;
        match &scan.unreadable {
            Some(reason) => Err(reason.as_str()),
            None => Ok(&scan.owners),
        }
    }
}

/// Report every local state entry and ancestor directory another user can reach.
///
/// The ancestry is inspected even when the root itself cannot be opened,
/// because an ancestor another user can write is why the root may be missing or
/// wrong in the first place.
pub(super) fn check_local_state_permissions(
    base_dir: &Path,
    home: &LocalStateHome,
    ancestry: &LocalStateAncestry,
) -> Vec<DoctorCheck> {
    let mut checks = ancestry_violation_checks(base_dir, ancestry);
    if let Some(opened) = home.opened() {
        let keystore_root = get_keystore_root_from_base(opened.path());
        checks.extend(
            collect_local_state_tree_violations(opened)
                .iter()
                .map(|violation| build_tree_violation_check(&keystore_root, violation)),
        );
    }
    append_tree_scan_verdict(base_dir, home, &mut checks);
    checks
}

/// One check per exposed ancestor, or the walk's own failure named against the
/// root it started from.
fn ancestry_violation_checks(base_dir: &Path, ancestry: &LocalStateAncestry) -> Vec<DoctorCheck> {
    if let Some(reason) = ancestry.unresolvable_reason() {
        let kind = PermissionViolationKind::UnresolvableAncestry;
        let mut check = build_permission_check(kind, base_dir, reason);
        // Named the way the tree-scan verdict beside it names the same root.
        check.subject = DoctorSubject::Path(format_path_relative_to_cwd(base_dir));
        return vec![check];
    }
    ancestry
        .violations()
        .iter()
        .map(build_violation_check)
        .collect()
}

/// Say what the walk of the tree below the root settled, once its findings are in.
///
/// A clean ancestry only stands for the whole of local state when the tree
/// below the root was walked. A root that never opened leaves every entry
/// uninspected, and answering owner-only there would let a consumer read the
/// result as a tree that passed.
///
/// The same holds when the ancestry did produce findings: those name the path
/// to the root and say nothing about what the root holds, so the tree that was
/// never walked is still reported as uninspected alongside them.
fn append_tree_scan_verdict(base_dir: &Path, home: &LocalStateHome, checks: &mut Vec<DoctorCheck>) {
    match unscanned_tree_reason(home) {
        Some(reason) => checks.push(build_unscanned_check(base_dir).with_reason(reason)),
        None if checks.is_empty() => checks.push(build_owner_only_check(base_dir)),
        None => {}
    }
}

/// Why the tree below the root went uninspected, when it did.
fn unscanned_tree_reason(home: &LocalStateHome) -> Option<String> {
    match home {
        LocalStateHome::Opened(_) => None,
        LocalStateHome::Missing => {
            Some("the local state root does not exist, so no entry was inspected".to_string())
        }
    }
}

pub(in crate::service::doctor) fn build_unscanned_check(base_dir: &Path) -> DoctorCheck {
    DoctorCheck::not_checked(
        CHECK_ID,
        DoctorArea::Device,
        DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
        "Local state permissions were not checked",
    )
}

pub(in crate::service::doctor) fn build_owner_only_check(base_dir: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        CHECK_ID,
        DoctorArea::Device,
        DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
        "Local state permissions are owner-only",
    )
}

fn build_violation_check(violation: &PermissionViolation) -> DoctorCheck {
    build_permission_check(violation.kind(), violation.path(), violation.message())
}

/// Grade one entry below the root.
///
/// Whoever can read a private key holds it, so a private key file other users
/// can read must be fixed whether or not its key is the active one.
fn build_tree_violation_check(
    keystore_root: &Path,
    violation: &PermissionViolation,
) -> DoctorCheck {
    let path = violation.path();
    if !(violation.is_readable_by_others() && is_private_key_file_path(keystore_root, path)) {
        return build_violation_check(violation);
    }
    DoctorCheck::issue(
        CHECK_ID,
        DeviceIssue::PrivateKeyFileExposed {
            path: path.to_path_buf(),
        },
        entry_subject(path),
        "Local state private key file is readable by other users",
    )
    .with_reason(violation.message())
    .with_rule(Some(LOCAL_STATE_PERMISSIONS_RULE))
}

/// What one permission finding means for the reader, in local state and in
/// the global workspace alike.
///
/// A mode that lets others in, on an entry or on a directory above the root,
/// is for the operator to tighten. An entry another account owns is not
/// protected whatever its mode says: that account can rewrite or replace it at
/// any moment. An entry the walk reached but cannot vouch for (a type kapsaro
/// never writes, an entry swapped mid-inspection, a name that does not decode,
/// metadata that cannot be read) is unsafe for the same reason, so it must be
/// fixed rather than passed over. Only an ancestry that could not be walked and
/// a scan that ran out of budget leave the entries unreached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::service::doctor) enum PermissionGrade {
    Exposed,
    AncestorWritable,
    ForeignOwner,
    Unsafe(UnsafeEntryReason),
    Unreached,
}

impl From<PermissionViolationKind> for PermissionGrade {
    fn from(kind: PermissionViolationKind) -> Self {
        match kind {
            PermissionViolationKind::InsecureMode => Self::Exposed,
            PermissionViolationKind::InsecureAncestor => Self::AncestorWritable,
            PermissionViolationKind::ForeignOwner => Self::ForeignOwner,
            PermissionViolationKind::UnexpectedEntryType => {
                Self::Unsafe(UnsafeEntryReason::UnexpectedType)
            }
            PermissionViolationKind::ReplacedEntry => Self::Unsafe(UnsafeEntryReason::Replaced),
            PermissionViolationKind::UndecodableName => {
                Self::Unsafe(UnsafeEntryReason::UndecodableName)
            }
            PermissionViolationKind::Unreadable => Self::Unsafe(UnsafeEntryReason::Unreadable),
            PermissionViolationKind::UnreadableAncestor
            | PermissionViolationKind::UnresolvableAncestry
            | PermissionViolationKind::IncompleteScan => Self::Unreached,
        }
    }
}

/// Grade one local state permission finding as [`PermissionGrade`] reads it.
pub(in crate::service::doctor) fn build_permission_check(
    kind: PermissionViolationKind,
    entry: &Path,
    reason: &str,
) -> DoctorCheck {
    let message = violation_message(kind);
    let subject = entry_subject(entry);
    let path = subject.as_str().to_string();
    let issue = match PermissionGrade::from(kind) {
        PermissionGrade::Exposed => Some(DeviceIssue::LocalStateExposed {
            path: entry.to_path_buf(),
        }),
        PermissionGrade::AncestorWritable => Some(DeviceIssue::AncestorWritable { path }),
        PermissionGrade::ForeignOwner => Some(DeviceIssue::ForeignOwner { path }),
        PermissionGrade::Unsafe(cause) => Some(DeviceIssue::UnsafeEntry {
            path,
            reason: cause,
        }),
        PermissionGrade::Unreached => None,
    };
    let check = match issue {
        Some(issue) => DoctorCheck::issue(CHECK_ID, issue, subject, message),
        None => DoctorCheck::not_checked(CHECK_ID, DoctorArea::Device, subject, message),
    };
    check
        .with_reason(reason)
        .with_rule(Some(LOCAL_STATE_PERMISSIONS_RULE))
}

/// Report every ancestor directory a third account owns.
///
/// Ownership above the local state root is left unchecked on purpose, because
/// the path there is arranged by whoever administers the machine rather than by
/// kapsaro. It is still worth naming once, so this stands as its own check and
/// never moves the permission verdict.
///
/// A walk that could not read every ancestor is reported as a check that did
/// not run. Answering that the ancestry is fine would let the one directory the
/// walk could not inspect pass as one it approved.
pub(super) fn check_local_state_ancestor_owner(
    base_dir: &Path,
    ancestry: &LocalStateAncestry,
) -> Vec<DoctorCheck> {
    let findings = match ancestry.owners() {
        Err(reason) => {
            return vec![build_unscanned_ancestor_owner_check(base_dir).with_reason(reason)];
        }
        Ok(findings) => findings,
    };
    if findings.is_empty() {
        return vec![build_native_ancestors_check(base_dir)];
    }
    findings
        .iter()
        .map(|finding| build_ancestor_owner_check(finding.path(), finding.owner()))
        .collect()
}

pub(in crate::service::doctor) fn build_native_ancestors_check(base_dir: &Path) -> DoctorCheck {
    DoctorCheck::ok(
        ANCESTOR_OWNER_CHECK_ID,
        DoctorArea::Device,
        DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
        "Local state ancestors are owned by you or by the machine administrator",
    )
}

pub(in crate::service::doctor) fn build_unscanned_ancestor_owner_check(
    base_dir: &Path,
) -> DoctorCheck {
    DoctorCheck::not_checked(
        ANCESTOR_OWNER_CHECK_ID,
        DoctorArea::Device,
        DoctorSubject::Path(format_path_relative_to_cwd(base_dir)),
        "Local state ancestor ownership was not checked",
    )
}

/// Note an ancestor a third account owns; it is worth knowing, not a
/// permission violation, so it never moves the permission verdict.
pub(in crate::service::doctor) fn build_ancestor_owner_check(
    path: &Path,
    owner: u32,
) -> DoctorCheck {
    let shown = format_finding_path(path);
    DoctorCheck::note(
        ANCESTOR_OWNER_CHECK_ID,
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

/// Name the path the operator has to repair.
///
/// One spelling for every kind: the finding is read where the working directory
/// is the reader's own frame, and the path that is the working directory falls
/// back to its full form rather than to a bare dot.
fn entry_subject(entry: &Path) -> DoctorSubject {
    DoctorSubject::Path(format_finding_path(entry))
}

fn violation_message(kind: PermissionViolationKind) -> &'static str {
    match kind {
        PermissionViolationKind::InsecureMode => "Local state entry is reachable by other users",
        PermissionViolationKind::ForeignOwner => "Local state entry is owned by another user",
        PermissionViolationKind::Unreadable => "Local state entry permissions could not be checked",
        PermissionViolationKind::UndecodableName => {
            "Local state holds an entry name kapsaro cannot decode"
        }
        PermissionViolationKind::UnexpectedEntryType => {
            "Local state holds an entry of a type kapsaro never writes"
        }
        PermissionViolationKind::ReplacedEntry => {
            "Local state entry was replaced while its permissions were being checked"
        }
        PermissionViolationKind::UnreadableAncestor => {
            "Local state ancestor directory permissions could not be checked"
        }
        PermissionViolationKind::InsecureAncestor => {
            "Local state ancestor directory is writable by other users"
        }
        PermissionViolationKind::UnresolvableAncestry => {
            "Local state ancestry could not be resolved"
        }
        PermissionViolationKind::IncompleteScan => {
            "Local state permissions were not checked across the whole tree"
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/internal/service_doctor_local_state_permissions_test.rs"]
mod service_doctor_local_state_permissions_test;
