// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests how device.files and workspace.files grade what the permission walks
//! find, which findings make an entry unusable to the checks that read it, and
//! what the walks over local state and its ancestry report on disk.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{
    build_global_file_check, build_local_file_check, find_unusable_blockers,
    find_unusable_child_blockers,
};
use crate::error::codes::{
    GLOBAL_WORKSPACE_PERMISSIONS_RULE, LOCAL_STATE_ANCESTOR_OWNER_RULE,
    LOCAL_STATE_PERMISSIONS_RULE,
};
use crate::service::config::LocalStateSession;
use crate::service::doctor::action::{CommandOptions, DoctorAction};
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::device::{build_ancestry_checks, check_device_files};
use crate::service::doctor::finding::{
    DeviceIssue, DoctorFinding, DoctorIssueKind, DoctorNoteKind, UnsafeEntryReason, WorkspaceIssue,
};
use crate::service::doctor::reader::DoctorKeySource;
use crate::service::doctor::remedy::{derive_actions, RemedyContext};
use crate::service::doctor::summary::DoctorKeySummary;
use crate::service::doctor::types::{CheckOutcome, DoctorCheck, DoctorCheckLog, DoctorSubject};
use crate::service::doctor::DoctorSelection;
use crate::support::fs::permission::{
    walk_local_state_ancestry, AncestorOwnerFinding, LocalStateAncestryScan, PermissionViolation,
    PermissionViolationKind,
};
use crate::support::path::format_path_relative_to_cwd;
use crate::support::warning::LocalStateWarningGuard;
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::{
    ensure_local_state_dir, local_state_temp_dir, permission_denial_can_be_staged,
    save_local_state_file, with_temp_cwd,
};

use PermissionViolationKind::*;

const ENTRY: &str = "/home/alice/.config/kapsaro/config.toml";
const PRIVATE_KEY: &str = "/home/alice/.config/kapsaro/keys/alice/K/private.json";
const GLOBAL_ENTRY: &str = "/home/alice/.config/kapsaro/workspace/members/active/bob.json";

fn violation(path: &str, kind: PermissionViolationKind, mode: Option<u32>) -> PermissionViolation {
    PermissionViolation::for_test(Path::new(path), kind, mode)
}

fn mode_violation(path: &str, mode: u32) -> PermissionViolation {
    violation(path, InsecureMode, Some(mode))
}

/// The actions the reader is offered for the issue a check found.
fn actions_of(check: &DoctorCheck) -> Vec<DoctorAction> {
    let reader = DoctorKeySummary {
        source: DoctorKeySource::Keystore,
        member_handle: None,
        kid: None,
        expiry: None,
        unloadable: false,
    };
    let options = CommandOptions::derive(&DoctorSelection::default(), None);
    let context = RemedyContext {
        reader: &reader,
        key_usable: true,
        workspace: None,
        registration: None,
        options: &options,
    };
    derive_actions(check.issue_kind().unwrap(), &context).actions
}

fn chmod(path: &str) -> Vec<DoctorAction> {
    let argv = ["chmod", "--", "go-rwx", path];
    vec![DoctorAction::Run {
        argv: argv.iter().map(ToString::to_string).collect(),
    }]
}

/// Assert a check found `issue` at `expected`, with the chmod it offers when
/// changing the mode fixes it.
fn assert_issue(check: &DoctorCheck, issue: DoctorIssueKind, expected: Grade, chmod_fixes: bool) {
    assert_eq!(check.issue_kind(), Some(&issue), "{check:#?}");
    assert_eq!(grade(&check.outcome), expected, "{check:#?}");
    let path = check.subject.as_str();
    let offered = if chmod_fixes { chmod(path) } else { Vec::new() };
    assert_eq!(actions_of(check), offered, "{check:#?}");
}

/// The private key loader refuses a key file any group or other bit reaches,
/// or one another account owns, so each must be fixed; only the mode can be
/// fixed by chmod.
#[test]
fn test_local_file_check_grades_an_exposed_private_key_as_must_fix() {
    let path = PathBuf::from(PRIVATE_KEY);
    for mode in [0o640, 0o620, 0o604, 0o601] {
        let check = build_local_file_check(&mode_violation(PRIVATE_KEY, mode), true);
        let issue = DeviceIssue::PrivateKeyFileExposed { path: path.clone() };
        assert_issue(&check, issue.into(), Grade::MustFix, true);
    }
    let check = build_local_file_check(&violation(PRIVATE_KEY, ForeignOwner, None), true);
    let issue = DeviceIssue::ForeignOwner { path };
    assert_issue(&check, issue.into(), Grade::MustFix, false);
}

/// Another user who can write an entry can forge what kapsaro reads from it;
/// one who can only read or traverse it is for the operator to tighten.
#[test]
fn test_local_file_check_grades_other_entries_by_who_can_write_them() {
    let path = PathBuf::from(ENTRY);
    for mode in [0o620, 0o602, 0o775] {
        let check = build_local_file_check(&mode_violation(ENTRY, mode), false);
        let issue = DeviceIssue::LocalStateWritable { path: path.clone() };
        assert_issue(&check, issue.into(), Grade::MustFix, true);
    }
    for mode in [0o640, 0o604, 0o755, 0o711] {
        let check = build_local_file_check(&mode_violation(ENTRY, mode), false);
        let issue = DeviceIssue::LocalStateExposed { path: path.clone() };
        assert_issue(&check, issue.into(), Grade::ToDo, true);
    }
}

/// An entry another account owns, or one the walk cannot vouch for, is not
/// made safe by chmod, so it must be fixed with no command offered.
#[test]
fn test_local_file_check_grades_entries_it_cannot_vouch_for_as_must_fix_without_chmod() {
    let path = PathBuf::from(ENTRY);
    let foreign = build_local_file_check(&violation(ENTRY, ForeignOwner, None), false);
    let issue = DeviceIssue::ForeignOwner { path: path.clone() };
    assert_issue(&foreign, issue.into(), Grade::MustFix, false);
    let unsafe_kinds = [
        (UnexpectedEntryType, UnsafeEntryReason::UnexpectedType),
        (ReplacedEntry, UnsafeEntryReason::Replaced),
        (UndecodableName, UnsafeEntryReason::UndecodableName),
        (Unreadable, UnsafeEntryReason::Unreadable),
    ];
    for (kind, reason) in unsafe_kinds {
        for private_key in [false, true] {
            let check = build_local_file_check(&violation(ENTRY, kind, None), private_key);
            let issue = DeviceIssue::UnsafeEntry {
                path: path.clone(),
                reason,
            };
            assert_issue(&check, issue.into(), Grade::MustFix, false);
        }
    }
}

/// A directory above the root another user can write is to do; a walk that
/// could not reach entries leaves them unchecked rather than graded.
#[test]
fn test_local_file_check_grades_ancestors_and_unreached_entries() {
    let ancestor = build_local_file_check(&violation("/home", InsecureAncestor, None), false);
    let issue = DeviceIssue::AncestorWritable {
        path: PathBuf::from("/home"),
    };
    assert_issue(&ancestor, issue.into(), Grade::ToDo, false);
    for kind in [UnreadableAncestor, UnresolvableAncestry, IncompleteScan] {
        let check = build_local_file_check(&violation(ENTRY, kind, None), false);
        assert_eq!(grade(&check.outcome), Grade::NotChecked, "{kind:?}");
    }
}

/// Every local state finding is device.files' under the local state rule,
/// and its reason is the message the warning prints.
#[test]
fn test_local_file_check_carries_the_rule_and_the_walk_message() {
    let check = build_local_file_check(&mode_violation(ENTRY, 0o640), false);

    assert_eq!(check.id, CheckId::DeviceFiles);
    assert_eq!(check.rule.as_deref(), Some(LOCAL_STATE_PERMISSIONS_RULE));
    assert_eq!(check.subject, DoctorSubject::Path(ENTRY.to_string()));
    let reason = format!("test finding at {ENTRY}");
    assert_eq!(check.reason_line().as_deref(), Some(reason.as_str()));
}

/// The global workspace holds no private key, and its findings are
/// workspace.files' under the global workspace rule.
#[test]
fn test_global_file_check_grades_the_global_workspace_tree() {
    let path = PathBuf::from(GLOBAL_ENTRY);
    let writable = build_global_file_check(&mode_violation(GLOBAL_ENTRY, 0o620));
    let issue = WorkspaceIssue::GlobalWritable { path: path.clone() };
    assert_issue(&writable, issue.into(), Grade::MustFix, true);
    let readable = build_global_file_check(&mode_violation(GLOBAL_ENTRY, 0o640));
    let issue = WorkspaceIssue::GlobalPermissionsExposed { path: path.clone() };
    assert_issue(&readable, issue.into(), Grade::ToDo, true);
    let foreign = build_global_file_check(&violation(GLOBAL_ENTRY, ForeignOwner, None));
    let issue = WorkspaceIssue::GlobalForeignOwner { path: path.clone() };
    assert_issue(&foreign, issue.into(), Grade::MustFix, false);
    let replaced = build_global_file_check(&violation(GLOBAL_ENTRY, ReplacedEntry, None));
    let issue = WorkspaceIssue::GlobalEntryUnsafe {
        path,
        reason: UnsafeEntryReason::Replaced,
    };
    assert_issue(&replaced, issue.into(), Grade::MustFix, false);
    let unreached = build_global_file_check(&violation(GLOBAL_ENTRY, IncompleteScan, None));
    assert_eq!(grade(&unreached.outcome), Grade::NotChecked);
    let ancestor = build_global_file_check(&violation("/home", InsecureAncestor, None));
    assert_eq!(grade(&ancestor.outcome), Grade::NotChecked);
    for check in [writable, readable, foreign, replaced, unreached, ancestor] {
        assert_eq!(check.id, CheckId::WorkspaceFiles);
        assert_eq!(
            check.rule.as_deref(),
            Some(GLOBAL_WORKSPACE_PERMISSIONS_RULE)
        );
    }
}

/// A finding a read refuses makes the entry, and everything below a
/// directory, unusable to the check that would read it; an entry others can
/// merely read or write is still read.
#[test]
fn test_unusable_entries_are_the_findings_a_read_refuses_on_the_object_or_above_it() {
    let checks = vec![
        build_local_file_check(&mode_violation("/l/keys/alice/K/private.json", 0o640), true),
        build_local_file_check(&violation("/l/trust", UnexpectedEntryType, None), false),
        build_local_file_check(&mode_violation("/l/config.toml", 0o666), false),
        build_global_file_check(&violation("/g/secrets", ForeignOwner, None)),
        build_global_file_check(&mode_violation("/g/members", 0o755)),
    ];

    let find = |objects: &[&str]| {
        let objects: Vec<&Path> = objects.iter().map(Path::new).collect();
        let blockers = find_unusable_blockers(&checks, &objects);
        blockers.map(|blockers| blockers.indexes().to_vec())
    };
    assert_eq!(find(&["/l/keys/alice/K/private.json"]), Some(vec![0]));
    assert_eq!(find(&["/l/keys/alice/K/public.json"]), None);
    assert_eq!(find(&["/l/trust/alice.json"]), Some(vec![1]));
    assert_eq!(find(&["/l/config.toml"]), None);
    assert_eq!(find(&["/g/secrets/default.kvenc"]), Some(vec![3]));
    assert_eq!(find(&["/g/members/active"]), None);
    assert_eq!(
        find(&["/g/secrets/a.kvenc", "/l/trust/alice.json", "/g/secrets"]),
        Some(vec![1, 3])
    );
}

/// A listing of a directory fails on an unusable entry directly inside it,
/// not on one further down.
#[test]
fn test_unusable_children_are_the_unusable_entries_directly_inside_a_directory() {
    let checks = vec![
        build_local_file_check(&violation("/l/keys/link", UnexpectedEntryType, None), false),
        build_local_file_check(
            &violation("/l/keys/alice/K", UnexpectedEntryType, None),
            false,
        ),
    ];

    let children = |dir: &str| {
        let blockers = find_unusable_child_blockers(&checks, Path::new(dir));
        blockers.map(|blockers| blockers.indexes().to_vec())
    };
    assert_eq!(children("/l/keys"), Some(vec![0]));
    assert_eq!(children("/l/keys/alice"), Some(vec![1]));
    assert_eq!(children("/l"), None);
}

/// A writable ancestor is to do, and an ancestor a third account owns is a
/// note that never moves the verdict.
#[test]
fn test_ancestry_checks_grade_writable_ancestors_and_note_third_party_owners() {
    let scan = LocalStateAncestryScan {
        violations: vec![violation("/srv/shared", InsecureAncestor, None)],
        owners: vec![AncestorOwnerFinding::for_test(Path::new("/srv"), 1234)],
        unreadable: None,
    };

    let checks = build_ancestry_checks(Path::new("/srv/shared/home"), Ok(scan));

    let [writable, owner] = checks.as_slice() else {
        panic!("{checks:#?}");
    };
    let issue = DeviceIssue::AncestorWritable {
        path: PathBuf::from("/srv/shared"),
    };
    assert_issue(writable, issue.into(), Grade::ToDo, false);
    let note = DoctorNoteKind::AncestorOwner {
        path: "/srv".to_string(),
        owner: 1234,
    };
    assert_eq!(
        owner.outcome,
        CheckOutcome::Finding(DoctorFinding::Note(note))
    );
    assert_eq!(owner.id, CheckId::DeviceFiles);
    assert_eq!(owner.rule.as_deref(), Some(LOCAL_STATE_ANCESTOR_OWNER_RULE));
}

/// An ancestor the walk could not stat may be the one somebody else owns,
/// so the owners are not answered from the part the walk did reach.
#[test]
fn test_ancestry_checks_leave_owners_unchecked_when_an_ancestor_was_unreadable() {
    let scan = LocalStateAncestryScan {
        violations: Vec::new(),
        owners: vec![AncestorOwnerFinding::for_test(Path::new("/srv"), 1234)],
        unreadable: Some("cannot read /srv/blocked".to_string()),
    };

    let checks = build_ancestry_checks(Path::new("/srv/blocked/home"), Ok(scan));

    let [check] = checks.as_slice() else {
        panic!("{checks:#?}");
    };
    assert_eq!(grade(&check.outcome), Grade::NotChecked);
    assert_eq!(
        check.message,
        "Local state ancestor ownership was not checked"
    );
    assert_eq!(
        check.reason_line().as_deref(),
        Some("cannot read /srv/blocked")
    );
}

/// An ancestry that cannot be resolved names the root as the rest of
/// device.files does, relative to the working directory.
#[test]
fn test_ancestry_checks_name_an_unresolvable_ancestry_relative_to_the_working_directory() {
    let home = local_state_temp_dir();
    let base_dir = home.path().canonicalize().unwrap();

    let checks = with_temp_cwd(&base_dir, || {
        build_ancestry_checks(&base_dir, Err("cannot resolve ancestry".to_string()))
    });

    let [check] = checks.as_slice() else {
        panic!("{checks:#?}");
    };
    assert_eq!(check.subject, DoctorSubject::Path(".".to_string()));
    assert_eq!(
        check.reason_line().as_deref(),
        Some("cannot resolve ancestry")
    );
}

/// A chain below a directory nobody can read cannot be walked, so neither
/// the modes nor the owners above the root are answered: device.files says
/// it did not check them, with the walk's own reason.
#[test]
fn test_ancestry_checks_report_an_ancestry_the_walk_cannot_read_as_not_checked() {
    if !permission_denial_can_be_staged(
        "test_ancestry_checks_report_an_ancestry_the_walk_cannot_read_as_not_checked",
    ) {
        return;
    }
    let outer = local_state_temp_dir();
    let blocked = outer.path().join("blocked");
    ensure_local_state_dir(&blocked);
    let home = blocked.join("home");
    ensure_local_state_dir(&home);
    set_mode(&blocked, 0o000);

    let checks = build_ancestry_checks(&home, walk_local_state_ancestry(&home));

    set_mode(&blocked, 0o700);
    let [check] = checks.as_slice() else {
        panic!("{checks:#?}");
    };
    assert_eq!(check.id, CheckId::DeviceFiles);
    assert_eq!(grade(&check.outcome), Grade::NotChecked);
    assert_eq!(check.message, "Local state ancestry could not be resolved");
    assert!(
        (check.reason_line()).is_some_and(|reason| reason.contains("local state ancestry")),
        "{check:#?}"
    );
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Run device.files over the local state root at `base_dir`.
fn walk_local_state(base_dir: &Path) -> Vec<DoctorCheck> {
    let session = LocalStateSession::open(base_dir.to_path_buf()).unwrap();
    let mut log = DoctorCheckLog::new();
    check_device_files(&mut log, &Ok(&session), &[]);
    log.into_checks()
}

#[test]
fn test_device_files_reports_an_owner_only_tree_as_one_ok_check() {
    let _guard = LocalStateWarningGuard::new();
    let home = local_state_temp_dir();
    ensure_local_state_dir(&home.path().join("keys"));
    save_local_state_file(&home.path().join("config.toml"), "member_handle = \"a\"\n");

    let checks = walk_local_state(home.path());

    let [check] = checks.as_slice() else {
        panic!("{checks:#?}");
    };
    assert_eq!(check.id, CheckId::DeviceFiles);
    assert_eq!(grade(&check.outcome), Grade::Ok);
    assert_eq!(check.message, "Local state entries are owner-only");
    let shown = format_path_relative_to_cwd(home.path());
    assert_eq!(check.subject, DoctorSubject::Path(shown));
}

/// Each reachable entry is its own finding, and a private key file is
/// recognised by where it lies in the keystore, active or not.
#[test]
fn test_device_files_reports_each_reachable_entry_by_what_it_holds() {
    let _guard = LocalStateWarningGuard::new();
    let home = local_state_temp_dir();
    let key_dir = home.path().join("keys/alice/OLDKID");
    for dir in ["keys", "keys/alice", "keys/alice/OLDKID"] {
        ensure_local_state_dir(&home.path().join(dir));
    }
    let private_key = key_dir.join("private.json");
    save_local_state_file(&private_key, "{}");
    set_mode(&private_key, 0o620);
    let config = home.path().join("config.toml");
    save_local_state_file(&config, "");
    set_mode(&config, 0o644);
    set_mode(&home.path().join("keys"), 0o755);

    let checks = walk_local_state(home.path());

    let mut issues: Vec<DeviceIssue> = (checks.iter())
        .filter_map(|check| match check.issue_kind() {
            Some(DoctorIssueKind::Device(issue)) => Some(issue.clone()),
            _ => None,
        })
        .collect();
    issues.sort_by_key(|issue| format!("{issue:?}"));
    let mut expected = vec![
        DeviceIssue::LocalStateExposed { path: config },
        DeviceIssue::LocalStateExposed {
            path: home.path().join("keys"),
        },
        DeviceIssue::PrivateKeyFileExposed { path: private_key },
    ];
    expected.sort_by_key(|issue| format!("{issue:?}"));
    assert_eq!(issues, expected, "{checks:#?}");
}

/// The reason repeats the message the command prints as a warning, so the
/// operator reads the same repair in the report and on stderr.
#[test]
fn test_device_files_carries_the_warning_message_as_the_reason() {
    let _guard = LocalStateWarningGuard::new();
    let home = local_state_temp_dir();
    let keys = home.path().join("keys");
    ensure_local_state_dir(&keys);
    set_mode(&keys, 0o750);

    let checks = walk_local_state(home.path());

    let reason = checks[0].reason_line().unwrap();
    assert!(reason.contains("0750"), "{reason}");
    assert!(reason.contains("chmod 0700"), "{reason}");
}

/// A walk that stopped at its bounds covered only part of the tree, so the
/// report says what stayed unchecked rather than calling it owner-only.
#[test]
fn test_device_files_reports_a_walk_that_stopped_before_the_whole_tree() {
    let _guard = LocalStateWarningGuard::new();
    let home = local_state_temp_dir();
    let mut nested = home.path().to_path_buf();
    for level in 0..7 {
        nested = nested.join(format!("level-{level}"));
        ensure_local_state_dir(&nested);
    }

    let checks = walk_local_state(home.path());

    let [check] = checks.as_slice() else {
        panic!("{checks:#?}");
    };
    assert_eq!(grade(&check.outcome), Grade::NotChecked);
    assert_eq!(
        check.message,
        "Permissions were not checked across the whole tree"
    );
    assert_eq!(check.rule.as_deref(), Some(LOCAL_STATE_PERMISSIONS_RULE));
}

/// A root that does not exist yet holds no entry to judge, and its ancestry
/// is still inspected, since a directory another user can write is why the
/// root may be missing.
#[test]
fn test_device_files_inspects_the_ancestry_of_a_root_that_does_not_exist_yet() {
    let _guard = LocalStateWarningGuard::new();
    let outer = local_state_temp_dir();
    let shared = outer.path().join("shared");
    ensure_local_state_dir(&shared);
    set_mode(&shared, 0o777);

    let checks = walk_local_state(&shared.join("missing-home"));

    let writable = DeviceIssue::AncestorWritable {
        path: fs::canonicalize(&shared).unwrap(),
    };
    assert!(
        (checks.iter()).any(|check| check.issue_kind() == Some(&writable.clone().into())),
        "{checks:#?}"
    );
    let tree = (checks.iter())
        .find(|check| check.outcome == CheckOutcome::NotApplicable)
        .unwrap_or_else(|| panic!("{checks:#?}"));
    assert_eq!(
        tree.message,
        "Local state permissions skipped because the local state root does not exist yet"
    );
    let reason = (checks.iter())
        .find(|check| check.issue_kind() == Some(&writable.clone().into()))
        .and_then(DoctorCheck::reason_line)
        .unwrap();
    assert!(reason.contains("chmod go-w"), "{reason}");
}
