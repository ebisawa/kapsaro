// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests how doctor resolves its targets: merged workspace selections, checks
//! filed under each target once, resolution failures that leave the rest of
//! the diagnosis running, and checks that stay bound to the directories the
//! run opened even when their paths are replaced.

use std::fs;
use std::path::{Path, PathBuf};

use super::service_doctor_fixtures::{checks_of, execute_doctor, is_blocked, Scene};
use crate::service::config::LocalStateSession;
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::ci::{DoctorCiReadiness, DoctorStrictKeyChecking};
use crate::service::doctor::finding::{
    DeviceIssue, DoctorIssueKind, KeyIssue, UnsafeEntryReason, WorkspaceIssue,
};
use crate::service::doctor::key::set_post_keystore_open_hook;
use crate::service::doctor::types::{
    CheckOutcome, DoctorCheck, DoctorReport, DoctorSubject, DoctorTargetKind,
};
use crate::service::doctor::{
    DoctorRequest, DoctorSelection, DoctorWorkspaceResolution, DoctorWorkspaceSource,
};
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::{ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE};
use crate::{Error, Result};
use tempfile::TempDir;

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;

fn initialized_workspace() -> TempDir {
    let workspace = TempDir::new().unwrap();
    for path in ["members/active", "members/incoming", "secrets"] {
        fs::create_dir_all(workspace.path().join(path)).unwrap();
    }
    workspace
}

fn select(path: impl Into<PathBuf>, source: DoctorWorkspaceSource) -> DoctorWorkspaceResolution {
    DoctorWorkspaceResolution::Selection {
        access: WorkspaceAccess::open(path.into(), WorkspaceKind::Regular).unwrap(),
        source,
    }
}

fn select_global(path: &Path) -> DoctorWorkspaceResolution {
    DoctorWorkspaceResolution::Selection {
        access: WorkspaceAccess::open(path, WorkspaceKind::Global).unwrap(),
        source: DoctorWorkspaceSource::Global,
    }
}

fn request(
    workspaces: Vec<DoctorWorkspaceResolution>,
    local_state: Result<LocalStateSession>,
    member_handle: Result<Option<String>>,
) -> DoctorRequest {
    DoctorRequest {
        workspaces,
        local_state,
        member_handle,
        ci: DoctorCiReadiness::Inactive,
        strict_key_checking: DoctorStrictKeyChecking::Enabled,
        selection: DoctorSelection::default(),
        workspace_creatable: false,
        current_dir: None,
    }
}

fn open_home(home: &Path) -> Result<LocalStateSession> {
    LocalStateSession::open(home.to_path_buf())
}

fn has_check(report: &DoctorReport, id: CheckId, expected: Grade) -> bool {
    (checks_of(report, id).iter()).any(|check| grade(&check.outcome) == expected)
}

fn find_check(report: &DoctorReport, id: CheckId, expected: Grade) -> &DoctorCheck {
    (report.checks().iter())
        .find(|check| check.id == id && grade(&check.outcome) == expected)
        .unwrap_or_else(|| panic!("{id} at {expected:?} not found: {:#?}", report.checks()))
}

fn issue_kinds(report: &DoctorReport) -> Vec<&DoctorIssueKind> {
    report.issues().iter().map(|issue| &issue.kind).collect()
}

/// The global tree is judged by mode and by type, apart: an entry others can
/// read is to do, a symlink is must fix, and doctor changes neither.
#[cfg(unix)]
#[test]
fn test_doctor_distinguishes_global_permissions_from_unsafe_entries() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let global = initialized_workspace();
    let local = TempDir::new().unwrap();
    let exposed = global.path().join("secrets/exposed.txt");
    fs::write(&exposed, "preserved contents").unwrap();
    fs::set_permissions(&exposed, fs::Permissions::from_mode(0o644)).unwrap();
    let link = global.path().join("secrets/link");
    symlink(&exposed, &link).unwrap();

    let report = execute_doctor(request(
        vec![select_global(global.path())],
        open_home(local.path()),
        Ok(None),
    ));

    let kinds = issue_kinds(&report);
    let readable = WorkspaceIssue::GlobalPermissionsExposed {
        path: exposed.clone(),
    };
    assert!(kinds.contains(&&readable.into()), "{kinds:#?}");
    let unsafe_link = WorkspaceIssue::GlobalEntryUnsafe {
        path: link,
        reason: UnsafeEntryReason::UnexpectedType,
    };
    assert!(kinds.contains(&&unsafe_link.into()), "{kinds:#?}");
    for check in checks_of(&report, CheckId::WorkspaceFiles) {
        assert_eq!(
            check.rule.as_deref(),
            Some("W_GLOBAL_WORKSPACE_PERMISSIONS")
        );
    }
    let mode = fs::metadata(&exposed).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
    assert_eq!(fs::read_to_string(&exposed).unwrap(), "preserved contents");
    assert_eq!(fs::read_dir(local.path()).unwrap().count(), 0);
}

#[test]
fn test_doctor_candidate_search_retains_incomplete_layout_and_excludes_global() {
    use crate::service::workspace::{detect_workspace_candidate_path, WorkspaceCreationTarget};
    let home = TempDir::new().unwrap();
    let global = home.path().join(".kapsaro");
    fs::create_dir(&global).unwrap();
    assert_eq!(
        detect_workspace_candidate_path(home.path(), None).unwrap(),
        global.canonicalize().unwrap()
    );
    let excluded = WorkspaceCreationTarget::open(&global, WorkspaceKind::Global).unwrap();
    assert_eq!(
        detect_workspace_candidate_path(home.path(), Some(&excluded))
            .unwrap_err()
            .kind(),
        crate::ErrorKind::NotFound
    );
}

/// The local state checks run once for the run, and each workspace target
/// gets its own workspace and member checks.
#[test]
fn test_doctor_reports_both_workspace_targets_and_common_state_once() {
    let regular = initialized_workspace();
    let global = initialized_workspace();
    let home = TempDir::new().unwrap();

    let report = execute_doctor(request(
        vec![
            select(regular.path(), DoctorWorkspaceSource::AutoDetect),
            select_global(global.path()),
        ],
        open_home(home.path()),
        Ok(Some(ALICE.to_string())),
    ));

    assert_eq!(report.targets().len(), 3);
    assert_eq!(checks_of(&report, CheckId::KeyKeystore).len(), 1);
    assert_eq!(checks_of(&report, CheckId::DeviceTrustStore).len(), 1);
    for target in [0, 1] {
        let incoming = checks_of(&report, CheckId::MembersIncoming);
        assert!(
            incoming.iter().any(|check| check.target == Some(target)),
            "{target}: {incoming:#?}"
        );
    }
    let gitless = checks_of(&report, CheckId::WorkspaceGitless);
    assert!(gitless
        .iter()
        .any(|check| check.target == Some(1) && check.outcome == CheckOutcome::Ok));
}

/// Two selections of one directory are one target, which keeps the global
/// kind and both sources, and is diagnosed once.
#[test]
fn test_doctor_merges_alias_targets_and_retains_global_kind_and_sources() {
    let workspace = initialized_workspace();
    let home = TempDir::new().unwrap();

    let report = execute_doctor(request(
        vec![
            select(workspace.path(), DoctorWorkspaceSource::Cli),
            select_global(&workspace.path().join(".")),
        ],
        open_home(home.path()),
        Ok(None),
    ));

    assert_eq!(report.targets().len(), 2);
    assert_eq!(report.targets()[0].kind, DoctorTargetKind::GlobalWorkspace);
    assert_eq!(
        report.targets()[0].sources,
        vec![DoctorWorkspaceSource::Cli, DoctorWorkspaceSource::Global]
    );
    assert_eq!(checks_of(&report, CheckId::WorkspaceLayout).len(), 1);
}

/// A local state root and a global workspace that cannot be resolved are each
/// a must fix of their own, and the workspace that did resolve is still
/// diagnosed.
#[test]
fn test_doctor_continues_workspace_checks_after_local_and_global_resolution_failures() {
    let workspace = initialized_workspace();

    let report = execute_doctor(request(
        vec![
            select(workspace.path(), DoctorWorkspaceSource::Cli),
            DoctorWorkspaceResolution::Failure {
                error: Error::build_config_error("HOME must be absolute"),
                source: DoctorWorkspaceSource::Global,
                kind: WorkspaceKind::Global,
            },
        ],
        Err(Error::build_config_error("local state unavailable")),
        Err(Error::build_config_error("invalid owner configuration")),
    ));

    assert_eq!(report.exit_code(), 1);
    let kinds = issue_kinds(&report);
    assert!(kinds.contains(&&DeviceIssue::LocalStateUnresolvable.into()));
    assert!(kinds.contains(&&WorkspaceIssue::Unresolvable.into()));
    assert!(is_blocked(&report, CheckId::KeyKeystore));
    let incoming = checks_of(&report, CheckId::MembersIncoming);
    assert!(incoming
        .iter()
        .any(|check| check.target == Some(0) && check.outcome == CheckOutcome::Ok));
    assert!(report
        .checks()
        .iter()
        .any(|check| check.target == Some(1) && grade(&check.outcome) == Grade::MustFix));
}

/// A local state root that cannot be resolved is device.home's must fix,
/// with the reason the caller's resolution gave; the local state checks
/// resting on it do not run.
#[test]
fn test_doctor_reports_an_unresolvable_local_state_with_its_reason() {
    let report = execute_doctor(request(
        Vec::new(),
        Err(Error::build_config_error("local-state root is unavailable")),
        Ok(None),
    ));

    let home = find_check(&report, CheckId::DeviceHome, Grade::MustFix);
    assert_eq!(
        home.reason_line().as_deref(),
        Some("local-state root is unavailable")
    );
    assert!(is_blocked(&report, CheckId::DeviceFiles));
    assert!(is_blocked(&report, CheckId::KeyKeystore));
}

#[test]
fn test_doctor_keeps_selected_root_after_path_replacement() {
    let workspace = initialized_workspace();
    let home = TempDir::new().unwrap();
    let access = WorkspaceAccess::open(workspace.path(), WorkspaceKind::Global).unwrap();
    let moved = workspace.path().with_extension("doctor-moved");
    fs::rename(workspace.path(), &moved).unwrap();
    fs::create_dir(workspace.path()).unwrap();

    let report = execute_doctor(request(
        vec![DoctorWorkspaceResolution::Selection {
            access,
            source: DoctorWorkspaceSource::Global,
        }],
        open_home(home.path()),
        Ok(None),
    ));

    assert!(has_check(&report, CheckId::WorkspaceLayout, Grade::Ok));
    fs::remove_dir_all(moved).unwrap();
}

/// The keystore is read through the root opened before its path was
/// replaced: the empty keys/ there, not the replacement without one.
#[test]
fn test_doctor_keeps_local_state_selected_before_path_replacement() {
    let parent = TempDir::new().unwrap();
    let home = parent.path().join("home");
    fs::create_dir_all(home.join("keys")).unwrap();
    let local_state = LocalStateSession::open(&home);
    fs::rename(&home, parent.path().join("original")).unwrap();
    fs::create_dir(&home).unwrap();

    let report = execute_doctor(request(Vec::new(), local_state, Ok(None)));

    let keystore = find_check(&report, CheckId::KeyKeystore, Grade::MustFix);
    assert!(
        matches!(
            keystore.issue_kind(),
            Some(DoctorIssueKind::Key(KeyIssue::EmptyKeystore { .. }))
        ),
        "{keystore:#?}"
    );
}

#[test]
fn test_doctor_reports_selected_workspace_structure_failure() {
    for (source, label, partial) in [
        (DoctorWorkspaceSource::Cli, "CLI option", false),
        (
            DoctorWorkspaceSource::Environment,
            "environment variable",
            true,
        ),
        (DoctorWorkspaceSource::Config, "global configuration", true),
    ] {
        let workspace = TempDir::new().unwrap();
        let home = TempDir::new().unwrap();
        if partial {
            fs::create_dir_all(workspace.path().join("members/active")).unwrap();
        }

        let report = execute_doctor(request(
            vec![select(workspace.path(), source)],
            open_home(home.path()),
            Ok(Some(ALICE.to_string())),
        ));

        assert!(
            has_check(&report, CheckId::WorkspaceLayout, Grade::MustFix),
            "{label}"
        );
        let target = find_check(&report, CheckId::WorkspaceTarget, Grade::Ok);
        assert!(target.message.contains(label), "{label}");
        assert_eq!(report.exit_code(), 1, "{label}");
    }
}

#[test]
fn test_doctor_reports_empty_incoming_as_ok() {
    let workspace = initialized_workspace();
    let home = TempDir::new().unwrap();

    let report = execute_doctor(request(
        vec![select(workspace.path(), DoctorWorkspaceSource::Cli)],
        open_home(home.path()),
        Ok(Some(ALICE.to_string())),
    ));

    assert!(has_check(&report, CheckId::MembersIncoming, Grade::Ok));
}

#[test]
fn test_doctor_reports_auto_detected_workspace_source() {
    let workspace = initialized_workspace();
    let home = TempDir::new().unwrap();

    let report = execute_doctor(request(
        vec![select(workspace.path(), DoctorWorkspaceSource::AutoDetect)],
        open_home(home.path()),
        Ok(Some(ALICE.to_string())),
    ));

    let target = find_check(&report, CheckId::WorkspaceTarget, Grade::Ok);
    assert!(target.message.contains("auto-detection"), "{target:#?}");
    assert!(has_check(&report, CheckId::MembersIncoming, Grade::Ok));
}

/// No workspace found by auto-detection is not in use, and the local state
/// checks still run.
#[test]
fn test_doctor_uses_unresolved_workspace_and_continues_diagnostics() {
    let home = TempDir::new().unwrap();

    let report = execute_doctor(request(
        vec![DoctorWorkspaceResolution::Missing {
            path: None,
            source: DoctorWorkspaceSource::AutoDetect,
            kind: WorkspaceKind::Regular,
        }],
        open_home(home.path()),
        Ok(Some(ALICE.to_string())),
    ));

    assert!(has_check(
        &report,
        CheckId::WorkspaceTarget,
        Grade::NotApplicable
    ));
    assert!(has_check(&report, CheckId::KeyKeystore, Grade::MustFix));
}

#[test]
fn test_doctor_reports_workspace_resolution_failure_and_continues_diagnostics() {
    let home = TempDir::new().unwrap();

    let report = execute_doctor(request(
        vec![DoctorWorkspaceResolution::Failure {
            error: Error::build_config_error("invalid configured workspace"),
            source: DoctorWorkspaceSource::Config,
            kind: WorkspaceKind::Regular,
        }],
        open_home(home.path()),
        Ok(Some(ALICE.to_string())),
    ));

    let target = find_check(&report, CheckId::WorkspaceTarget, Grade::MustFix);
    assert_eq!(
        target.reason_line().as_deref(),
        Some("invalid configured workspace")
    );
    assert!(has_check(&report, CheckId::KeyKeystore, Grade::MustFix));
}

/// Swap the keystore at `home` for the one at `replacement` right after the
/// diagnosis opened it.
fn replace_keystore_after_open(home: &Path, replacement: &Path) {
    let keystore_root = home.join("keys");
    let opened_keystore = home.join("keys.opened");
    let replacement_keystore = replacement.join("keys");
    set_post_keystore_open_hook(move || {
        fs::rename(&keystore_root, &opened_keystore).unwrap();
        fs::rename(&replacement_keystore, &keystore_root).unwrap();
    });
}

/// The reader named from the keystore, their key pair and the approval record
/// their key signed all come from the keystore the run opened, not from the
/// one its path names later, which holds another member's key.
#[test]
fn test_doctor_uses_opened_keystore_identity_for_owner_and_trust_store() {
    let scene = Scene::new(&[ALICE]);
    scene.save_empty_trust_store(ALICE);
    let replacement = Scene::new(&[BOB]);
    replace_keystore_after_open(scene.home.path(), replacement.home.path());

    let report = scene.run_with(Ok(None), DoctorCiReadiness::Inactive);

    let keystore = find_check(&report, CheckId::KeyKeystore, Grade::Ok);
    assert_eq!(keystore.subject, DoctorSubject::Member(ALICE.to_string()));
    assert!(has_check(&report, CheckId::KeyPair, Grade::Ok));
    let trust = find_check(&report, CheckId::DeviceTrustStore, Grade::Ok);
    assert_eq!(trust.message, "Local trust store is present and verified");
}

/// The opened keystore holds two members, so the reader cannot be named from
/// it, even once its path names a keystore holding one.
#[test]
fn test_doctor_stays_bound_to_the_opened_keystore_for_ambiguous_owner() {
    let scene = Scene::new(&[ALICE, BOB]);
    let replacement = Scene::new(&[ALICE]);
    replace_keystore_after_open(scene.home.path(), replacement.home.path());

    let report = scene.run_with(Ok(None), DoctorCiReadiness::Inactive);

    let keystore = find_check(&report, CheckId::KeyKeystore, Grade::MustFix);
    assert_eq!(
        keystore.issue_kind(),
        Some(&KeyIssue::OwnerUnresolvable.into())
    );
    assert!(is_blocked(&report, CheckId::KeyMember));
    assert!(is_blocked(&report, CheckId::DeviceTrustStore));
}

/// A handle setting the caller could not resolve, from somewhere other than
/// config.toml, leaves the reader unnamed: key.keystore's must fix with the
/// caller's reason, which the reader's key checks rest on.
#[test]
fn test_doctor_reports_a_member_handle_the_caller_could_not_resolve() {
    let scene = Scene::new(&[ALICE]);
    let error = Error::build_config_error("invalid member handle setting");

    let report = scene.run_with(Err(error), DoctorCiReadiness::Inactive);

    let keystore = find_check(&report, CheckId::KeyKeystore, Grade::MustFix);
    assert_eq!(
        keystore.issue_kind(),
        Some(&KeyIssue::OwnerUnresolvable.into())
    );
    assert_eq!(
        keystore.reason_line().as_deref(),
        Some("invalid member handle setting")
    );
    assert!(is_blocked(&report, CheckId::KeyMember));
}
