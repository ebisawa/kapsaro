// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Grades every doctor check id in every situation the diagnosis can report,
//! one row per situation: the result, the severity of an issue, and the area.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::artifacts::{
    build_damaged_artifact_check, build_disclosure_history_check, build_discovered_check,
    build_hpke_suite_check, build_recipient_handle_mismatch_check, build_recipient_set_checks,
    build_signature_alg_check, build_signer_active_check, build_skipped_entry_check,
    build_uninspectable_recipients_check, build_unjudged_member_checks,
    build_unreadable_active_members_check, build_unreadable_artifact_check, check_artifact_format,
    check_valid_artifact_signature, StoreUnderCheck,
};
use super::build_inspection_failure;
use super::ci::{check_ci_readiness, DoctorCiReadiness, DoctorStrictKeyChecking};
use super::finding::{
    DeviceIssue, DoctorArea, DoctorMemberKey, MemberIssue, SecretIssue, WorkspaceIssue,
};
use super::local_state::permissions::{
    build_ancestor_owner_check, build_native_ancestors_check, build_owner_only_check,
    build_permission_check, build_unscanned_ancestor_owner_check, build_unscanned_check,
};
use super::local_state::staging::{
    build_no_residue_check, build_residue_check, build_unsearched_check,
};
use super::local_state::{
    build_configuration_check, build_empty_keystore_check, build_ignored_entries_check,
    build_loadable_private_key_check, build_missing_keystore_root_check, build_owner_failure_check,
    build_paths_resolved_check, build_present_keystore_root_check, build_public_key_expiry_check,
    build_trust_store_failure_check, build_unchecked_member_approval,
    build_uninspectable_keystore_member_check, build_unloadable_private_key_check,
    build_unnamed_owner_check, build_unsafe_keystore_root_check, build_unused_keystore_check,
    check_active_member_approval, check_configured_active_kid, check_existing_member_keystore,
    check_missing_active_kid, check_missing_member_keystore, check_missing_trust_store,
    check_unreadable_active_kid, check_unresolved_trust_store_owner, check_verified_trust_store,
};
use super::members::{
    build_github_check, build_invalid_member_file_check, build_member_expiry_check,
    build_member_key_kind_check, build_valid_member_file_check, check_duplicate_kid,
    check_empty_incoming_members, check_members, check_missing_active_members,
    check_missing_github_binding, check_pending_incoming_members, check_present_active_members,
    KeyKindCensus, MEMBER_KEM_REPORT, MEMBER_SIG_REPORT,
};
use super::reader::DoctorKeySource;
use super::types::{CheckOutcome, DoctorCheck, DoctorSubject};
use super::workspace::{build_global_permission_check, check_workspace};
use super::{DoctorWorkspaceResolution, DoctorWorkspaceSource};
use crate::error::codes::{
    LOCAL_KEYSTORE_MISSING_RECOVERY, LOCAL_STATE_PATH_UNSAFE_RECOVERY,
    LOCAL_STATE_PRIVATE_KEY_EXPOSED_RECOVERY, TRUST_SIGNER_KEY_MISSING_RECOVERY,
};
use crate::feature::context::expiry::KeyExpiryStatus;
use crate::feature::envelope::suite::WrapSuiteSet;
use crate::feature::trust::judgment::CurrentMemberMatch;
use crate::feature::trust::recipient_sets::RecipientHandleMismatch;
use crate::format::signature::SigAlg;
use crate::io::verify_online::{VerificationResult, VerifiedGithubIdentity};
use crate::io::workspace::members::MemberStatus;
use crate::model::identity::MemberHandle;
use crate::model::trust_store::{KnownKey, KnownKeyApprovalVia};
use crate::service::key::EnvironmentKeyIdentity;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::permission::PermissionViolationKind;
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::{
    load_fixture_public_key, setup_test_workspace_from_fixtures, ALICE_MEMBER_HANDLE,
    BOB_MEMBER_HANDLE,
};
use crate::Error;
use tempfile::TempDir;

use Grade::{MustFix, NotApplicable, NotChecked, Note, ToDo};

const KEY: DoctorArea = DoctorArea::Key;
const MEMBERS: DoctorArea = DoctorArea::Members;
const SECRETS: DoctorArea = DoctorArea::Secrets;
const DEVICE: DoctorArea = DoctorArea::Device;
const WORKSPACE: DoctorArea = DoctorArea::Workspace;

/// One graded situation, and the check doctor reports for it.
///
/// The label is the check id and the situation, separated by ": ".
struct Row {
    grade: Grade,
    area: DoctorArea,
    label: &'static str,
    check: DoctorCheck,
}

fn row(grade: Grade, area: DoctorArea, label: &'static str, check: DoctorCheck) -> Row {
    Row {
        grade,
        area,
        label,
        check,
    }
}

/// The single check with `id` among `checks`.
fn only(checks: Vec<DoctorCheck>, id: &str) -> DoctorCheck {
    let mut matching: Vec<_> = checks.into_iter().filter(|check| check.id == id).collect();
    assert_eq!(matching.len(), 1, "expected one {id}: {matching:#?}");
    matching.remove(0)
}

fn path(value: &str) -> PathBuf {
    PathBuf::from(value)
}

fn subject() -> DoctorSubject {
    DoctorSubject::Artifact("default.kvenc".to_string())
}

fn store_under_check() -> StoreUnderCheck<'static> {
    StoreUnderCheck {
        name: "default.kvenc".to_string(),
        path: Path::new("secrets/default.kvenc"),
        subject: subject(),
    }
}

fn io_error(recovery: Option<&'static str>) -> Error {
    let error = Error::build_io_error("simulated failure");
    match recovery {
        Some(code) => error.with_recovery(code),
        None => error,
    }
}

fn member_key(handle: &str) -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: handle.to_string(),
        kid: format!("{}KID", handle.to_uppercase()),
    }
}

fn known_key(handle: &str, kid: &str) -> KnownKey {
    KnownKey {
        kid: kid.to_string(),
        subject_handle: handle.to_string(),
        approved_at: "2026-01-01T00:00:00Z".to_string(),
        approved_via: KnownKeyApprovalVia::ManualReview,
        evidence: None,
        extra: BTreeMap::new(),
    }
}

/// A workspace directory with the given status directories, outside any git checkout.
fn workspace_dir(dirs: &[&str]) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in dirs {
        fs::create_dir_all(dir.path().join(name)).unwrap();
    }
    dir
}

fn workspace_checks(dir: &Path, kind: WorkspaceKind) -> Vec<DoctorCheck> {
    check_workspace(&DoctorWorkspaceResolution::Selection {
        access: WorkspaceAccess::open(dir.to_path_buf(), kind).unwrap(),
        source: DoctorWorkspaceSource::Cli,
    })
    .checks
}

fn missing_workspace(source: DoctorWorkspaceSource, kind: WorkspaceKind) -> DoctorCheck {
    only(
        check_workspace(&DoctorWorkspaceResolution::Missing {
            path: Some(path("/nowhere/.kapsaro")),
            source,
            kind,
        })
        .checks,
        "workspace.resolve",
    )
}

const FULL_LAYOUT: [&str; 3] = ["members/active", "members/incoming", "secrets"];

fn workspace_rows() -> Vec<Row> {
    let complete = workspace_dir(&FULL_LAYOUT);
    let project = workspace_checks(complete.path(), WorkspaceKind::Regular);
    let global = workspace_checks(complete.path(), WorkspaceKind::Global);
    let partial = workspace_dir(&["members/active"]);
    let incomplete = workspace_checks(partial.path(), WorkspaceKind::Regular);
    let failure = DoctorWorkspaceResolution::Failure {
        error: Error::build_config_error("HOME is not set"),
        source: DoctorWorkspaceSource::Global,
        kind: WorkspaceKind::Global,
    };
    vec![
        row(
            Grade::Ok,
            WORKSPACE,
            "workspace.resolve: selected workspace opened",
            only(project.clone(), "workspace.resolve"),
        ),
        row(
            NotApplicable,
            WORKSPACE,
            "workspace.resolve: no auto-detected candidate",
            missing_workspace(DoctorWorkspaceSource::AutoDetect, WorkspaceKind::Regular),
        ),
        row(
            NotApplicable,
            WORKSPACE,
            "workspace.resolve: global workspace not created",
            missing_workspace(DoctorWorkspaceSource::Global, WorkspaceKind::Global),
        ),
        row(
            MustFix,
            WORKSPACE,
            "workspace.resolve: explicitly selected workspace missing",
            missing_workspace(DoctorWorkspaceSource::Cli, WorkspaceKind::Regular),
        ),
        row(
            MustFix,
            WORKSPACE,
            "workspace.resolve: resolution failed",
            only(check_workspace(&failure).checks, "workspace.resolve"),
        ),
        row(
            Grade::Ok,
            WORKSPACE,
            "workspace.structure: all directories present",
            only(project.clone(), "workspace.structure"),
        ),
        row(
            MustFix,
            WORKSPACE,
            "workspace.structure: directories missing",
            only(incomplete, "workspace.structure"),
        ),
        row(
            Note,
            WORKSPACE,
            "workspace.gitless: project workspace outside git",
            only(project, "workspace.gitless"),
        ),
        row(
            Grade::Ok,
            WORKSPACE,
            "workspace.gitless: global workspace without git",
            only(global, "workspace.gitless"),
        ),
        row(
            MustFix,
            WORKSPACE,
            "workspace.identity: selections could not be compared",
            build_inspection_failure(
                "workspace.identity",
                WorkspaceIssue::IdentityUnknown,
                "workspace",
                &io_error(None),
            ),
        ),
        row(
            ToDo,
            WORKSPACE,
            "global_workspace.permissions: entry reachable by others",
            global_permission(PermissionViolationKind::InsecureMode),
        ),
        row(
            ToDo,
            WORKSPACE,
            "global_workspace.permissions: ancestor writable by others",
            global_permission(PermissionViolationKind::InsecureAncestor),
        ),
        row(
            MustFix,
            WORKSPACE,
            "global_workspace.permissions: entry owned by another user",
            global_permission(PermissionViolationKind::ForeignOwner),
        ),
        row(
            MustFix,
            WORKSPACE,
            "global_workspace.permissions: entry could not be read",
            global_permission(PermissionViolationKind::Unreadable),
        ),
        row(
            MustFix,
            WORKSPACE,
            "global_workspace.permissions: undecodable entry name",
            global_permission(PermissionViolationKind::UndecodableName),
        ),
        row(
            MustFix,
            WORKSPACE,
            "global_workspace.permissions: unexpected entry type",
            global_permission(PermissionViolationKind::UnexpectedEntryType),
        ),
        row(
            MustFix,
            WORKSPACE,
            "global_workspace.permissions: entry replaced during scan",
            global_permission(PermissionViolationKind::ReplacedEntry),
        ),
        row(
            NotChecked,
            WORKSPACE,
            "global_workspace.permissions: ancestor unreadable",
            global_permission(PermissionViolationKind::UnreadableAncestor),
        ),
        row(
            NotChecked,
            WORKSPACE,
            "global_workspace.permissions: ancestry unresolvable",
            global_permission(PermissionViolationKind::UnresolvableAncestry),
        ),
        row(
            NotChecked,
            WORKSPACE,
            "global_workspace.permissions: scan stopped at its bounds",
            global_permission(PermissionViolationKind::IncompleteScan),
        ),
    ]
}

fn global_permission(kind: PermissionViolationKind) -> DoctorCheck {
    build_global_permission_check(kind, &path("/g/secrets"), "reason")
}

fn local_state_rows() -> Vec<Row> {
    let base = path("/home/alice/.kapsaro");
    vec![
        row(
            MustFix,
            DEVICE,
            "local_state.resolve: local state root unresolved",
            build_inspection_failure(
                "local_state.resolve",
                DeviceIssue::LocalStateUnresolvable,
                "local state",
                &io_error(None),
            ),
        ),
        row(
            MustFix,
            DEVICE,
            "local_state.inspect: local state not inspectable",
            build_inspection_failure(
                "local_state.inspect",
                DeviceIssue::LocalStateUninspectable,
                "local state",
                &io_error(None),
            ),
        ),
        row(
            MustFix,
            DEVICE,
            "local_state.owner.resolve: owner setting unreadable",
            build_inspection_failure(
                "local_state.owner.resolve",
                DeviceIssue::OwnerSettingUnreadable,
                "local state",
                &io_error(None),
            ),
        ),
        row(
            Grade::Ok,
            DEVICE,
            "config.paths: paths resolved",
            build_paths_resolved_check(&base.join("keys")),
        ),
        row(
            Grade::Ok,
            DEVICE,
            "config.validation: config loads",
            build_configuration_check(&base.join("config.toml"), Ok(())),
        ),
        row(
            MustFix,
            DEVICE,
            "config.validation: config does not load",
            build_configuration_check(&base.join("config.toml"), Err(io_error(None))),
        ),
        row(
            Grade::Ok,
            DEVICE,
            "local_state.permissions: owner-only",
            build_owner_only_check(&base),
        ),
        row(
            ToDo,
            DEVICE,
            "local_state.permissions: entry reachable by others",
            build_permission_check(
                PermissionViolationKind::InsecureMode,
                Path::new("secrets/default.kvenc"),
                "mode",
            ),
        ),
        row(
            ToDo,
            DEVICE,
            "local_state.permissions: ancestor writable by others",
            build_permission_check(
                PermissionViolationKind::InsecureAncestor,
                Path::new("secrets/default.kvenc"),
                "ancestor",
            ),
        ),
        row(
            MustFix,
            DEVICE,
            "local_state.permissions: entry owned by another user",
            build_permission_check(
                PermissionViolationKind::ForeignOwner,
                Path::new("secrets/default.kvenc"),
                "owner",
            ),
        ),
        row(
            NotChecked,
            DEVICE,
            "local_state.permissions: root not opened",
            build_unscanned_check(&base),
        ),
        row(
            MustFix,
            DEVICE,
            "local_state.permissions: entry unreadable",
            build_permission_check(
                PermissionViolationKind::Unreadable,
                Path::new("secrets/default.kvenc"),
                "unreadable",
            ),
        ),
        row(
            MustFix,
            DEVICE,
            "local_state.permissions: undecodable entry name",
            build_permission_check(
                PermissionViolationKind::UndecodableName,
                Path::new("secrets/default.kvenc"),
                "name",
            ),
        ),
        row(
            MustFix,
            DEVICE,
            "local_state.permissions: unexpected entry type",
            build_permission_check(
                PermissionViolationKind::UnexpectedEntryType,
                Path::new("secrets/default.kvenc"),
                "type",
            ),
        ),
        row(
            MustFix,
            DEVICE,
            "local_state.permissions: entry replaced during scan",
            build_permission_check(
                PermissionViolationKind::ReplacedEntry,
                Path::new("secrets/default.kvenc"),
                "replaced",
            ),
        ),
        row(
            NotChecked,
            DEVICE,
            "local_state.permissions: ancestor unreadable",
            build_permission_check(
                PermissionViolationKind::UnreadableAncestor,
                Path::new("secrets/default.kvenc"),
                "ancestor",
            ),
        ),
        row(
            NotChecked,
            DEVICE,
            "local_state.permissions: ancestry unresolvable",
            build_permission_check(
                PermissionViolationKind::UnresolvableAncestry,
                Path::new("secrets/default.kvenc"),
                "ancestry",
            ),
        ),
        row(
            NotChecked,
            DEVICE,
            "local_state.permissions: scan stopped at its bounds",
            build_permission_check(
                PermissionViolationKind::IncompleteScan,
                Path::new("secrets/default.kvenc"),
                "bounds",
            ),
        ),
        row(
            Grade::Ok,
            DEVICE,
            "local_state.write_residue: no residue",
            build_no_residue_check(&base),
        ),
        row(
            ToDo,
            DEVICE,
            "local_state.write_residue: staged entry left behind",
            build_residue_check(&base.join("keys/.tmp-1")),
        ),
        row(
            NotChecked,
            DEVICE,
            "local_state.write_residue: search incomplete",
            build_unsearched_check(&base, "too many entries".to_string()),
        ),
        row(
            Grade::Ok,
            DEVICE,
            "local_state.ancestor_owner: ancestors owned by user or root",
            build_native_ancestors_check(&base),
        ),
        row(
            Note,
            DEVICE,
            "local_state.ancestor_owner: ancestor owned by a third account",
            build_ancestor_owner_check(&path("/home"), 1234),
        ),
        row(
            NotChecked,
            DEVICE,
            "local_state.ancestor_owner: ancestry unresolved",
            build_unscanned_ancestor_owner_check(&base),
        ),
    ]
}

fn keystore_rows() -> Vec<Row> {
    let root = path("/home/alice/.kapsaro/keys");
    let owner = MemberHandle::try_from(ALICE_MEMBER_HANDLE).unwrap();
    let expiry = |result| build_public_key_expiry_check(&root.join("public.json"), result);
    vec![
        row(
            Grade::Ok,
            KEY,
            "keystore.root: present",
            build_present_keystore_root_check(&root),
        ),
        row(
            MustFix,
            KEY,
            "keystore.root: missing",
            build_missing_keystore_root_check(&root),
        ),
        row(
            MustFix,
            KEY,
            "keystore.root: unsafe",
            build_unsafe_keystore_root_check(&root, "symlink"),
        ),
        row(
            NotApplicable,
            KEY,
            "keystore.root: key from the environment",
            build_unused_keystore_check("keystore.root", &root),
        ),
        row(
            Grade::Ok,
            KEY,
            "keystore.member: owner key directory present",
            check_existing_member_keystore(ALICE_MEMBER_HANDLE),
        ),
        row(
            MustFix,
            KEY,
            "keystore.member: owner key directory missing",
            check_missing_member_keystore(ALICE_MEMBER_HANDLE),
        ),
        row(
            ToDo,
            KEY,
            "keystore.member: skipped root entries",
            build_ignored_entries_check(&root, vec!["notes.txt".to_string()]),
        ),
        row(
            MustFix,
            KEY,
            "keystore.member: namespace unsafe",
            build_uninspectable_keystore_member_check(
                &root,
                Some(&owner),
                &io_error(Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY)),
            ),
        ),
        row(
            MustFix,
            KEY,
            "keystore.member: owner handle invalid",
            build_owner_failure_check(&root, DoctorKeySource::Keystore, &io_error(None)),
        ),
        row(
            MustFix,
            KEY,
            "keystore.member: keystore holds no member",
            build_empty_keystore_check(&root),
        ),
        row(
            NotChecked,
            KEY,
            "keystore.member: several members, none chosen",
            build_unnamed_owner_check(&root, DoctorKeySource::Keystore, "ambiguous"),
        ),
        row(
            NotApplicable,
            KEY,
            "keystore.member: key from the environment, owner unnamed",
            build_unnamed_owner_check(&root, DoctorKeySource::Environment, "env"),
        ),
        row(
            NotApplicable,
            KEY,
            "keystore.member: key from the environment",
            build_unused_keystore_check("keystore.member", &root),
        ),
        row(
            Grade::Ok,
            KEY,
            "keystore.active_key: configured",
            check_configured_active_kid("KID"),
        ),
        row(
            MustFix,
            KEY,
            "keystore.active_key: not configured",
            check_missing_active_kid(ALICE_MEMBER_HANDLE),
        ),
        row(
            MustFix,
            KEY,
            "keystore.active_key: marker unreadable",
            check_unreadable_active_kid(ALICE_MEMBER_HANDLE, "corrupt"),
        ),
        row(
            Grade::Ok,
            KEY,
            "keystore.private_key: loadable",
            build_loadable_private_key_check(&root.join("private.json")),
        ),
        row(
            MustFix,
            KEY,
            "keystore.private_key: exposed to other users",
            build_unloadable_private_key_check(
                &root.join("private.json"),
                &io_error(Some(LOCAL_STATE_PRIVATE_KEY_EXPOSED_RECOVERY)),
            ),
        ),
        row(
            MustFix,
            KEY,
            "keystore.private_key: not loadable",
            build_unloadable_private_key_check(&root.join("private.json"), &io_error(None)),
        ),
        row(
            Grade::Ok,
            KEY,
            "keystore.expiry: valid",
            expiry(Ok(KeyExpiryStatus::Valid)),
        ),
        row(
            ToDo,
            KEY,
            "keystore.expiry: expiring soon",
            expiry(Ok(KeyExpiryStatus::ExpiringSoon {
                expires_at: "2027-01-01T00:00:00Z".to_string(),
                days_remaining: 10,
            })),
        ),
        row(
            MustFix,
            KEY,
            "keystore.expiry: expired",
            expiry(Ok(KeyExpiryStatus::Expired {
                expires_at: "2026-01-01T00:00:00Z".to_string(),
            })),
        ),
        row(
            MustFix,
            KEY,
            "keystore.expiry: expiry undeterminable",
            expiry(Err(io_error(None))),
        ),
    ]
}

fn trust_store_rows() -> Vec<Row> {
    let base = path("/home/alice/.kapsaro");
    let store = base.join("trust/alice.json");
    let bob = load_fixture_public_key(BOB_MEMBER_HANDLE);
    let approved = known_key(BOB_MEMBER_HANDLE, &bob.protected.kid);
    let integrity = |recovery| build_trust_store_failure_check(&store, &io_error(recovery));
    vec![
        row(
            Grade::Ok,
            DEVICE,
            "trust_store.present: present and verified",
            check_verified_trust_store(&store),
        ),
        row(
            NotApplicable,
            DEVICE,
            "trust_store.present: not created yet",
            check_missing_trust_store(&store),
        ),
        row(
            NotChecked,
            DEVICE,
            "trust_store.present: owner unresolved",
            check_unresolved_trust_store_owner(&base, DoctorKeySource::Keystore),
        ),
        row(
            NotApplicable,
            DEVICE,
            "trust_store.present: owner unresolved, key from the environment",
            check_unresolved_trust_store_owner(&base, DoctorKeySource::Environment),
        ),
        row(
            MustFix,
            DEVICE,
            "trust_store.integrity: keystore missing",
            integrity(Some(LOCAL_KEYSTORE_MISSING_RECOVERY)),
        ),
        row(
            MustFix,
            DEVICE,
            "trust_store.integrity: signer key missing",
            integrity(Some(TRUST_SIGNER_KEY_MISSING_RECOVERY)),
        ),
        row(
            MustFix,
            DEVICE,
            "trust_store.integrity: unsafe path",
            integrity(Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY)),
        ),
        row(
            MustFix,
            DEVICE,
            "trust_store.integrity: signature or format invalid",
            integrity(None),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "trust_store.active_approval: member approved",
            check_active_member_approval(&bob, std::slice::from_ref(&approved)),
        ),
        row(
            ToDo,
            MEMBERS,
            "trust_store.active_approval: member not approved",
            check_active_member_approval(&bob, &[]),
        ),
        row(
            NotChecked,
            MEMBERS,
            "trust_store.active_approval: member file unreadable",
            build_unchecked_member_approval(&path("members/active/bob.json"), &io_error(None)),
        ),
        row(
            MustFix,
            MEMBERS,
            "trust.inspect: active members unlisted",
            build_inspection_failure(
                "trust.inspect",
                MemberIssue::ApprovalsUninspectable,
                "member approvals",
                &io_error(None),
            ),
        ),
    ]
}

/// The member checks of a workspace holding alice and bob as fixtures.
fn fixture_member_checks() -> Vec<DoctorCheck> {
    let (_home, workspace) =
        setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let access = WorkspaceAccess::open(workspace, WorkspaceKind::Regular).unwrap();
    check_members(access.directory()).unwrap().checks
}

/// A workspace whose `status` directory holds alice's document under another
/// member's name.
fn renamed_member_checks(status: &str) -> Vec<DoctorCheck> {
    let (_home, workspace) = setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE]);
    fs::rename(
        workspace
            .join("members/active")
            .join(format!("{ALICE_MEMBER_HANDLE}.json")),
        workspace.join("members").join(status).join("mallory.json"),
    )
    .unwrap();
    let access = WorkspaceAccess::open(workspace, WorkspaceKind::Regular).unwrap();
    check_members(access.directory()).unwrap().checks
}

fn members_rows() -> Vec<Row> {
    let file = path("members/active/alice.json");
    let census = |traditional: &[&str]| KeyKindCensus {
        fully_hybrid: traditional.is_empty(),
        traditional_members: traditional.iter().map(ToString::to_string).collect(),
    };
    let expiry = |result| build_member_expiry_check(ALICE_MEMBER_HANDLE, &file, result);
    vec![
        row(
            MustFix,
            MEMBERS,
            "members.inspect: member directories unlisted",
            build_inspection_failure(
                "members.inspect",
                MemberIssue::MembersUninspectable,
                "members",
                &io_error(None),
            ),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "members.active.present: active members present",
            check_present_active_members(1),
        ),
        row(
            MustFix,
            MEMBERS,
            "members.active.present: no active member",
            check_missing_active_members(&path("members/active")),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "members.active.file: valid",
            build_valid_member_file_check(MemberStatus::Active, &file, ALICE_MEMBER_HANDLE),
        ),
        row(
            MustFix,
            MEMBERS,
            "members.active.file: invalid",
            build_invalid_member_file_check(
                MemberStatus::Active,
                &file,
                ALICE_MEMBER_HANDLE,
                "Member file verification failed",
                "bad signature",
            ),
        ),
        row(
            MustFix,
            MEMBERS,
            "members.active.file: file stem differs from subject handle",
            only(renamed_member_checks("active"), "members.active.file"),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "members.incoming.file: valid",
            build_valid_member_file_check(MemberStatus::Incoming, &file, BOB_MEMBER_HANDLE),
        ),
        row(
            MustFix,
            MEMBERS,
            "members.incoming.file: invalid",
            build_invalid_member_file_check(
                MemberStatus::Incoming,
                &file,
                BOB_MEMBER_HANDLE,
                "Member file could not be loaded",
                "parse",
            ),
        ),
        row(
            MustFix,
            MEMBERS,
            "members.incoming.file: file stem differs from subject handle",
            only(renamed_member_checks("incoming"), "members.incoming.file"),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "members.incoming.empty: no incoming member",
            check_empty_incoming_members(&path("members/incoming")),
        ),
        row(
            ToDo,
            MEMBERS,
            "members.incoming.pending: incoming member waiting",
            check_pending_incoming_members(vec![BOB_MEMBER_HANDLE.to_string()]),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "members.kid_unique: every kid distinct",
            only(fixture_member_checks(), "members.kid_unique"),
        ),
        row(
            MustFix,
            MEMBERS,
            "members.kid_unique: duplicate kid",
            check_duplicate_kid("KID".to_string(), &file, &path("members/incoming/bob.json")),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "members.active.kem: X25519 member present",
            build_member_key_kind_check(MEMBER_KEM_REPORT, census(&["alice"]), true).unwrap(),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "members.active.sig: all hybrid",
            build_member_key_kind_check(MEMBER_SIG_REPORT, census(&[]), true).unwrap(),
        ),
        row(
            Grade::Ok,
            MEMBERS,
            "key.expiry: valid",
            expiry(Ok(KeyExpiryStatus::Valid)),
        ),
        row(
            ToDo,
            MEMBERS,
            "key.expiry: expiring soon",
            expiry(Ok(KeyExpiryStatus::ExpiringSoon {
                expires_at: "2027-01-01T00:00:00Z".to_string(),
                days_remaining: 10,
            })),
        ),
        row(
            MustFix,
            MEMBERS,
            "key.expiry: expired",
            expiry(Ok(KeyExpiryStatus::Expired {
                expires_at: "2026-01-01T00:00:00Z".to_string(),
            })),
        ),
        row(
            MustFix,
            MEMBERS,
            "key.expiry: expiry undeterminable",
            expiry(Err(io_error(None))),
        ),
    ]
}

fn github_rows() -> Vec<Row> {
    let identity = VerifiedGithubIdentity::new(1, "alice".to_string(), "SHA256:x".to_string(), 7);
    let verified = VerificationResult::verified(ALICE_MEMBER_HANDLE, "match".to_string(), identity);
    let failed = VerificationResult::failed(ALICE_MEMBER_HANDLE, "no key".to_string(), None, true);
    let unbound = VerificationResult::not_configured(ALICE_MEMBER_HANDLE, "none", None, false);
    vec![
        row(
            Grade::Ok,
            MEMBERS,
            "github.verify: account and key match",
            build_github_check(ALICE_MEMBER_HANDLE, Ok(verified)),
        ),
        row(
            MustFix,
            MEMBERS,
            "github.verify: binding set, verification failed",
            build_github_check(ALICE_MEMBER_HANDLE, Ok(failed)),
        ),
        row(
            Note,
            MEMBERS,
            "github.verify: binding not set",
            check_missing_github_binding(ALICE_MEMBER_HANDLE),
        ),
        row(
            Note,
            MEMBERS,
            "github.verify: verification reports no binding",
            build_github_check(ALICE_MEMBER_HANDLE, Ok(unbound)),
        ),
        row(
            NotChecked,
            MEMBERS,
            "github.verify: GitHub unreachable",
            build_github_check(ALICE_MEMBER_HANDLE, Err(io_error(None))),
        ),
    ]
}

fn artifact_rows() -> Vec<Row> {
    let store = "default.kvenc";
    let signer = || member_key(ALICE_MEMBER_HANDLE);
    let signer_check = |judgment| build_signer_active_check(store, &subject(), signer(), judgment);
    let recipients = |missing, stale| build_recipient_set_checks(store, &subject(), missing, stale);
    let disclosure = |removed| build_disclosure_history_check(store, &subject(), removed);
    let mismatch = RecipientHandleMismatch {
        kid: "KID".to_string(),
        artifact_recipient_handle: "mallory".to_string(),
        active_member_handle: ALICE_MEMBER_HANDLE.to_string(),
    };
    let alice = load_fixture_public_key(ALICE_MEMBER_HANDLE);
    let suites = WrapSuiteSet::from_public_keys(std::iter::once(&alice)).unwrap();
    let both = recipients(vec![member_key("bob")], vec![member_key("carol")]);
    vec![
        row(
            MustFix,
            SECRETS,
            "artifacts.inspect: secrets unlisted",
            build_inspection_failure(
                "artifacts.inspect",
                SecretIssue::ArtifactsUninspectable,
                "artifacts",
                &io_error(None),
            ),
        ),
        row(
            MustFix,
            SECRETS,
            "artifacts.active_members: active members unreadable",
            build_unreadable_active_members_check(&path("members/active"), "parse"),
        ),
        row(
            MustFix,
            SECRETS,
            "artifacts.entry: entry uninspectable",
            build_skipped_entry_check(&subject(), "not a regular file"),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifacts.discovered: no artifact",
            build_discovered_check(subject(), 0),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifacts.discovered: artifacts found",
            build_discovered_check(subject(), 2),
        ),
        row(
            MustFix,
            SECRETS,
            "artifacts.read: unreadable or unparsable",
            build_unreadable_artifact_check(&store_under_check(), &io_error(None)),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifacts.format: format detected",
            check_artifact_format(&subject()),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifact.signature: valid",
            check_valid_artifact_signature(&subject()),
        ),
        row(
            MustFix,
            SECRETS,
            "artifact.signature: damaged",
            build_damaged_artifact_check(&store_under_check(), &io_error(None)),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifact.signer_active: signer active",
            signer_check(CurrentMemberMatch::Matched),
        ),
        row(
            MustFix,
            SECRETS,
            "artifact.signer_active: signer not active",
            signer_check(CurrentMemberMatch::Missing),
        ),
        row(
            MustFix,
            SECRETS,
            "artifact.signer_active: signer kid held by another member",
            signer_check(CurrentMemberMatch::MemberHandleMismatch {
                active_member_handle: "bob".to_string(),
            }),
        ),
        row(
            NotChecked,
            SECRETS,
            "artifact.signer_active: active members unreadable",
            only(
                build_unjudged_member_checks(&subject()),
                "artifact.signer_active",
            ),
        ),
        row(
            NotChecked,
            SECRETS,
            "artifact.recipients_active: active members unreadable",
            only(
                build_unjudged_member_checks(&subject()),
                "artifact.recipients_active",
            ),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifact.recipients_active: recipients match",
            only(
                recipients(Vec::new(), Vec::new()),
                "artifact.recipients_active",
            ),
        ),
        row(
            ToDo,
            SECRETS,
            "artifact.recipients_active: active member missing",
            only(
                recipients(vec![member_key("bob")], Vec::new()),
                "artifact.recipients_active",
            ),
        ),
        row(
            MustFix,
            SECRETS,
            "artifact.recipients_active: removed member still a recipient",
            only(
                recipients(Vec::new(), vec![member_key("carol")]),
                "artifact.recipients_active",
            ),
        ),
        row(
            MustFix,
            SECRETS,
            "artifact.recipients_active: both: removed member",
            both[0].clone(),
        ),
        row(
            ToDo,
            SECRETS,
            "artifact.recipients_active: both: missing member",
            both[1].clone(),
        ),
        row(
            MustFix,
            SECRETS,
            "artifact.recipients_active: recipients uninspectable",
            build_uninspectable_recipients_check(store, &subject(), &io_error(None)),
        ),
        row(
            MustFix,
            SECRETS,
            "artifact.recipient_handle: handle label conflicts",
            build_recipient_handle_mismatch_check(store, &mismatch, &subject()),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "disclosure_history.empty: no removed recipient",
            disclosure(Ok(0)),
        ),
        row(
            ToDo,
            SECRETS,
            "disclosure_history.present: removed recipients recorded",
            disclosure(Ok(2)),
        ),
        row(
            MustFix,
            SECRETS,
            "disclosure_history.present: history unreadable",
            disclosure(Err(io_error(None))),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifact.signature_alg: hybrid signature",
            build_signature_alg_check(SigAlg::MlDsa65Ed25519, &subject()),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifact.signature_alg: Ed25519 signature",
            build_signature_alg_check(SigAlg::Ed25519, &subject()),
        ),
        row(
            Grade::Ok,
            SECRETS,
            "artifact.hpke_suite: suites reported",
            build_hpke_suite_check(&suites, &subject()),
        ),
    ]
}

fn active_ci(strict: DoctorStrictKeyChecking, error: Option<&str>) -> Vec<DoctorCheck> {
    let env_key = match error {
        Some(error) => Err(error.to_string()),
        None => Ok(EnvironmentKeyIdentity {
            member_handle: ALICE_MEMBER_HANDLE.to_string(),
            kid: "7M2Q9D4R1H8VW6PKT3XNC5JY2F9AR8GD".to_string(),
            expires_at: "2027-01-01T00:00:00Z".to_string(),
        }),
    };
    check_ci_readiness(DoctorCiReadiness::Active {
        strict_key_checking: strict,
        env_key,
    })
}

fn ci_rows() -> Vec<Row> {
    let ready = active_ci(DoctorStrictKeyChecking::Enabled, None);
    let invalid = DoctorStrictKeyChecking::Invalid("maybe".to_string());
    vec![
        row(
            NotApplicable,
            KEY,
            "ci.env_key.present: no environment key",
            only(
                check_ci_readiness(DoctorCiReadiness::Inactive),
                "ci.env_key.present",
            ),
        ),
        row(
            Grade::Ok,
            KEY,
            "ci.env_key.present: environment key set",
            only(ready.clone(), "ci.env_key.present"),
        ),
        row(
            Grade::Ok,
            KEY,
            "ci.env_key.load: key loads",
            only(ready.clone(), "ci.env_key.load"),
        ),
        row(
            MustFix,
            KEY,
            "ci.env_key.load: key does not load",
            only(
                active_ci(DoctorStrictKeyChecking::Enabled, Some("bad password")),
                "ci.env_key.load",
            ),
        ),
        row(
            Note,
            DEVICE,
            "ci.strict_key_checking: set to no",
            only(
                active_ci(DoctorStrictKeyChecking::Disabled, None),
                "ci.strict_key_checking",
            ),
        ),
        row(
            MustFix,
            DEVICE,
            "ci.strict_key_checking: unreadable value",
            only(active_ci(invalid, None), "ci.strict_key_checking"),
        ),
        row(
            Grade::Ok,
            KEY,
            "ci.command_scope: read-only scope",
            only(ready.clone(), "ci.command_scope"),
        ),
        row(
            Note,
            DEVICE,
            "ci.trusted_context: trust cannot be proven",
            only(ready, "ci.trusted_context"),
        ),
    ]
}

fn assert_row(row: &Row) {
    let (id, _) = row
        .label
        .split_once(": ")
        .expect("label is `id: situation`");
    let label = row.label;
    assert_eq!(row.check.id, id, "{label}");
    assert_eq!(
        grade(&row.check.outcome),
        row.grade,
        "{label}: {:#?}",
        row.check
    );
    assert_eq!(row.check.area, row.area, "{label}");
    if let CheckOutcome::Finding(finding) = &row.check.outcome {
        assert_eq!(finding.area(), row.area, "{label}: finding area");
    }
}

#[test]
fn test_every_doctor_situation_has_its_result_severity_and_area() {
    let rows: Vec<Row> = [
        workspace_rows(),
        local_state_rows(),
        keystore_rows(),
        trust_store_rows(),
        members_rows(),
        github_rows(),
        artifact_rows(),
        ci_rows(),
    ]
    .into_iter()
    .flatten()
    .collect();
    for row in &rows {
        assert_row(row);
    }
}

/// The renamed member document is reported as the handle mismatch it is.
#[test]
fn test_renamed_member_file_names_the_handle_mismatch() {
    let check = only(renamed_member_checks("active"), "members.active.file");
    assert!(
        check
            .reason_line()
            .is_some_and(|reason| reason.contains("Member handle mismatch")),
        "{check:#?}"
    );
}
