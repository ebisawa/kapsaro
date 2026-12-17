// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Grades every check of the catalog in every situation it reports, one row
//! per situation: the check id, the result a reader sees, and the area the
//! finding belongs to. Every check id appears at least once.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::approval::{check_members_approval, ApprovalInput, ApprovalReading};
use super::catalog::CheckId;
use super::ci::{DoctorCiReadiness, DoctorStrictKeyChecking};
use super::device::residue::{build_no_residue_check, build_residue_check, build_unsearched_check};
use super::device::{
    build_ancestry_checks, build_configuration_check, build_missing_trust_store_check,
    build_trust_store_failure_check, build_verified_trust_store_check, check_device_files,
    check_device_home, check_device_runner, check_device_strict,
};
use super::files::{build_ancestor_owner_check, build_global_file_check, build_local_file_check};
use super::finding::DoctorArea;
use super::key::{
    build_empty_keystore_check, build_ignored_entries_check, build_key_expiry_check,
    build_loadable_key_pair_check, build_missing_active_key_check, build_missing_keystore_check,
    build_missing_member_check, build_owner_unresolvable_check, build_uninspectable_member_check,
    build_unloadable_env_key_check, build_unloadable_key_pair_check,
    build_unreadable_active_key_check, build_unusable_keystore_check, build_unused_keystore_checks,
    check_key_env,
};
use super::members::{
    build_duplicate_kid_check, build_github_check, build_invalid_member_file_check,
    build_member_expiry_check, build_member_key_kind_check, build_missing_github_binding_check,
    check_members_files, check_members_incoming, check_members_present, check_members_reader,
    KeyKindCensus, MemberFile, MemberFiles, ReaderKey, MEMBER_KEM_REPORT, MEMBER_SIG_REPORT,
};
use super::reader::{DoctorKeySource, ReaderRole};
use super::secrets::{
    build_damaged_store_check, build_disclosure_check, build_recipient_checks,
    build_signature_alg_check, build_signer_check, build_skipped_entry_check,
    build_unlisted_secrets_check, build_wrap_suite_check, check_store_reader, RecipientFindings,
    RecipientReading, SignerReading, StoreReaderInput,
};
use super::service_doctor_fixtures::{env_identity, kid_of, member_key, reader_keyring, Scene};
use super::store::StoreReading;
use super::types::{Blockers, CheckOutcome, DoctorCheck, DoctorCheckLog, DoctorSubject, Gate};
use super::workspace::{
    build_identity_unknown_check, build_missing_workspace_check,
    build_unresolvable_workspace_check, check_workspace_files, check_workspace_gitless,
    check_workspace_layout, check_workspace_target,
};
use super::{DoctorWorkspaceResolution, DoctorWorkspaceSource};
use crate::error::codes::{
    LOCAL_KEYSTORE_MISSING_RECOVERY, LOCAL_STATE_PATH_UNSAFE_RECOVERY,
    TRUST_SIGNER_KEY_MISSING_RECOVERY,
};
use crate::feature::context::expiry::KeyExpiryStatus;
use crate::feature::envelope::suite::WrapSuiteSet;
use crate::feature::trust::judgment::CurrentMemberMatch;
use crate::feature::trust::recipient_sets::RecipientHandleMismatch;
use crate::format::signature::SigAlg;
use crate::io::verify_online::{VerificationResult, VerifiedGithubIdentity};
use crate::io::workspace::members::MemberStatus;
use crate::model::identity::MemberHandle;
use crate::model::public_key::PublicKey;
use crate::service::config::LocalStateSession;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::permission::{
    LocalStateAncestryScan, PermissionViolation, PermissionViolationKind,
};
use crate::support::warning::LocalStateWarningGuard;
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::{
    load_fixture_public_key, ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE, CAROL_MEMBER_HANDLE,
};
use crate::Error;
use tempfile::TempDir;

use DoctorArea::{
    Device as DEVICE, Key as KEY, Members as MEMBERS, Secrets as SECRETS, Workspace as WORKSPACE,
};
use Grade::{MustFix, NotApplicable, NotChecked, Note, Ok as Clean, ToDo, Waiting};

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;
const CAROL: &str = CAROL_MEMBER_HANDLE;
const STORE: &str = "default.kvenc";

/// One graded situation, and the check doctor reports for it.
struct Row {
    situation: &'static str,
    id: CheckId,
    grade: Grade,
    area: DoctorArea,
    check: DoctorCheck,
}

fn row(
    situation: &'static str,
    (id, grade, area): (CheckId, Grade, DoctorArea),
    check: DoctorCheck,
) -> Row {
    Row {
        situation,
        id,
        grade,
        area,
        check,
    }
}

/// The single check a run recorded.
fn only(checks: Vec<DoctorCheck>) -> DoctorCheck {
    let [check] = <[DoctorCheck; 1]>::try_from(checks).unwrap_or_else(|checks| {
        panic!("expected one check: {checks:#?}");
    });
    check
}

/// The single check of `id` among `checks` with `expected` grade.
fn pick(checks: &[DoctorCheck], id: CheckId, expected: Grade) -> DoctorCheck {
    let found: Vec<&DoctorCheck> = (checks.iter())
        .filter(|check| check.id == id && grade(&check.outcome) == expected)
        .collect();
    let [check] = found.as_slice() else {
        panic!("expected one {id} at {expected:?}: {checks:#?}");
    };
    (*check).clone()
}

fn record(run: impl FnOnce(&mut DoctorCheckLog)) -> Vec<DoctorCheck> {
    let mut log = DoctorCheckLog::new();
    run(&mut log);
    log.into_checks()
}

fn io_error(recovery: Option<&'static str>) -> Error {
    let error = Error::build_io_error("simulated failure");
    match recovery {
        Some(code) => error.with_recovery(code),
        None => error,
    }
}

fn handle(member: &str) -> MemberHandle {
    MemberHandle::try_from(member).unwrap()
}

fn violation(kind: PermissionViolationKind, mode: Option<u32>) -> PermissionViolation {
    let path = Path::new("/home/alice/.config/kapsaro/keys/alice/K/private.json");
    PermissionViolation::for_test(path, kind, mode)
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A directory with the workspace layout, kept owner-only.
fn owner_only_workspace() -> TempDir {
    let dir = TempDir::new().unwrap();
    set_mode(dir.path(), 0o700);
    for name in ["members", "members/active", "members/incoming", "secrets"] {
        fs::create_dir(dir.path().join(name)).unwrap();
        set_mode(&dir.path().join(name), 0o700);
    }
    dir
}

fn open_workspace(path: &Path, kind: WorkspaceKind) -> WorkspaceAccess {
    WorkspaceAccess::open(path, kind).unwrap()
}

/// One report over a workspace where nothing is wrong: ALICE reads a store
/// she and BOB, whom she approved, can read.
fn clean_report_checks() -> Vec<DoctorCheck> {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    scene.run(ALICE).checks().to_vec()
}

fn clean_rows() -> Vec<Row> {
    let checks = clean_report_checks();
    let ok = |id| pick_first(&checks, id, Clean);
    vec![
        row(
            "files: every entry owner-only",
            (CheckId::DeviceFiles, Clean, DEVICE),
            ok(CheckId::DeviceFiles),
        ),
        row(
            "keystore: names the reader",
            (CheckId::KeyKeystore, Clean, KEY),
            ok(CheckId::KeyKeystore),
        ),
        row(
            "member: active key configured",
            (CheckId::KeyMember, Clean, KEY),
            ok(CheckId::KeyMember),
        ),
        row(
            "member files: a file verifies",
            (CheckId::MembersFiles, Clean, MEMBERS),
            ok(CheckId::MembersFiles),
        ),
        row(
            "unique: every kid once",
            (CheckId::MembersUnique, Clean, MEMBERS),
            ok(CheckId::MembersUnique),
        ),
        row(
            "listing: stores found",
            (CheckId::SecretsListing, Clean, SECRETS),
            ok(CheckId::SecretsListing),
        ),
        row(
            "integrity: store verifies",
            (CheckId::StoreIntegrity, Clean, SECRETS),
            ok(CheckId::StoreIntegrity),
        ),
    ]
}

/// The first check of `id` at `expected`, for checks a run records per entry.
fn pick_first(checks: &[DoctorCheck], id: CheckId, expected: Grade) -> DoctorCheck {
    (checks.iter())
        .find(|check| check.id == id && grade(&check.outcome) == expected)
        .unwrap_or_else(|| panic!("{id} at {expected:?} not found: {checks:#?}"))
        .clone()
}

fn device_home_rows() -> Vec<Row> {
    let home = TempDir::new().unwrap();
    let opened = LocalStateSession::open(home.path().to_path_buf());
    let missing = LocalStateSession::open(home.path().join("missing"));
    let failed: crate::Result<LocalStateSession> = Err(io_error(None));
    let run = |session: &crate::Result<LocalStateSession>| {
        only(record(|log| drop(check_device_home(log, session))))
    };
    vec![
        row(
            "home: root open",
            (CheckId::DeviceHome, Clean, DEVICE),
            run(&opened),
        ),
        row(
            "home: root not created yet",
            (CheckId::DeviceHome, Clean, DEVICE),
            run(&missing),
        ),
        row(
            "home: root cannot be resolved",
            (CheckId::DeviceHome, MustFix, DEVICE),
            run(&failed),
        ),
    ]
}

fn device_files_rows() -> Vec<Row> {
    use PermissionViolationKind::*;
    let local =
        |kind, mode, private_key| build_local_file_check(&violation(kind, mode), private_key);
    let _guard = LocalStateWarningGuard::new();
    let home = TempDir::new().unwrap();
    let session = LocalStateSession::open(home.path().join("missing")).unwrap();
    let missing_root = record(|log| check_device_files(log, &Ok(&session), &[]));
    let unreadable_ancestry = LocalStateAncestryScan {
        violations: Vec::new(),
        owners: Vec::new(),
        unreadable: Some("cannot read".to_string()),
    };
    let id = |grade| (CheckId::DeviceFiles, grade, DEVICE);
    vec![
        row(
            "files: private key readable by group",
            id(MustFix),
            local(InsecureMode, Some(0o640), true),
        ),
        row(
            "files: private key writable by group",
            id(MustFix),
            local(InsecureMode, Some(0o620), true),
        ),
        row(
            "files: private key owned by another user",
            id(MustFix),
            local(ForeignOwner, None, true),
        ),
        row(
            "files: entry writable by others",
            id(MustFix),
            local(InsecureMode, Some(0o666), false),
        ),
        row(
            "files: entry readable by others",
            id(ToDo),
            local(InsecureMode, Some(0o644), false),
        ),
        row(
            "files: entry owned by another user",
            id(MustFix),
            local(ForeignOwner, None, false),
        ),
        row(
            "files: entry of an unexpected type",
            id(MustFix),
            local(UnexpectedEntryType, None, false),
        ),
        row(
            "files: entry replaced while checked",
            id(MustFix),
            local(ReplacedEntry, None, false),
        ),
        row(
            "files: entry name undecodable",
            id(MustFix),
            local(UndecodableName, None, false),
        ),
        row(
            "files: entry unreadable",
            id(MustFix),
            local(Unreadable, None, false),
        ),
        row(
            "files: ancestor writable by others",
            id(ToDo),
            local(InsecureAncestor, None, false),
        ),
        row(
            "files: ancestor unreadable",
            id(NotChecked),
            local(UnreadableAncestor, None, false),
        ),
        row(
            "files: tree walk stopped at its bounds",
            id(NotChecked),
            local(IncompleteScan, None, false),
        ),
        row(
            "files: ancestor owned by a third account",
            id(Note),
            build_ancestor_owner_check(Path::new("/srv"), 1234),
        ),
        row(
            "files: ancestry unresolvable",
            id(NotChecked),
            only(build_ancestry_checks(
                home.path(),
                Err("unresolvable".to_string()),
            )),
        ),
        row(
            "files: ancestor owners unreadable",
            id(NotChecked),
            only(build_ancestry_checks(home.path(), Ok(unreadable_ancestry))),
        ),
        row(
            "files: root not created yet",
            id(NotApplicable),
            pick(&missing_root, CheckId::DeviceFiles, NotApplicable),
        ),
    ]
}

fn device_rows() -> Vec<Row> {
    let config = Path::new("config.toml");
    let trust = Path::new("trust/alice.json");
    let trust_failure = |recovery| build_trust_store_failure_check(trust, &io_error(recovery));
    let invalid = DoctorStrictKeyChecking::Invalid("maybe".to_string());
    let residue = Path::new("keys/alice/.tmp-1");
    vec![
        row(
            "config: readable or absent",
            (CheckId::DeviceConfig, Clean, DEVICE),
            build_configuration_check(config, Ok(())),
        ),
        row(
            "config: cannot be loaded",
            (CheckId::DeviceConfig, MustFix, DEVICE),
            build_configuration_check(config, Err(io_error(None))),
        ),
        row(
            "residue: none left",
            (CheckId::DeviceResidue, Clean, DEVICE),
            build_no_residue_check(Path::new(".")),
        ),
        row(
            "residue: staged entry left",
            (CheckId::DeviceResidue, ToDo, DEVICE),
            build_residue_check(residue),
        ),
        row(
            "residue: search stopped at its bounds",
            (CheckId::DeviceResidue, NotChecked, DEVICE),
            build_unsearched_check(Path::new("."), "bound".to_string()),
        ),
        row(
            "trust store: verified",
            (CheckId::DeviceTrustStore, Clean, DEVICE),
            build_verified_trust_store_check(trust),
        ),
        row(
            "trust store: none yet",
            (CheckId::DeviceTrustStore, Clean, DEVICE),
            build_missing_trust_store_check(trust),
        ),
        row(
            "trust store: keystore missing",
            (CheckId::DeviceTrustStore, MustFix, DEVICE),
            trust_failure(Some(LOCAL_KEYSTORE_MISSING_RECOVERY)),
        ),
        row(
            "trust store: signer key missing",
            (CheckId::DeviceTrustStore, MustFix, DEVICE),
            trust_failure(Some(TRUST_SIGNER_KEY_MISSING_RECOVERY)),
        ),
        row(
            "trust store: unsafe path",
            (CheckId::DeviceTrustStore, MustFix, DEVICE),
            trust_failure(Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY)),
        ),
        row(
            "trust store: invalid",
            (CheckId::DeviceTrustStore, MustFix, DEVICE),
            trust_failure(None),
        ),
        row(
            "strict: on",
            (CheckId::DeviceStrict, Clean, DEVICE),
            check_device_strict(&DoctorStrictKeyChecking::Enabled),
        ),
        row(
            "strict: off",
            (CheckId::DeviceStrict, Note, DEVICE),
            check_device_strict(&DoctorStrictKeyChecking::Disabled),
        ),
        row(
            "strict: unreadable value",
            (CheckId::DeviceStrict, MustFix, DEVICE),
            check_device_strict(&invalid),
        ),
        row(
            "runner: keystore reader",
            (CheckId::DeviceRunner, NotApplicable, DEVICE),
            check_device_runner(false),
        ),
        row(
            "runner: environment key",
            (CheckId::DeviceRunner, Note, DEVICE),
            check_device_runner(true),
        ),
    ]
}

fn key_rows() -> Vec<Row> {
    let keys = Path::new("keys");
    let alice = handle(ALICE);
    let error = || io_error(Some(LOCAL_STATE_PATH_UNSAFE_RECOVERY));
    let unused = build_unused_keystore_checks();
    let unused_of = |id| pick(&unused, id, NotApplicable);
    let env_key = DoctorCiReadiness::active(Ok(env_identity(ALICE)));
    let env = |ci: &DoctorCiReadiness| only(record(|log| drop(check_key_env(log, ci))));
    let expiry = |status| build_key_expiry_check(status);
    let soon = KeyExpiryStatus::ExpiringSoon {
        expires_at: "2027-01-01T00:00:00Z".to_string(),
        days_remaining: 10,
    };
    let expired = KeyExpiryStatus::Expired {
        expires_at: "2026-01-01T00:00:00Z".to_string(),
    };
    let names = vec!["unexpected".to_string()];
    vec![
        row(
            "keystore: missing",
            (CheckId::KeyKeystore, MustFix, KEY),
            build_missing_keystore_check(keys),
        ),
        row(
            "keystore: cannot be opened",
            (CheckId::KeyKeystore, MustFix, KEY),
            build_unusable_keystore_check(keys, &error()),
        ),
        row(
            "keystore: reader cannot be named",
            (CheckId::KeyKeystore, MustFix, KEY),
            build_owner_unresolvable_check("several members"),
        ),
        row(
            "keystore: no member key",
            (CheckId::KeyKeystore, MustFix, KEY),
            build_empty_keystore_check(keys),
        ),
        row(
            "keystore: entries no member is read from",
            (CheckId::KeyKeystore, ToDo, KEY),
            build_ignored_entries_check(keys, names),
        ),
        row(
            "keystore: key from the environment",
            (CheckId::KeyKeystore, NotApplicable, KEY),
            unused_of(CheckId::KeyKeystore),
        ),
        row(
            "member: no key directory",
            (CheckId::KeyMember, MustFix, KEY),
            build_missing_member_check(&alice),
        ),
        row(
            "member: directory cannot be vouched for",
            (CheckId::KeyMember, MustFix, KEY),
            build_uninspectable_member_check(&alice, &error()),
        ),
        row(
            "member: no active key",
            (CheckId::KeyMember, MustFix, KEY),
            build_missing_active_key_check(&alice),
        ),
        row(
            "member: active setting unreadable",
            (CheckId::KeyMember, MustFix, KEY),
            build_unreadable_active_key_check(&alice, &error()),
        ),
        row(
            "member: key from the environment",
            (CheckId::KeyMember, NotApplicable, KEY),
            unused_of(CheckId::KeyMember),
        ),
        row(
            "pair: loads",
            (CheckId::KeyPair, Clean, KEY),
            build_loadable_key_pair_check(keys),
        ),
        row(
            "pair: cannot be loaded",
            (CheckId::KeyPair, MustFix, KEY),
            build_unloadable_key_pair_check(keys, &error()),
        ),
        row(
            "pair: key from the environment",
            (CheckId::KeyPair, NotApplicable, KEY),
            unused_of(CheckId::KeyPair),
        ),
        row(
            "env: keystore reader",
            (CheckId::KeyEnv, NotApplicable, KEY),
            env(&DoctorCiReadiness::Inactive),
        ),
        row(
            "env: key loads",
            (CheckId::KeyEnv, Clean, KEY),
            env(&env_key),
        ),
        row(
            "env: key cannot be loaded",
            (CheckId::KeyEnv, MustFix, KEY),
            build_unloadable_env_key_check("invalid"),
        ),
        row(
            "expiry: valid",
            (CheckId::KeyExpiry, Clean, KEY),
            expiry(Ok(KeyExpiryStatus::Valid)),
        ),
        row(
            "expiry: soon",
            (CheckId::KeyExpiry, ToDo, KEY),
            expiry(Ok(soon)),
        ),
        row(
            "expiry: expired",
            (CheckId::KeyExpiry, MustFix, KEY),
            expiry(Ok(expired)),
        ),
        row(
            "expiry: cannot be read",
            (CheckId::KeyExpiry, NotChecked, KEY),
            expiry(Err(io_error(None))),
        ),
    ]
}

fn workspace_rows() -> Vec<Row> {
    use DoctorWorkspaceSource::*;
    use PermissionViolationKind::*;
    let missing = |source| build_missing_workspace_check(Some(Path::new("/nowhere")), source);
    let global = |kind, mode| build_global_file_check(&violation(kind, mode));
    let workspace = owner_only_workspace();
    let selection = DoctorWorkspaceResolution::Selection {
        access: open_workspace(workspace.path(), WorkspaceKind::Regular),
        source: Cli,
    };
    let config_failure = DoctorWorkspaceResolution::Failure {
        error: io_error(None),
        source: Config,
        kind: WorkspaceKind::Regular,
    };
    let target = |resolution: &DoctorWorkspaceResolution, config: Gate<()>| {
        only(record(|log| {
            let _ = check_workspace_target(log, resolution, None, &config);
        }))
    };
    let global_selection = DoctorWorkspaceResolution::Selection {
        access: open_workspace(workspace.path(), WorkspaceKind::Global),
        source: DoctorWorkspaceSource::Global,
    };
    let nested_target = |local_root: &Path| {
        only(record(|log| {
            let _ = check_workspace_target(log, &global_selection, Some(local_root), &Ok(()));
        }))
    };
    let global_access = open_workspace(workspace.path(), WorkspaceKind::Global);
    let files = only(record(|log| {
        check_workspace_files(log, &Ok(&global_access))
    }));
    let regular = open_workspace(workspace.path(), WorkspaceKind::Regular);
    let layout = only(record(|log| {
        drop(check_workspace_layout(log, &Ok(&regular)))
    }));
    let incomplete_dir = TempDir::new().unwrap();
    let incomplete = open_workspace(incomplete_dir.path(), WorkspaceKind::Regular);
    let missing_layout = only(record(|log| {
        drop(check_workspace_layout(log, &Ok(&incomplete)))
    }));
    let gitless =
        |access: &WorkspaceAccess| only(record(|log| check_workspace_gitless(log, &Ok(access))));
    let checkout = TempDir::new().unwrap();
    fs::create_dir(checkout.path().join(".git")).unwrap();
    fs::create_dir(checkout.path().join("workspace")).unwrap();
    let in_git = open_workspace(&checkout.path().join("workspace"), WorkspaceKind::Regular);
    let id = |id, grade| (id, grade, WORKSPACE);
    vec![
        row(
            "target: selected",
            id(CheckId::WorkspaceTarget, Clean),
            target(&selection, Ok(())),
        ),
        row(
            "target: global workspace inside the local state",
            id(CheckId::WorkspaceTarget, MustFix),
            nested_target(workspace.path().parent().unwrap()),
        ),
        row(
            "target: local state inside the global workspace",
            id(CheckId::WorkspaceTarget, MustFix),
            nested_target(&workspace.path().join("state")),
        ),
        row(
            "target: none auto-detected",
            id(CheckId::WorkspaceTarget, NotApplicable),
            missing(AutoDetect),
        ),
        row(
            "target: global not created",
            id(CheckId::WorkspaceTarget, NotApplicable),
            missing(Global),
        ),
        row(
            "target: named on the command line, missing",
            id(CheckId::WorkspaceTarget, MustFix),
            missing(Cli),
        ),
        row(
            "target: named by the environment, missing",
            id(CheckId::WorkspaceTarget, MustFix),
            missing(Environment),
        ),
        row(
            "target: named by configuration, missing",
            id(CheckId::WorkspaceTarget, MustFix),
            missing(Config),
        ),
        row(
            "target: cannot be resolved",
            id(CheckId::WorkspaceTarget, MustFix),
            build_unresolvable_workspace_check(&io_error(None)),
        ),
        row(
            "target: selections cannot be compared",
            id(CheckId::WorkspaceTarget, MustFix),
            build_identity_unknown_check(&io_error(None)),
        ),
        row(
            "target: configuration unreadable",
            id(CheckId::WorkspaceTarget, NotChecked),
            target(&config_failure, Err(Blockers::none())),
        ),
        row(
            "files: global tree owner-only",
            id(CheckId::WorkspaceFiles, Clean),
            files,
        ),
        row(
            "files: global entry writable by others",
            id(CheckId::WorkspaceFiles, MustFix),
            global(InsecureMode, Some(0o666)),
        ),
        row(
            "files: global entry readable by others",
            id(CheckId::WorkspaceFiles, ToDo),
            global(InsecureMode, Some(0o644)),
        ),
        row(
            "files: global entry owned by another user",
            id(CheckId::WorkspaceFiles, MustFix),
            global(ForeignOwner, None),
        ),
        row(
            "files: global entry of an unexpected type",
            id(CheckId::WorkspaceFiles, MustFix),
            global(UnexpectedEntryType, None),
        ),
        row(
            "files: global walk stopped at its bounds",
            id(CheckId::WorkspaceFiles, NotChecked),
            global(IncompleteScan, None),
        ),
        row(
            "layout: complete",
            id(CheckId::WorkspaceLayout, Clean),
            layout,
        ),
        row(
            "layout: directories missing",
            id(CheckId::WorkspaceLayout, MustFix),
            missing_layout,
        ),
        row(
            "gitless: regular workspace outside Git",
            id(CheckId::WorkspaceGitless, Note),
            gitless(&regular),
        ),
        row(
            "gitless: regular workspace inside Git",
            id(CheckId::WorkspaceGitless, Clean),
            gitless(&in_git),
        ),
        row(
            "gitless: global workspace",
            id(CheckId::WorkspaceGitless, Clean),
            gitless(&global_access),
        ),
    ]
}

fn located_file(dir: &str, key: PublicKey) -> MemberFile {
    MemberFile {
        path: Path::new(dir).join(format!("{}.json", key.protected.subject_handle)),
        key,
    }
}

fn member_files(active: Vec<PublicKey>, incoming: Vec<PublicKey>) -> MemberFiles {
    let located = |dir: &str, keys: Vec<PublicKey>| -> Vec<MemberFile> {
        keys.into_iter().map(|key| located_file(dir, key)).collect()
    };
    MemberFiles {
        active_dir: PathBuf::from("members/active"),
        active: located("members/active", active),
        incoming: located("members/incoming", incoming),
        active_set: Ok(()),
        all_set: Ok(()),
    }
}

fn key(member: &str) -> PublicKey {
    load_fixture_public_key(member)
}

/// ALICE and BOB active, CAROL waiting to join.
fn team() -> MemberFiles {
    member_files(vec![key(ALICE), key(BOB)], vec![key(CAROL)])
}

fn reader_row(
    situation: &'static str,
    grade: Grade,
    source: DoctorKeySource,
    member: &str,
    kid: &str,
) -> Row {
    let files = team();
    let kid: Gate<String> = Ok(kid.to_string());
    let reader = ReaderKey {
        source,
        handle: Some(member),
        kid: &kid,
    };
    let check = only(record(|log| {
        check_members_reader(log, &files, &Ok(()), &reader);
    }));
    row(situation, (CheckId::MembersReader, grade, MEMBERS), check)
}

fn approval_row(
    situation: &'static str,
    grade: Grade,
    (files, role): (MemberFiles, ReaderRole),
    (source, strict): (DoctorKeySource, DoctorStrictKeyChecking),
) -> Row {
    approval_row_with_stores(situation, grade, (files, role), (source, strict), &[])
}

/// An approval row judged with the stores the reader reads, which a runner's
/// unapproved keys may hold up.
fn approval_row_with_stores(
    situation: &'static str,
    grade: Grade,
    (files, role): (MemberFiles, ReaderRole),
    (source, strict): (DoctorKeySource, DoctorStrictKeyChecking),
    stores: &[StoreReading],
) -> Row {
    let approvals = Ok(None);
    let reader = reader_keyring(ALICE);
    let input = ApprovalInput {
        files: &files,
        role,
        owner: Some(ALICE),
        reader: Some(&reader),
        source,
        strict: &strict,
        approvals: &approvals,
        stores,
    };
    let check = only(record(|log| drop(check_members_approval(log, &input))));
    row(situation, (CheckId::MembersApproval, grade, MEMBERS), check)
}

/// A store bob signed for alice and bob, which alice reads only once she
/// has approved bob.
fn held_store() -> StoreReading {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", BOB, &[ALICE, BOB]);
    scene.load_store("default")
}

fn member_rows() -> Vec<Row> {
    use DoctorKeySource::{Environment, Keystore};
    use DoctorStrictKeyChecking::{Disabled, Enabled};
    let path = Path::new("members/active/alice.json");
    let invalid = |status| {
        build_invalid_member_file_check(status, path, "Member file verification failed", "bad")
    };
    let mut relabeled = key(ALICE);
    relabeled.protected.subject_handle = BOB.to_string();
    let present = |files: MemberFiles| only(record(|log| drop(check_members_present(log, &files))));
    let incoming = |reader: &str| {
        let files = team();
        only(record(|log| {
            check_members_incoming(log, &files, &Ok(()), Some(&kid_of(reader)))
        }))
    };
    let expiry = |status| build_member_expiry_check(BOB, status);
    let soon = KeyExpiryStatus::ExpiringSoon {
        expires_at: "2027-01-01T00:00:00Z".to_string(),
        days_remaining: 10,
    };
    let expired = KeyExpiryStatus::Expired {
        expires_at: "2026-01-01T00:00:00Z".to_string(),
    };
    let alone = || {
        (
            member_files(vec![key(ALICE)], Vec::new()),
            ReaderRole::Active,
        )
    };
    let pair = || {
        (
            member_files(vec![key(ALICE), key(BOB)], Vec::new()),
            ReaderRole::Active,
        )
    };
    let waiting = || (team(), ReaderRole::Incoming);
    let id = |id, grade| (id, grade, MEMBERS);
    vec![
        row(
            "files: listing fails",
            id(CheckId::MembersFiles, MustFix),
            super::members::build_uninspectable_members_check(&io_error(None)),
        ),
        row(
            "files: active file invalid",
            id(CheckId::MembersFiles, MustFix),
            invalid(MemberStatus::Active),
        ),
        row(
            "files: incoming file invalid",
            id(CheckId::MembersFiles, MustFix),
            invalid(MemberStatus::Incoming),
        ),
        row(
            "unique: one kid in two files",
            id(CheckId::MembersUnique, MustFix),
            build_duplicate_kid_check(
                &kid_of(ALICE),
                &located_file("members/active", key(ALICE)),
                &located_file("members/incoming", key(ALICE)),
            ),
        ),
        row(
            "present: active members",
            id(CheckId::MembersPresent, Clean),
            present(team()),
        ),
        row(
            "present: nobody active",
            id(CheckId::MembersPresent, MustFix),
            present(member_files(Vec::new(), vec![key(CAROL)])),
        ),
        reader_row("reader: active", Clean, Keystore, ALICE, &kid_of(ALICE)),
        reader_row(
            "reader: waiting to join",
            Waiting,
            Keystore,
            CAROL,
            &kid_of(CAROL),
        ),
        reader_row(
            "reader: in neither list",
            ToDo,
            Keystore,
            ALICE,
            "UNLISTEDKID",
        ),
        reader_row(
            "reader: environment key",
            Clean,
            Environment,
            ALICE,
            "UNLISTEDKID",
        ),
        row(
            "incoming: nobody else waiting",
            id(CheckId::MembersIncoming, Clean),
            incoming(CAROL),
        ),
        row(
            "incoming: another member waiting",
            id(CheckId::MembersIncoming, ToDo),
            incoming(ALICE),
        ),
        row(
            "expiry: valid",
            id(CheckId::MembersExpiry, Clean),
            expiry(Ok(KeyExpiryStatus::Valid)),
        ),
        row(
            "expiry: soon",
            id(CheckId::MembersExpiry, ToDo),
            expiry(Ok(soon)),
        ),
        row(
            "expiry: expired",
            id(CheckId::MembersExpiry, MustFix),
            expiry(Ok(expired)),
        ),
        row(
            "expiry: cannot be read",
            id(CheckId::MembersExpiry, MustFix),
            expiry(Err(io_error(None))),
        ),
        approval_row(
            "approval: nobody else to approve",
            Clean,
            alone(),
            (Keystore, Enabled),
        ),
        approval_row(
            "approval: unapproved, reader approves at the prompt",
            ToDo,
            pair(),
            (Keystore, Enabled),
        ),
        approval_row_with_stores(
            "approval: unapproved, runner cannot approve and a read stops",
            MustFix,
            pair(),
            (Environment, Enabled),
            &[held_store()],
        ),
        approval_row(
            "approval: unapproved, runner cannot approve and no read stops yet",
            ToDo,
            pair(),
            (Environment, Enabled),
        ),
        approval_row(
            "approval: runner never asked",
            NotApplicable,
            pair(),
            (Environment, Disabled),
        ),
        approval_row(
            "approval: reader waiting to join",
            NotApplicable,
            waiting(),
            (Keystore, Enabled),
        ),
    ]
}

fn github_rows() -> Vec<Row> {
    let identity = VerifiedGithubIdentity::new(1, "alice".to_string(), "SHA256:x".to_string(), 7);
    let verified = VerificationResult::verified(ALICE, "match".to_string(), identity);
    let failed = VerificationResult::failed(ALICE, "no key".to_string(), None, true);
    let unbound = VerificationResult::not_configured(ALICE, "none", None, false);
    let census = |fully_hybrid, traditional: &[&str]| KeyKindCensus {
        fully_hybrid,
        traditional_members: traditional.iter().map(ToString::to_string).collect(),
    };
    let kem = build_member_key_kind_check(MEMBER_KEM_REPORT, census(true, &[]), true).unwrap();
    let sig = build_member_key_kind_check(MEMBER_SIG_REPORT, census(false, &[BOB]), true).unwrap();
    let id = |id, grade| (id, grade, MEMBERS);
    vec![
        row(
            "github: account and key match",
            id(CheckId::MembersGithub, Clean),
            build_github_check(ALICE, Ok(verified)),
        ),
        row(
            "github: verification failed",
            id(CheckId::MembersGithub, MustFix),
            build_github_check(ALICE, Ok(failed)),
        ),
        row(
            "github: no binding",
            id(CheckId::MembersGithub, Note),
            build_missing_github_binding_check(ALICE),
        ),
        row(
            "github: verification finds no binding",
            id(CheckId::MembersGithub, Note),
            build_github_check(ALICE, Ok(unbound)),
        ),
        row(
            "github: GitHub unreachable",
            id(CheckId::MembersGithub, NotChecked),
            build_github_check(ALICE, Err(io_error(None))),
        ),
        row(
            "key kinds: every member hybrid",
            id(CheckId::MembersKeyKinds, Clean),
            kem,
        ),
        row(
            "key kinds: traditional members named",
            id(CheckId::MembersKeyKinds, Clean),
            sig,
        ),
    ]
}

fn store_rows() -> Vec<Row> {
    let subject = DoctorSubject::Artifact(STORE.to_string());
    let path = Path::new("secrets/default.kvenc");
    let signer = |judgment| build_signer_check(STORE, member_key(ALICE), judgment);
    let mismatch = CurrentMemberMatch::MemberHandleMismatch {
        active_member_handle: BOB.to_string(),
    };
    let label = RecipientHandleMismatch {
        kid: kid_of(BOB),
        artifact_recipient_handle: ALICE.to_string(),
        active_member_handle: BOB.to_string(),
    };
    let recipients = |label: Option<&RecipientHandleMismatch>, missing, stale| {
        let findings = RecipientFindings {
            label,
            wrap: None,
            missing,
            stale,
        };
        only(build_recipient_checks(STORE, findings))
    };
    let wrap_error = Error::build_verification_error(
        "E_WRAP_ALG_MISMATCH".to_string(),
        "Wrap algorithm does not match the KEM key".to_string(),
    );
    let mismatched_wrap = only(build_recipient_checks(
        STORE,
        RecipientFindings {
            label: None,
            wrap: Some((path, &wrap_error)),
            missing: Vec::new(),
            stale: Vec::new(),
        },
    ));
    let suites = WrapSuiteSet::new(Vec::new());
    let id = |id, grade| (id, grade, SECRETS);
    vec![
        row(
            "listing: secrets/ cannot be listed",
            id(CheckId::SecretsListing, MustFix),
            build_unlisted_secrets_check(subject.clone(), &io_error(None)),
        ),
        row(
            "listing: entry cannot be opened",
            id(CheckId::SecretsListing, MustFix),
            build_skipped_entry_check(subject.clone(), "warning"),
        ),
        row(
            "integrity: store damaged",
            id(CheckId::StoreIntegrity, MustFix),
            build_damaged_store_check(STORE, path, &io_error(None)),
        ),
        row(
            "signer: active member",
            id(CheckId::StoreSigner, Clean),
            signer(CurrentMemberMatch::Matched),
        ),
        row(
            "signer: not an active member",
            id(CheckId::StoreSigner, MustFix),
            signer(CurrentMemberMatch::Missing),
        ),
        row(
            "signer: kid of another active member",
            id(CheckId::StoreSigner, MustFix),
            signer(mismatch),
        ),
        row(
            "recipients: match the active members",
            id(CheckId::StoreRecipients, Clean),
            recipients(None, Vec::new(), Vec::new()),
        ),
        row(
            "recipients: active member missing",
            id(CheckId::StoreRecipients, ToDo),
            recipients(None, vec![member_key(BOB)], Vec::new()),
        ),
        row(
            "recipients: removed member still there",
            id(CheckId::StoreRecipients, MustFix),
            recipients(None, Vec::new(), vec![member_key(CAROL)]),
        ),
        row(
            "recipients: label conflicts",
            id(CheckId::StoreRecipients, MustFix),
            recipients(Some(&label), Vec::new(), Vec::new()),
        ),
        row(
            "recipients: a wrap does not fit its member's key",
            id(CheckId::StoreRecipients, MustFix),
            mismatched_wrap,
        ),
        row(
            "disclosure: history empty",
            id(CheckId::StoreDisclosure, Clean),
            build_disclosure_check(STORE, 0),
        ),
        row(
            "disclosure: removed recipients recorded",
            id(CheckId::StoreDisclosure, ToDo),
            build_disclosure_check(STORE, 2),
        ),
        row(
            "algorithms: signature",
            id(CheckId::StoreAlgorithms, Clean),
            build_signature_alg_check(SigAlg::Ed25519, &subject),
        ),
        row(
            "algorithms: wraps",
            id(CheckId::StoreAlgorithms, Clean),
            build_wrap_suite_check(&suites, &subject),
        ),
    ]
}

/// What store.reader reads besides the store, for one reader of ALICE's
/// store that ALICE and BOB can read.
struct ReaderSetup {
    source: DoctorKeySource,
    reader: &'static str,
    /// Whether the reader approved every other member's key.
    approved: bool,
    strict: DoctorStrictKeyChecking,
    blocked: bool,
    /// Whether the reader is an active member, whom a store that does not
    /// list them leaves out.
    member: bool,
}

/// The keys members.approval finds a read stops at, for a reader who has
/// approved nobody.
fn judge_unapproved(setup: &ReaderSetup, store: StoreReading) -> Gate<ApprovalReading> {
    let files = member_files(vec![key(ALICE), key(BOB)], Vec::new());
    let reader = reader_keyring(setup.reader);
    let stores = [store];
    let input = ApprovalInput {
        files: &files,
        role: ReaderRole::Active,
        owner: Some(setup.reader),
        reader: Some(&reader),
        source: setup.source,
        strict: &setup.strict,
        approvals: &Ok(None),
        stores: &stores,
    };
    check_members_approval(&mut DoctorCheckLog::new(), &input)
}

fn store_reader_row(
    scene: &Scene,
    situation: &'static str,
    grade: Grade,
    setup: ReaderSetup,
) -> Row {
    let store = scene.load_store("default");
    let approval = match setup.approved {
        true => Ok(ApprovalReading::default()),
        false => judge_unapproved(&setup, scene.load_store("default")),
    };
    let reader = Ok(reader_keyring(setup.reader));
    let input = StoreReaderInput {
        source: setup.source,
        reader: &reader,
        key_pair: &Ok(()),
        approval: &approval,
    };
    let signer = SignerReading {
        gate: match setup.blocked {
            true => Err(Blockers::none()),
            false => Ok(()),
        },
        refused: false,
    };
    let left_out = (setup.member && !store.lists_recipient(&kid_of(setup.reader)))
        .then(|| member_key(setup.reader));
    let recipients = RecipientReading {
        gate: Ok(()),
        refused: false,
        left_out: left_out.into_iter().collect(),
    };
    let check = only(record(|log| {
        check_store_reader(log, &store, (&signer, &recipients), &input);
    }));
    row(situation, (CheckId::StoreReader, grade, SECRETS), check)
}

fn store_reader_rows() -> Vec<Row> {
    use DoctorKeySource::{Environment, Keystore};
    use DoctorStrictKeyChecking::{Disabled, Enabled};
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let setup = |source, reader, approved, strict, blocked| ReaderSetup {
        source,
        reader,
        approved,
        strict,
        blocked,
        member: true,
    };
    vec![
        store_reader_row(
            &scene,
            "reader: reads the store",
            Clean,
            setup(Keystore, ALICE, true, Enabled, false),
        ),
        store_reader_row(
            &scene,
            "reader: approves the signer's key at the prompt first",
            NotChecked,
            setup(Keystore, BOB, false, Enabled, false),
        ),
        store_reader_row(
            &scene,
            "reader: runner reads without review",
            Clean,
            setup(Environment, BOB, false, Disabled, false),
        ),
        store_reader_row(
            &scene,
            "reader: runner cannot approve at the prompt",
            NotChecked,
            setup(Environment, BOB, false, Enabled, false),
        ),
        store_reader_row(
            &scene,
            "reader: not a recipient",
            ToDo,
            setup(Keystore, CAROL, true, Enabled, false),
        ),
        store_reader_row(
            &scene,
            "reader: runner not a recipient",
            MustFix,
            setup(Environment, CAROL, true, Enabled, false),
        ),
        store_reader_row(
            &scene,
            "reader: no member, so not a recipient",
            NotApplicable,
            ReaderSetup {
                member: false,
                ..setup(Keystore, CAROL, true, Enabled, false)
            },
        ),
        store_reader_row(
            &scene,
            "reader: runner no member, so not a recipient",
            MustFix,
            ReaderSetup {
                member: false,
                ..setup(Environment, CAROL, true, Enabled, false)
            },
        ),
        store_reader_row(
            &scene,
            "reader: a check it rests on found a problem",
            NotChecked,
            setup(Keystore, ALICE, true, Enabled, true),
        ),
    ]
}

fn assert_row(row: &Row) {
    let situation = row.situation;
    assert_eq!(row.check.id, row.id, "{situation}: {:#?}", row.check);
    assert_eq!(
        grade(&row.check.outcome),
        row.grade,
        "{situation}: {:#?}",
        row.check
    );
    assert_eq!(row.id.area(), row.area, "{situation}");
    if let CheckOutcome::Finding(finding) = &row.check.outcome {
        assert_eq!(finding.area(), row.area, "{situation}: finding area");
    }
}

#[test]
fn test_every_doctor_situation_has_its_result_and_area() {
    let rows: Vec<Row> = [
        clean_rows(),
        device_home_rows(),
        device_files_rows(),
        device_rows(),
        key_rows(),
        workspace_rows(),
        member_rows(),
        github_rows(),
        store_rows(),
        store_reader_rows(),
    ]
    .into_iter()
    .flatten()
    .collect();

    for row in &rows {
        assert_row(row);
    }
    let covered: BTreeSet<CheckId> = rows.iter().map(|row| row.id).collect();
    let catalog: BTreeSet<CheckId> = CheckId::ALL.into_iter().collect();
    assert_eq!(covered, catalog);
}

/// A member file renamed to another member's handle is reported as the
/// handle mismatch it is.
#[test]
fn test_renamed_member_file_names_the_handle_mismatch() {
    let scene = Scene::new(&[ALICE]);
    fs::rename(
        scene.member_file(ALICE),
        scene.workspace.join("members/active/mallory.json"),
    )
    .unwrap();
    let access = open_workspace(&scene.workspace, WorkspaceKind::Regular);
    let layout = Ok(access.directory().clone());

    let checks = record(|log| drop(check_members_files(log, &layout)));

    let check = pick(&checks, CheckId::MembersFiles, MustFix);
    assert!(
        (check.reason_line()).is_some_and(|reason| reason.contains("Member handle mismatch")),
        "{check:#?}"
    );
}
