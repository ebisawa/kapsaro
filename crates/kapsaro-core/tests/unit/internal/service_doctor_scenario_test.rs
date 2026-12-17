// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! One state, one issue: each workspace and local state state that more than
//! one check could describe comes out as the single issue of the check that
//! judges it, with the checks resting on it kept from running and pointing
//! at it. States no test can arrange on disk are graded from injected walks.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

use super::action::{CommandOptions, DoctorAction};
use super::approval::ApprovalReading;
use super::catalog::CheckId;
use super::ci::DoctorCiReadiness;
use super::device::build_ancestry_checks;
use super::files::build_local_file_check;
use super::finding::{
    DeviceIssue, DoctorArea, DoctorIssueKind, DoctorMemberFile, DoctorMemberKey, DoctorNoteKind,
    KeyIssue, MemberIssue, SecretIssue, Severity, TreeNesting, UnsafeEntryReason, WorkspaceIssue,
};
use super::issues::{assemble_issues, AssemblyInput, DoctorIssue, DoctorNote};
use super::reader::DoctorKeySource;
use super::reader::{ReaderRole, StoreReach};
use super::secrets::{
    check_store_integrity, check_store_reader, check_store_recipients, check_store_signer,
    RecipientReading, SignerReading, StoreReaderInput,
};
use super::service_doctor_fixtures::{
    assert_prerequisites_honored, assert_single_issue, checks_of, env_identity, execute_doctor,
    is_blocked, kid_of, member_key, reader_keyring, relabel_wrap_suite, run,
    scene_with_former_signer, scene_with_listed_second_key, scene_with_listed_signer_key, Scene,
};
use super::summary::DoctorKeySummary;
use super::types::{Blockers, DoctorCheck, DoctorCheckLog, DoctorReport, DoctorSubject};
use super::{DoctorSelection, DoctorWorkspaceResolution, DoctorWorkspaceSource};
use crate::error::Error;
use crate::model::kv_enc::header::KvWrap;
use crate::service::artifact::list_workspace_encrypted_artifacts_at;
use crate::service::config::LocalStateSession;
use crate::service::doctor::types::CheckOutcome;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::permission::{
    AncestorOwnerFinding, LocalStateAncestryScan, PermissionViolation, PermissionViolationKind,
};
use crate::support::path::format_path_relative_to_cwd;
use crate::test_utils::{
    build_expiring_soon_timestamp, permission_denial_can_be_staged,
    save_active_public_key_to_workspace, update_active_private_key_expires_at, ALICE_MEMBER_HANDLE,
    BOB_MEMBER_HANDLE, CAROL_MEMBER_HANDLE,
};
use tempfile::TempDir;

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;
const CAROL: &str = CAROL_MEMBER_HANDLE;

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Put a symlink where `path` stood, pointing at a copy of what was there.
fn replace_with_symlink(path: &Path) {
    let moved = path.with_extension("moved");
    fs::rename(path, &moved).unwrap();
    symlink(&moved, path).unwrap();
}

fn chmod_action(path: &Path) -> DoctorAction {
    run(&["chmod", "--", "go-rwx", path.to_str().unwrap()])
}

fn area_numbers(report: &DoctorReport, area: DoctorArea, workspace: Option<usize>) -> Vec<usize> {
    let issues = report.area_issues(area, workspace);
    issues.into_iter().map(|issue| issue.number).collect()
}

/// The issues and notes a list of checks gives a keystore reader with no
/// workspace, filed under local state.
fn assemble(checks: Vec<DoctorCheck>) -> (Vec<DoctorIssue>, Vec<DoctorNote>) {
    let checks: Vec<DoctorCheck> = (checks.into_iter())
        .map(|mut check| {
            check.target = Some(0);
            check
        })
        .collect();
    let reader = DoctorKeySummary {
        source: DoctorKeySource::Keystore,
        member_handle: Some(ALICE.to_string()),
        kid: Some(kid_of(ALICE)),
        expiry: None,
        unloadable: false,
    };
    let options = CommandOptions::derive(&DoctorSelection::default(), None);
    assemble_issues(&AssemblyInput {
        checks: &checks,
        local_target: 0,
        reader: &reader,
        views: &[],
        options: &options,
        workspace_creatable: false,
        key_usable: true,
    })
}

/// 1a: the active private key at 0640 is one must-fix of device.files with
/// its chmod; the key pair is not read and the key row points there.
#[test]
fn test_group_readable_active_private_key_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let private_key = scene.private_key_path(ALICE);
    set_mode(&private_key, 0o640);

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::PrivateKeyFileExposed {
                path: private_key.clone(),
            }
            .into()
    });
    assert_eq!(issue.actions, vec![chmod_action(&private_key)]);
    assert!(is_blocked(&report, CheckId::KeyPair));
    assert_eq!(
        area_numbers(&report, DoctorArea::Key, None),
        vec![issue.number]
    );
    assert_eq!(
        area_numbers(&report, DoctorArea::Device, None),
        vec![issue.number]
    );
}

/// A reader whose active key cannot be loaded reads no store, though a wrap
/// is addressed to that key: store.reader rests on key.pair, so the device
/// issue is the one the secrets row points at.
#[test]
fn test_unloadable_reader_key_leaves_a_store_for_it_unjudged() {
    let scene = Scene::new(&[BOB]);
    scene.write_store("default", BOB, &[BOB]);
    let private_key = scene.private_key_path(BOB);
    set_mode(&private_key, 0o640);

    let report = scene.run(BOB);

    assert_prerequisites_honored(&report);
    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::PrivateKeyFileExposed {
                path: private_key.clone(),
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::StoreReader));
    let workspace = Some(report.workspaces()[0].workspace);
    assert_eq!(
        area_numbers(&report, DoctorArea::Secrets, workspace),
        vec![issue.number]
    );
}

/// 1b: a write bit alone is refused by the loader too, so it is must fix as well.
#[test]
fn test_group_writable_private_key_is_must_fix_like_a_readable_one() {
    let scene = Scene::new(&[ALICE]);
    let private_key = scene.private_key_path(ALICE);
    set_mode(&private_key, 0o620);

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::PrivateKeyFileExposed {
                path: private_key.clone(),
            }
            .into()
    });
    assert_eq!(issue.actions, vec![chmod_action(&private_key)]);
}

/// 1c: a private key file another account owns is must fix with no chmod,
/// since that account sets the mode back at will.
#[test]
fn test_foreign_owned_private_key_is_one_issue_without_chmod() {
    let path = Path::new("/home/alice/.config/kapsaro/keys/alice/K/private.json");
    let violation =
        PermissionViolation::for_test(path, PermissionViolationKind::ForeignOwner, None);
    let file = build_local_file_check(&violation, true);
    let pair = DoctorCheck::blocked(
        CheckId::KeyPair,
        DoctorSubject::General("pair".into()),
        Blockers::by(0),
    );

    let (issues, _) = assemble(vec![file, pair]);

    let [issue] = issues.as_slice() else {
        panic!("{issues:#?}");
    };
    assert_eq!(
        issue.kind,
        DeviceIssue::ForeignOwner { path: path.into() }.into()
    );
    assert_eq!(issue.severity(), Severity::MustFix);
    assert!(issue.actions.is_empty());
}

/// 1d: a private key file replaced by a symlink is one unsafe entry.
#[test]
fn test_symlinked_private_key_is_one_unsafe_entry() {
    let scene = Scene::new(&[ALICE]);
    let private_key = scene.private_key_path(ALICE);
    replace_with_symlink(&private_key);

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: private_key.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(issue.actions.is_empty());
    assert!(is_blocked(&report, CheckId::KeyPair));
}

/// 2: the reader's own key nearing expiry is key.expiry's issue once, however
/// many workspaces list it; members.expiry judges only the other members.
#[test]
fn test_reader_key_expiry_is_one_key_issue_across_two_workspaces() {
    let scene = Scene::new(&[ALICE]);
    let home = scene.home.path();
    update_active_private_key_expires_at(home, ALICE, &build_expiring_soon_timestamp(10));
    save_active_public_key_to_workspace(home, &scene.workspace, ALICE).unwrap();
    let global = TempDir::new().unwrap();

    let report = scene.run_with_global_copy(ALICE, &global.path().join("kapsaro"));

    assert_eq!(report.workspaces().len(), 2);
    assert_single_issue(&report, Severity::ToDo, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Key(KeyIssue::ActiveKeyExpiring { .. })
        )
    });
}

/// 2: the reader's own key past its expiry is key.expiry's must fix once,
/// with an approval record and a store it reads in each of two workspaces;
/// nothing else refuses the expired key a second time.
#[test]
fn test_expired_reader_key_is_one_key_issue_across_two_workspaces() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    let home = scene.home.path();
    update_active_private_key_expires_at(home, ALICE, "2026-01-01T00:00:00Z");
    save_active_public_key_to_workspace(home, &scene.workspace, ALICE).unwrap();
    scene.write_store("default", BOB, &[ALICE, BOB]);
    let global = TempDir::new().unwrap();

    let report = scene.run_with_global_copy(ALICE, &global.path().join("kapsaro"));

    assert_eq!(report.workspaces().len(), 2);
    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Key(KeyIssue::ActiveKeyExpired { .. })
        )
    });
    assert!(issue.actions.is_empty());
}

/// An environment key whose expires_at is no date is key.expiry's must fix
/// once: decrypt and write refuse such a key, so the report must not call
/// it unchecked.
#[test]
fn test_env_key_with_unreadable_expiry_is_one_key_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let mut identity = env_identity(ALICE);
    identity.expires_at = "2026-13-45T00:00:00Z".to_string();
    let ci = DoctorCiReadiness::active(Ok(identity));
    let request = scene.build_request(DoctorWorkspaceSource::AutoDetect, Ok(None), ci);

    let report = execute_doctor(request);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(kind, DoctorIssueKind::Key(KeyIssue::ActiveKeyExpiryUnknown))
    });
}

/// 2: another member's key past its expiry is members.expiry's must fix for
/// that member alone; the reader's own key is key.expiry's.
#[test]
fn test_expired_key_of_another_member_is_one_members_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    let home = scene.home.path();
    update_active_private_key_expires_at(home, BOB, "2026-01-01T00:00:00Z");
    save_active_public_key_to_workspace(home, &scene.workspace, BOB).unwrap();
    let kid = scene.load_active_public_key(BOB).protected.kid;
    scene.record_known_key(ALICE, BOB, &kid);

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::KeyExpired { member, .. })
                if member == BOB
        )
    });
    assert!(issue.actions.is_empty());
}

const STAGED_DIR: &str = ".tmp-3f2504e0-4f89-41d3-9a0c-0305e82c3301";

/// 4c: an entry an interrupted write left in keys/, or in the reader's key
/// directory, is device.residue's to-do alone, with its removal.
#[test]
fn test_staged_entry_in_the_keystore_is_one_residue_issue() {
    for depth in ["keys", "keys/alice@example.com"] {
        let scene = Scene::new(&[ALICE]);
        let staged = scene.home.path().join(depth).join(STAGED_DIR);
        fs::create_dir(&staged).unwrap();
        set_mode(&staged, 0o700);

        let report = scene.run(ALICE);

        let issue = assert_single_issue(&report, Severity::ToDo, |kind| {
            *kind
                == DeviceIssue::WriteResidue {
                    path: staged.clone(),
                }
                .into()
        });
        assert_eq!(
            issue.actions,
            vec![run(&["rm", "-r", "--", staged.to_str().unwrap()])]
        );
    }
}

/// 3a: keys/ replaced by a symlink is one device.files issue; the key checks
/// do not run and the key row points at it.
#[test]
fn test_symlinked_keystore_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let keys = scene.keys_dir();
    replace_with_symlink(&keys);

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: keys.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::KeyKeystore));
    assert_eq!(
        area_numbers(&report, DoctorArea::Key, None),
        vec![issue.number]
    );
}

/// 3b: trust/ replaced by a symlink is one device.files issue; the approval
/// record is not read.
#[test]
fn test_symlinked_trust_directory_is_one_device_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    let trust = scene.home.path().join("trust");
    replace_with_symlink(&trust);

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: trust.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::DeviceTrustStore));
}

/// 3b: the trust file itself replaced by a symlink is the same single issue.
#[test]
fn test_symlinked_trust_file_is_one_device_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    let trust_file = scene.trust_path(ALICE);
    replace_with_symlink(&trust_file);

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: trust_file.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::DeviceTrustStore));
}

/// 3c: the active key setting replaced by a symlink is one device.files issue.
#[test]
fn test_symlinked_active_setting_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let active = scene.keys_dir().join(ALICE).join("active");
    replace_with_symlink(&active);

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: active.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::KeyMember));
}

/// 3d: a FIFO in keys/ is one device.files issue; the keystore still names
/// the reader.
#[test]
fn test_fifo_in_keystore_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let fifo = scene.keys_dir().join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: fifo.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(!is_blocked(&report, CheckId::KeyPair));
}

/// 3e: a key directory nobody can read is reported once.
#[test]
fn test_unreadable_member_key_directory_is_one_issue() {
    if !permission_denial_can_be_staged("test_unreadable_member_key_directory_is_one_issue") {
        return;
    }
    let scene = Scene::new(&[ALICE]);
    let member_dir = scene.keys_dir().join(ALICE);
    set_mode(&member_dir, 0o000);

    let report = scene.run(ALICE);
    set_mode(&member_dir, 0o700);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: member_dir.clone(),
                reason: UnsafeEntryReason::Unreadable,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::KeyMember));
}

/// 4a: a symlink entry in keys/ is device.files' alone; the keystore lists
/// only safe entries, so it does not name it again.
#[test]
fn test_symlink_entry_in_keystore_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let outside = TempDir::new().unwrap();
    let link = scene.keys_dir().join("linked outside");
    symlink(outside.path(), &link).unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: link.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
}

/// 4b: a symlink standing as the reader's key directory, found without -m,
/// is one device.files issue; an empty listing is not an empty keystore.
#[test]
fn test_owner_named_symlink_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let member_dir = scene.keys_dir().join(ALICE);
    let moved = TempDir::new().unwrap();
    let target = moved.path().join(ALICE);
    fs::rename(&member_dir, &target).unwrap();
    symlink(&target, &member_dir).unwrap();

    let report = scene.run_with(Ok(None), DoctorCiReadiness::Inactive);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: member_dir.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::KeyKeystore));
}

/// 5a: one active member file that does not parse is members.files' issue;
/// the store checks that need the whole set do not run.
#[test]
fn test_broken_active_member_file_is_one_members_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    fs::write(scene.member_file(BOB), "{ not json").unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(
        &report,
        Severity::MustFix,
        |kind| matches!(kind, DoctorIssueKind::Members(MemberIssue::ActiveMemberFileInvalid { member, .. }) if member == BOB),
    );
    assert!(is_blocked(&report, CheckId::StoreSigner));
    assert!(is_blocked(&report, CheckId::MembersApproval));
}

/// An incoming member file that does not verify leaves the kids unconfirmed
/// unique, so the store checks resting on that wait, and the secrets row
/// points at the member file through the uniqueness check it stopped.
#[test]
fn test_broken_incoming_member_file_is_the_issue_the_secrets_row_points_at() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let incoming = scene
        .workspace
        .join(format!("members/incoming/{CAROL}.json"));
    fs::write(incoming, "{ not json").unwrap();

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::IncomingMemberFileInvalid { .. })
        )
    });
    assert!(is_blocked(&report, CheckId::StoreSigner));
    let workspace = Some(report.workspaces()[0].workspace);
    assert_eq!(
        area_numbers(&report, DoctorArea::Secrets, workspace),
        vec![issue.number]
    );
}

/// The reader's own active member file that does not verify leaves their
/// standing unknown: they may be the member it names, so members.reader
/// points at the file rather than calling them no member.
#[test]
fn test_broken_member_file_of_the_reader_is_the_issue_their_standing_points_at() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    fs::write(scene.member_file(BOB), "{ not json").unwrap();

    let report = scene.run(BOB);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::ActiveMemberFileInvalid { member, .. })
                if member == BOB
        )
    });
    let [reader] = checks_of(&report, CheckId::MembersReader)[..] else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(reader.blocked_by.as_deref(), Some(&issue.checks[..]));
}

/// An approval record that does not verify leaves unknown which keys the
/// reader approved, so whether the reader reads each store goes unjudged,
/// and the members and secrets rows point at the record.
#[test]
fn test_unverifiable_trust_store_is_the_issue_the_secrets_row_points_at() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    fs::write(scene.trust_path(ALICE), "not a trust store").unwrap();

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Device(DeviceIssue::TrustStoreUnverifiable { .. })
        )
    });
    assert!(is_blocked(&report, CheckId::StoreReader));
    let workspace = Some(report.workspaces()[0].workspace);
    for area in [DoctorArea::Members, DoctorArea::Secrets] {
        assert_eq!(
            area_numbers(&report, area, workspace),
            vec![issue.number],
            "{area:?}"
        );
    }
}

/// A store that does not read is store.integrity's issue alone; every store
/// check resting on it stays out, and the secrets row points there.
#[test]
fn test_damaged_store_is_one_secrets_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    fs::write(scene.store_path("default"), "not a store").unwrap();

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. })
        )
    });
    for id in [
        CheckId::StoreSigner,
        CheckId::StoreDisclosure,
        CheckId::StoreAlgorithms,
    ] {
        assert!(is_blocked(&report, id), "{id}");
    }
    let workspace = Some(report.workspaces()[0].workspace);
    assert_eq!(
        area_numbers(&report, DoctorArea::Secrets, workspace),
        vec![issue.number]
    );
}

/// An entry in secrets/ named like a store that is not a regular file is
/// secrets.listing's issue alone; no store check runs for it.
#[test]
fn test_store_named_directory_in_secrets_is_one_listing_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    fs::create_dir(scene.workspace.join("secrets/x.kvenc")).unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind == SecretIssue::EntryUninspectable.into()
    });
    let named_x = |check: &&DoctorCheck| check.subject.as_str().contains("x.kvenc");
    let store_checks: Vec<&DoctorCheck> = (report.checks().iter())
        .filter(|check| check.id != CheckId::SecretsListing)
        .filter(named_x)
        .collect();
    assert!(store_checks.is_empty(), "{store_checks:#?}");
}

/// A symlink in secrets/ named like a store is the same single listing issue.
#[test]
fn test_store_named_symlink_in_secrets_is_one_listing_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    symlink(
        scene.store_path("default"),
        scene.workspace.join("secrets/y.kvenc"),
    )
    .unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind == SecretIssue::EntryUninspectable.into()
    });
}

/// 5b: one kid listed twice is members.unique's issue alone, naming the two
/// files by path, which tells them apart even under one handle.
#[test]
fn test_duplicate_kid_is_one_members_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let incoming = scene.workspace.join(format!("members/incoming/{BOB}.json"));
    fs::copy(scene.member_file(BOB), &incoming).unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == MemberIssue::DuplicateKid {
                kid: kid_of(BOB),
                first: DoctorMemberFile {
                    member_handle: BOB.to_string(),
                    path: format_path_relative_to_cwd(&scene.member_file(BOB)),
                },
                second: DoctorMemberFile {
                    member_handle: BOB.to_string(),
                    path: format_path_relative_to_cwd(&incoming),
                },
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::StoreSigner));
}

/// 5c: members/active that cannot be listed is reported once.
#[test]
fn test_unlistable_active_members_is_one_issue() {
    if !permission_denial_can_be_staged("test_unlistable_active_members_is_one_issue") {
        return;
    }
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    let active = scene.workspace.join("members/active");
    set_mode(&active, 0o000);

    let report = scene.run(ALICE);
    set_mode(&active, 0o755);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::MembersUninspectable)
        )
    });
}

/// 5d: no active member with a store is members.present's issue alone; the
/// signer, recipients and the reader's standing wait for it.
#[test]
fn test_no_active_member_is_one_members_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.remove_member(ALICE);

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::NoActiveMembers { .. })
        )
    });
    assert!(is_blocked(&report, CheckId::StoreSigner));
    assert!(is_blocked(&report, CheckId::MembersReader));
}

/// 7a: the global members/active replaced by a symlink is workspace.files'
/// issue alone; the layout is not opened.
#[test]
fn test_symlinked_global_member_directory_is_one_workspace_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.restrict_workspace();
    let active = scene.workspace.join("members/active");
    replace_with_symlink(&active);

    let report = scene.run_global(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == WorkspaceIssue::GlobalEntryUnsafe {
                path: active.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::WorkspaceLayout));
}

/// 7b: a global store replaced by a symlink is workspace.files' issue alone.
#[test]
fn test_symlinked_global_store_is_one_workspace_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.restrict_workspace();
    let store = scene.store_path("default");
    replace_with_symlink(&store);

    let report = scene.run_global(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == WorkspaceIssue::GlobalEntryUnsafe {
                path: store.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
}

/// 7c: a global member file replaced by a symlink is workspace.files' issue
/// alone; members.files does not read it.
#[test]
fn test_symlinked_global_member_file_is_one_workspace_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.restrict_workspace();
    let file = scene.member_file(ALICE);
    replace_with_symlink(&file);

    let report = scene.run_global(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == WorkspaceIssue::GlobalEntryUnsafe {
                path: file.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::MembersFiles));
}

/// 7c': a global member file workspace.files found unusable leaves the
/// active members unread, so the store checks resting on them wait, and the
/// secrets row points at the file finding through the member files.
#[test]
fn test_unusable_global_member_file_is_the_issue_the_secrets_row_points_at() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.restrict_workspace();
    replace_with_symlink(&scene.member_file(ALICE));

    let report = scene.run_global(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Workspace(WorkspaceIssue::GlobalEntryUnsafe { .. })
        )
    });
    let [signer] = checks_of(&report, CheckId::StoreSigner)[..] else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(signer.blocked_by.as_deref(), Some(&issue.checks[..]));
    let workspace = Some(report.workspaces()[0].workspace);
    assert_eq!(
        area_numbers(&report, DoctorArea::Secrets, workspace),
        vec![issue.number]
    );
}

/// A staged entry name, as an interrupted write leaves behind.
const STAGED_FILE: &str = ".public.json.tmp.3f2504e0-4f89-41d3-9a0c-0305e82c3301";

/// The workspace.target issue about a global workspace and the local state
/// root nesting as `nesting`, after checking it is the report's one issue.
fn assert_nested_layout_issue(report: &DoctorReport, nesting: TreeNesting) -> &DoctorIssue {
    assert_single_issue(report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Workspace(WorkspaceIssue::GlobalNested { nesting: found, .. })
                if *found == nesting
        )
    })
}

/// The checks that read the global workspace stay out, and its areas point
/// at the layout issue.
fn assert_global_workspace_withheld(report: &DoctorReport, issue: &DoctorIssue) {
    for id in [
        CheckId::WorkspaceFiles,
        CheckId::WorkspaceLayout,
        CheckId::MembersFiles,
        CheckId::SecretsListing,
    ] {
        let [check] = checks_of(report, id)[..] else {
            panic!("{id}: {:#?}", report.checks());
        };
        assert_eq!(check.blocked_by.as_deref(), Some(&issue.checks[..]), "{id}");
    }
    for area in [
        DoctorArea::Workspace,
        DoctorArea::Members,
        DoctorArea::Secrets,
    ] {
        assert_eq!(
            area_numbers(report, area, issue.workspace),
            vec![issue.number],
            "{area:?}"
        );
    }
}

/// 7d: a global workspace inside the local state root is a layout kapsaro
/// does not expect, which workspace.target must fix. Nothing reads the
/// global workspace, and the local state checks do not walk its tree: an
/// entry others can read and a staged entry below it go unreported.
#[test]
fn test_global_workspace_inside_local_state_is_one_target_issue() {
    let scene = Scene::new(&[ALICE]);
    let global = scene.home.path().join(".kapsaro");
    scene.copy_workspace_as_global(&global);
    set_mode(
        &global.join("members/active").join(format!("{ALICE}.json")),
        0o644,
    );
    fs::write(global.join(STAGED_FILE), "staged").unwrap();
    let mut request = scene.build_request(
        DoctorWorkspaceSource::Global,
        Ok(Some(ALICE.to_string())),
        DoctorCiReadiness::Inactive,
    );
    request.workspaces = vec![scene.open_global(&global)];

    let report = execute_doctor(request);

    let issue = assert_nested_layout_issue(&report, TreeNesting::GlobalInLocalState);
    assert_global_workspace_withheld(&report, issue);
}

/// 7d': the same layout is found when the local state root is named through
/// a link or with `..`: what counts is the directories the paths lead to.
/// The local state checks still leave the global workspace unwalked.
#[test]
fn test_global_workspace_inside_an_aliased_local_state_is_one_target_issue() {
    let scene = Scene::new(&[ALICE]);
    let global = scene.home.path().join(".kapsaro");
    scene.copy_workspace_as_global(&global);
    set_mode(
        &global.join("members/active").join(format!("{ALICE}.json")),
        0o644,
    );
    fs::write(global.join(STAGED_FILE), "staged").unwrap();
    let links = TempDir::new().unwrap();
    let link = links.path().join("home");
    symlink(scene.home.path(), &link).unwrap();
    let name = scene.home.path().file_name().unwrap();
    let dotted = scene.home.path().join("..").join(name);
    for alias in [link, dotted] {
        let mut request = scene.build_request(
            DoctorWorkspaceSource::Global,
            Ok(Some(ALICE.to_string())),
            DoctorCiReadiness::Inactive,
        );
        request.local_state = LocalStateSession::open(alias);
        request.workspaces = vec![scene.open_global(&global)];

        let report = execute_doctor(request);

        let issue = assert_nested_layout_issue(&report, TreeNesting::GlobalInLocalState);
        assert_global_workspace_withheld(&report, issue);
    }
}

/// 7e: a local state root inside the global workspace is the same layout;
/// sharing the global workspace would carry the keys along. The local state
/// checks still judge the local state tree, which is all their own.
#[test]
fn test_local_state_inside_global_workspace_is_one_target_issue() {
    let scene = Scene::new(&[ALICE]);
    let outer = TempDir::new().unwrap();
    let global = outer.path().join(".kapsaro");
    scene.copy_workspace_as_global(&global);
    let home = global.join("state");
    scene.copy_home_to(&home);
    let mut request = scene.build_request(
        DoctorWorkspaceSource::Global,
        Ok(Some(ALICE.to_string())),
        DoctorCiReadiness::Inactive,
    );
    request.local_state = LocalStateSession::open(home);
    request.workspaces = vec![scene.open_global(&global)];

    let report = execute_doctor(request);

    let issue = assert_nested_layout_issue(&report, TreeNesting::LocalStateInGlobal);
    assert_global_workspace_withheld(&report, issue);
    assert!(!is_blocked(&report, CheckId::DeviceFiles));
    assert!(!is_blocked(&report, CheckId::KeyPair));
}

/// 2r: a reader removed from the members whom an older store still lists
/// is told they are not a member, and reads that store all the same:
/// membership and readability are judged apart. The reader's own key is
/// not named among the recipients to cut off; that is for the members who
/// stay.
#[test]
fn test_removed_reader_still_a_recipient_is_no_member_who_reads_the_store() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    scene.remove_member(BOB);

    let report = scene.run(BOB);

    assert_single_issue(&report, Severity::ToDo, |kind| {
        *kind == MemberIssue::NotAMember.into()
    });
    let [reader] = checks_of(&report, CheckId::StoreReader)[..] else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(reader.outcome, CheckOutcome::Ok);
    let summary = &report.workspaces()[0];
    assert_eq!(summary.role, ReaderRole::NonMember);
    assert_eq!(summary.secrets.readable, 1);
}

/// 2s: a store the removed reader signed last reads for them, as a read
/// trusts the reader's own earlier signature; its signer is still the
/// issue the members who stay have to fix.
#[test]
fn test_store_a_removed_reader_signed_is_the_signer_issue_and_still_reads() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    scene.write_store("default", BOB, &[ALICE, BOB]);
    scene.remove_member(BOB);

    let report = scene.run(BOB);

    let kinds: Vec<&DoctorIssueKind> = report.issues().iter().map(|issue| &issue.kind).collect();
    assert_eq!(
        kinds,
        vec![
            &SecretIssue::SignerNotActive {
                store: "default.kvenc".to_string(),
                signer: member_key(BOB),
            }
            .into(),
            &MemberIssue::NotAMember.into(),
        ]
    );
    let [reader] = checks_of(&report, CheckId::StoreReader)[..] else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(reader.outcome, CheckOutcome::Ok);
    assert_eq!(report.workspaces()[0].secrets.readable, 1);
}

/// 2t: a store that does not list a reader outside the members is not
/// shared with them, which is no issue of its own: joining is what they do.
#[test]
fn test_store_not_shared_with_a_non_member_is_no_issue_of_its_own() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.remove_member(BOB);

    let report = scene.run(BOB);

    assert_single_issue(&report, Severity::ToDo, |kind| {
        *kind == MemberIssue::NotAMember.into()
    });
    let [reader] = checks_of(&report, CheckId::StoreReader)[..] else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(reader.outcome, CheckOutcome::NotApplicable);
    assert_eq!(report.workspaces()[0].secrets.readable, 0);
}

/// 8a: a CI key that is not a recipient is store.reader's must fix, and the
/// other members the store leaves out stay store.recipients' to-do.
#[test]
fn test_env_key_outside_the_recipients_keeps_the_others_missing_apart() {
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run_with_env_key(BOB, false);

    assert_prerequisites_honored(&report);
    let kinds: Vec<&DoctorIssueKind> = report.issues().iter().map(|issue| &issue.kind).collect();
    assert_eq!(
        kinds,
        vec![
            &SecretIssue::EnvKeyNotRecipient {
                stores: vec!["default.kvenc".to_string()]
            }
            .into(),
            &SecretIssue::MissingRecipients {
                store: "default.kvenc".to_string(),
                members: vec![super::service_doctor_fixtures::member_key(CAROL)],
            }
            .into(),
        ]
    );
}

/// 8b: a store a non-member signed is store.signer's issue alone, for a CI
/// key as for anybody; the reader check rests on the signer.
#[test]
fn test_store_signed_by_a_non_member_is_one_issue_for_an_env_key() {
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    scene.write_store("default", CAROL, &[ALICE, BOB]);
    scene.remove_member(CAROL);

    let report = scene.run_with_env_key(BOB, false);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::SignerNotActive { .. })
        )
    });
    assert!(is_blocked(&report, CheckId::StoreReader));
}

/// Judge a store alice signed for alice and bob, read by bob's key from the
/// environment, against a member list `relabel` doctors: the handles the
/// list gives cannot be made to disagree with verified member files on disk.
fn judge_relabeled_store(
    relabel: (&str, &str),
) -> (Vec<DoctorIssue>, Vec<DoctorCheck>, StoreReach) {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let workspace = WorkspaceAccess::open(&scene.workspace, WorkspaceKind::Regular).unwrap();
    let listing = list_workspace_encrypted_artifacts_at(workspace.directory()).unwrap();
    let mut log = DoctorCheckLog::new();
    let store = check_store_integrity(&mut log, &listing.artifacts[0]).unwrap();
    let members = [ALICE, BOB].map(|member| {
        let mut key = crate::test_utils::load_fixture_public_key(member);
        if member == relabel.0 {
            key.protected.subject_handle = relabel.1.to_string();
        }
        (kid_of(member), key)
    });
    let members = Ok(members.into_iter().collect());
    let reader = Ok(reader_keyring(BOB));
    let input = StoreReaderInput {
        source: DoctorKeySource::Environment,
        reader: &reader,
        key_pair: &Ok(()),
        approval: &Ok(ApprovalReading::default()),
    };

    let kid = Some(kid_of(BOB));
    let signer = check_store_signer(&mut log, &store, &members, None);
    let recipients =
        check_store_recipients(&mut log, &store, &signer.gate, &members, kid.as_deref());
    let reach = check_store_reader(&mut log, &store, (&signer, &recipients), &input);

    let checks = log.into_checks();
    (assemble(checks.clone()).0, checks, reach)
}

/// A reader whose key pair failed to load reads no store whose wrap is
/// addressed to that key: store.reader is stopped by the key pair's issue and
/// does not count the store as opened by the reader.
#[test]
fn test_reader_whose_key_pair_failed_is_not_judged_able_to_read() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let store = scene.load_store("default");
    let mut log = DoctorCheckLog::new();
    let issue = DoctorCheck::issue(
        CheckId::DeviceFiles,
        DeviceIssue::PrivateKeyFileExposed {
            path: scene.private_key_path(BOB),
        },
        DoctorSubject::General("keys".to_string()),
        "Private key file is readable by others",
    );
    let blockers = Blockers::by(log.record(issue));
    let reader = Ok(reader_keyring(BOB));
    let key_pair = Err(blockers.clone());
    let input = StoreReaderInput {
        source: DoctorKeySource::Keystore,
        reader: &reader,
        key_pair: &key_pair,
        approval: &Ok(ApprovalReading::default()),
    };
    let recipients = RecipientReading {
        gate: Ok(()),
        refused: false,
        left_out: Vec::new(),
    };

    let signer = SignerReading {
        gate: Ok(()),
        refused: false,
    };

    let reach = check_store_reader(&mut log, &store, (&signer, &recipients), &input);

    assert_eq!(reach, StoreReach::Unjudged);
    let check = log.checks().last().unwrap();
    assert_eq!(check.id, CheckId::StoreReader);
    assert_eq!(
        check.blocked_by.as_ref(),
        Some(&blockers.indexes().to_vec())
    );
}

/// 8c: a signer handle the member list contradicts is store.signer's issue
/// alone for a CI reader; the recipient and reader checks rest on it.
#[test]
fn test_conflicting_signer_handle_is_one_issue() {
    let (issues, checks, reach) = judge_relabeled_store((ALICE, CAROL));

    assert_eq!(reach, StoreReach::Refused);
    let [issue] = issues.as_slice() else {
        panic!("{issues:#?}");
    };
    assert!(matches!(
        issue.kind,
        DoctorIssueKind::Secrets(SecretIssue::SignerHandleConflict { .. })
    ));
    assert_eq!(issue.severity(), Severity::MustFix);
    let reader = checks
        .iter()
        .find(|check| check.id == CheckId::StoreReader)
        .unwrap();
    assert!(reader.is_blocked());
}

/// 8c: a recipient label the member list contradicts is store.recipients'
/// issue alone for a CI reader; the reader check rests on it.
#[test]
fn test_conflicting_recipient_label_is_one_issue() {
    let (issues, checks, reach) = judge_relabeled_store((BOB, CAROL));

    assert_eq!(reach, StoreReach::Refused);
    let [issue] = issues.as_slice() else {
        panic!("{issues:#?}");
    };
    assert!(matches!(
        issue.kind,
        DoctorIssueKind::Secrets(SecretIssue::RecipientHandleConflict { .. })
    ));
    let reader = checks
        .iter()
        .find(|check| check.id == CheckId::StoreReader)
        .unwrap();
    assert_eq!(reader.blocked_by.as_deref(), Some(&issue.checks[..]));
}

/// 8d: under strict key checking a runner that has not approved a member is
/// members.approval's must fix, naming the stores it holds up; the reader
/// check of those stores points there.
#[test]
fn test_unapproved_member_on_a_strict_runner_is_one_approval_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);

    let report = scene.run_with_env_key(BOB, true);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == MemberIssue::ApprovalRequired {
                members: vec![super::service_doctor_fixtures::member_key(ALICE)],
                stores: vec!["default.kvenc".to_string()],
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::StoreReader));
    let workspace = Some(report.workspaces()[0].workspace);
    assert_eq!(
        area_numbers(&report, DoctorArea::Secrets, workspace),
        vec![issue.number]
    );
}

/// A workspace listing a key of bob's handle that bob's keystore does not
/// hold, which signs the store, as a key from another device would.
fn scene_with_key_from_another_device() -> (Scene, String) {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    let elsewhere = scene.add_key(BOB);
    scene.list_key(BOB, &elsewhere);
    scene.write_store_signed_with("default", (BOB, &elsewhere), &[ALICE, BOB]);
    scene.forget_key(BOB, &elsewhere);
    (scene, elsewhere)
}

fn find_approval_issue(report: &DoctorReport) -> Option<&DoctorIssueKind> {
    (report.issues().iter())
        .map(|issue| &issue.kind)
        .find(|kind| {
            matches!(
                kind,
                DoctorIssueKind::Members(
                    MemberIssue::NotApproved { .. } | MemberIssue::ApprovalRequired { .. }
                )
            )
        })
}

/// A key under the reader's handle that the reader does not hold is not
/// their own to a read, which asks about it: the keystore reader has it to
/// approve.
#[test]
fn test_key_of_the_readers_handle_they_do_not_hold_is_to_approve() {
    let (scene, elsewhere) = scene_with_key_from_another_device();

    let report = scene.run(BOB);

    let members = vec![DoctorMemberKey {
        member_handle: BOB.to_string(),
        kid: elsewhere,
    }];
    assert_eq!(
        find_approval_issue(&report),
        Some(&MemberIssue::NotApproved { members }.into())
    );
}

/// The same key stops a runner under strict key checking, as the key from
/// the environment is the only key a read takes for its own.
#[test]
fn test_key_of_the_runners_handle_other_than_the_env_key_stops_its_read() {
    let (scene, elsewhere) = scene_with_key_from_another_device();

    let report = scene.run_with_env_key(BOB, true);

    let members = vec![DoctorMemberKey {
        member_handle: BOB.to_string(),
        kid: elsewhere,
    }];
    let stores = vec!["default.kvenc".to_string()];
    assert_eq!(
        find_approval_issue(&report),
        Some(&MemberIssue::ApprovalRequired { members, stores }.into())
    );
}

/// The reader's former key, still in their keystore, is their own to a read
/// even where members/active lists it: nothing to approve.
#[test]
fn test_former_key_of_the_reader_in_the_keystore_is_not_asked_about() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    let former = scene.rotate_key(BOB);
    scene.list_key(BOB, &former);

    let report = scene.run(BOB);

    assert_eq!(find_approval_issue(&report), None);
}

/// Under strict key checking, keys a runner has not approved that name no
/// store it reads stop nothing yet: still to approve, with nothing the runner
/// can run about it.
#[test]
fn test_unapproved_member_naming_no_store_the_runner_reads_is_to_do() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", BOB, &[ALICE, BOB]);
    scene.write_store("own", BOB, &[BOB]);
    fs::remove_file(scene.store_path("default")).unwrap();

    let report = scene.run_with_env_key(BOB, true);

    assert_prerequisites_honored(&report);
    let approval = (report.issues().iter())
        .find(|issue| {
            matches!(
                issue.kind,
                DoctorIssueKind::Members(MemberIssue::NotApproved { .. })
            )
        })
        .unwrap_or_else(|| panic!("{:#?}", report.issues()));
    assert_eq!(approval.severity(), Severity::ToDo);
    assert!(approval.actions.is_empty());
}

/// A wrap whose suite does not fit the key of the member it is addressed to
/// makes every read refuse the store: store.recipients' must fix alone, and
/// the reader check rests on it.
#[test]
fn test_wrap_suite_that_does_not_fit_the_member_key_is_one_recipients_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    let alice = kid_of(ALICE);
    let mutate = |wrap: &mut KvWrap| relabel_wrap_suite(wrap, &alice);
    scene.write_store_with("default", (ALICE, &[ALICE, BOB]), mutate);

    let report = scene.run(BOB);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::WrapSuiteMismatch { store, .. })
                if store == "default.kvenc"
        )
    });
    let [reader] = checks_of(&report, CheckId::StoreReader)[..] else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(reader.blocked_by.as_deref(), Some(&issue.checks[..]));
    let store = scene.store_path("default");
    let history = ["git", "log", "--oneline", "--", store.to_str().unwrap()];
    assert_eq!(
        issue.actions,
        vec![DoctorAction::Find {
            argv: history.map(ToString::to_string).to_vec()
        }]
    );
}

/// An approval record that names an active member's kid under another handle
/// makes a read refuse every store that key signs or reads: members.approval's
/// must fix alone, and the reader check rests on it.
#[test]
fn test_approval_naming_a_member_key_under_another_handle_is_one_approval_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.record_known_key(BOB, CAROL, &kid_of(ALICE));
    scene.write_store("default", ALICE, &[ALICE, BOB]);

    let report = scene.run(BOB);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == MemberIssue::ApprovalConflict {
                member: member_key(ALICE),
                recorded: CAROL.to_string(),
            }
            .into()
    });
    let [reader] = checks_of(&report, CheckId::StoreReader)[..] else {
        panic!("{:#?}", report.checks());
    };
    assert_eq!(reader.blocked_by.as_deref(), Some(&issue.checks[..]));
}

/// The request a CLI makes when config.toml cannot be read: the handle
/// setting and the configured workspace both fail on it.
fn run_with_unreadable_config(scene: &Scene) -> DoctorReport {
    let mut request = scene.build_request(
        DoctorWorkspaceSource::AutoDetect,
        Err(Error::build_config_error("config.toml could not be read")),
        DoctorCiReadiness::Inactive,
    );
    request.workspaces = vec![DoctorWorkspaceResolution::Failure {
        error: Error::build_config_error("config.toml could not be read"),
        source: DoctorWorkspaceSource::Config,
        kind: WorkspaceKind::Regular,
    }];
    super::execute_doctor_command(request).unwrap()
}

/// 9a: a broken config.toml is device.config's issue alone; naming the reader
/// and resolving the workspace point at it.
#[test]
fn test_broken_config_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    fs::write(scene.config_path(), "member_handle = ").unwrap();
    set_mode(&scene.config_path(), 0o600);

    let report = run_with_unreadable_config(&scene);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Device(DeviceIssue::ConfigInvalid { .. })
        )
    });
    assert!(is_blocked(&report, CheckId::KeyKeystore));
    assert!(is_blocked(&report, CheckId::WorkspaceTarget));
    assert_eq!(
        area_numbers(&report, DoctorArea::Key, None),
        vec![issue.number]
    );
}

/// A broken config.toml keeps the reader from being named, so the member and
/// store checks resting on the reader's key do not run either, and every area
/// they belong to points at the one config issue that stopped the chain.
#[test]
fn test_broken_config_is_the_issue_every_area_it_stops_points_at() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    fs::write(scene.config_path(), "member_handle = ").unwrap();
    set_mode(&scene.config_path(), 0o600);
    let request = scene.build_request(
        DoctorWorkspaceSource::Cli,
        Err(Error::build_config_error("config.toml could not be read")),
        DoctorCiReadiness::Inactive,
    );

    let report = execute_doctor(request);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Device(DeviceIssue::ConfigInvalid { .. })
        )
    });
    assert!(is_blocked(&report, CheckId::MembersReader));
    assert!(is_blocked(&report, CheckId::StoreReader));
    let workspace = Some(report.workspaces()[0].workspace);
    for (area, target) in [
        (DoctorArea::Key, None),
        (DoctorArea::Members, workspace),
        (DoctorArea::Secrets, workspace),
    ] {
        assert_eq!(
            area_numbers(&report, area, target),
            vec![issue.number],
            "{area:?}"
        );
    }
}

/// 9b: config.toml replaced by a symlink is device.files' issue alone.
#[test]
fn test_symlinked_config_is_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    fs::write(scene.config_path(), "").unwrap();
    set_mode(&scene.config_path(), 0o600);
    replace_with_symlink(&scene.config_path());

    let report = run_with_unreadable_config(&scene);

    let config = scene.config_path();
    assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind
            == DeviceIssue::UnsafeEntry {
                path: config.clone(),
                reason: UnsafeEntryReason::UnexpectedType,
            }
            .into()
    });
    assert!(is_blocked(&report, CheckId::DeviceConfig));
}

/// 9c: an active public key that is gone is key.pair's issue alone; the
/// approval record it signed is not judged without it.
#[test]
fn test_missing_active_public_key_is_one_key_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    fs::remove_file(scene.public_key_path(ALICE)).unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Key(KeyIssue::KeyPairUnloadable { .. })
        )
    });
    assert!(is_blocked(&report, CheckId::DeviceTrustStore));
}

/// 9c: an active public key that does not parse is the same single issue.
#[test]
fn test_broken_active_public_key_is_one_key_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    fs::write(scene.public_key_path(ALICE), "{ not json").unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Key(KeyIssue::KeyPairUnloadable { .. })
        )
    });
}

/// 9d: no keystore beside an approval record is key.keystore's issue alone.
#[test]
fn test_missing_keystore_beside_a_trust_store_is_one_key_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    fs::remove_dir_all(scene.keys_dir()).unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(kind, DoctorIssueKind::Key(KeyIssue::NoKeystore { .. }))
    });
    assert!(is_blocked(&report, CheckId::DeviceTrustStore));
}

/// 9e: no key directory for the reader beside an approval record is
/// key.member's issue alone.
#[test]
fn test_missing_member_keys_beside_a_trust_store_is_one_key_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.approve(ALICE, BOB);
    fs::remove_dir_all(scene.keys_dir().join(ALICE)).unwrap();

    let report = scene.run(ALICE);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(kind, DoctorIssueKind::Key(KeyIssue::NoMemberKey { .. }))
    });
    assert_eq!(issue.actions, vec![run(&["kapsaro", "join"])]);
    assert!(is_blocked(&report, CheckId::DeviceTrustStore));
}

/// A key file others can read keeps a known active key from loading, which
/// the key summary says on its own.
#[test]
fn test_exposed_private_key_leaves_the_known_key_unloadable() {
    let scene = Scene::new(&[ALICE]);
    set_mode(&scene.private_key_path(ALICE), 0o640);

    let report = scene.run(ALICE);

    assert!(report.key().unloadable);
}

/// With no key directory for the reader no active key is known, so the key
/// is not called unloadable.
#[test]
fn test_missing_member_keys_leave_no_known_key_to_be_unloadable() {
    let scene = Scene::new(&[ALICE, BOB]);
    fs::remove_dir_all(scene.keys_dir().join(ALICE)).unwrap();

    let report = scene.run(ALICE);

    assert!(!report.key().unloadable);
}

/// A key in the environment that cannot be loaded is key.env's must fix
/// alone: everything resting on the runner's key stays out, and the key,
/// members and secrets rows point at it.
#[test]
fn test_unloadable_env_key_is_one_key_issue() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let ci = DoctorCiReadiness::active(Err("invalid environment key".to_string()));
    let request = scene.build_request(DoctorWorkspaceSource::Cli, Ok(None), ci);

    let report = execute_doctor(request);

    let issue = assert_single_issue(&report, Severity::MustFix, |kind| {
        *kind == KeyIssue::EnvKeyUnloadable.into()
    });
    for id in [
        CheckId::KeyExpiry,
        CheckId::DeviceTrustStore,
        CheckId::MembersReader,
        CheckId::MembersApproval,
        CheckId::StoreReader,
    ] {
        assert!(is_blocked(&report, id), "{id}");
    }
    let workspace = Some(report.workspaces()[0].workspace);
    for (area, target) in [
        (DoctorArea::Key, None),
        (DoctorArea::Members, workspace),
        (DoctorArea::Secrets, workspace),
    ] {
        assert_eq!(
            area_numbers(&report, area, target),
            vec![issue.number],
            "{area:?}"
        );
    }
}

/// 9f: an ancestor others can write that a third account owns is two facts,
/// a to-do and a note, and stays two.
#[test]
fn test_writable_ancestor_owned_by_a_third_account_is_one_issue_and_one_note() {
    let ancestor = Path::new("/srv/shared");
    let scan = LocalStateAncestryScan {
        violations: vec![PermissionViolation::for_test(
            ancestor,
            PermissionViolationKind::InsecureAncestor,
            Some(0o777),
        )],
        owners: vec![AncestorOwnerFinding::for_test(ancestor, 4242)],
        unreadable: None,
    };

    let checks = build_ancestry_checks(Path::new("/srv/shared/kapsaro"), Ok(scan));
    let (issues, notes) = assemble(checks);

    let [issue] = issues.as_slice() else {
        panic!("{issues:#?}");
    };
    assert_eq!(
        issue.kind,
        DeviceIssue::AncestorWritable {
            path: ancestor.into()
        }
        .into()
    );
    assert_eq!(issue.severity(), Severity::ToDo);
    let [note] = notes.as_slice() else {
        panic!("{notes:#?}");
    };
    assert!(matches!(
        note.kind,
        DoctorNoteKind::AncestorOwner { owner: 4242, .. }
    ));
}

/// A check that stays out because of a prerequisite reads as unchecked, never
/// as a pass.
#[test]
fn test_blocked_check_is_not_checked() {
    let scene = Scene::new(&[ALICE]);
    set_mode(&scene.private_key_path(ALICE), 0o640);

    let report = scene.run(ALICE);

    let pair = report
        .checks()
        .iter()
        .find(|check| check.id == CheckId::KeyPair)
        .unwrap();
    assert_eq!(pair.outcome, CheckOutcome::NotChecked);
    assert!(pair.is_blocked());
}

/// The actions every issue of the report offers, flattened.
fn collect_actions(report: &DoctorReport) -> Vec<&DoctorAction> {
    (report.issues().iter())
        .flat_map(|issue| issue.actions.iter())
        .collect()
}

/// A key of the reader's own that the keystore cannot read fails every read
/// of a store naming it, which approving or re-encrypting does not help: it
/// is its own must fix, store.reader points at it, and nothing is offered
/// that would not mend it.
#[test]
fn test_key_of_the_reader_their_keystore_cannot_read_is_one_unreadable_key_issue() {
    let (scene, second) = scene_with_listed_signer_key(BOB, true);

    let report = scene.run(BOB);

    let key = DoctorMemberKey {
        member_handle: BOB.to_string(),
        kid: second,
    };
    let unreadable = (report.issues().iter())
        .find(|issue| issue.kind == MemberIssue::ReaderKeyUnreadable { key: key.clone() }.into())
        .unwrap_or_else(|| panic!("{:#?}", report.issues()));
    assert_eq!(unreadable.severity(), Severity::MustFix);
    assert!(unreadable.actions.is_empty());
    assert_eq!(find_approval_issue(&report), None);
    assert!(is_blocked(&report, CheckId::StoreReader));
    let rewrap = run(&["kapsaro", "rewrap"]);
    assert!(!collect_actions(&report).contains(&&rewrap));
    assert_prerequisites_honored(&report);
}

/// The same key, readable, is the reader's own and nothing to approve.
#[test]
fn test_listed_key_of_the_reader_their_keystore_reads_is_not_asked_about() {
    let (scene, _) = scene_with_listed_signer_key(BOB, false);

    let report = scene.run(BOB);

    assert_eq!(find_approval_issue(&report), None);
    assert!(!is_blocked(&report, CheckId::StoreReader));
}

/// A store signed by a former key of the reader's, which a read takes for
/// theirs while the keystore vouches for it, is accepted by `rewrap
/// --allow-non-member`; once the keystore cannot read that key a read refuses
/// the store, so nothing is offered to re-encrypt it.
#[test]
fn test_former_key_signer_is_rewrapped_only_while_the_keystore_vouches_for_it() {
    let allow = run(&["kapsaro", "rewrap", "--allow-non-member"]);
    let vouched = scene_with_former_signer(BOB, false).0.run(BOB);
    let broken = scene_with_former_signer(BOB, true).0.run(BOB);

    assert!(collect_actions(&vouched).contains(&&allow));
    assert!(!collect_actions(&broken).contains(&&allow));
    let refused = (broken.issues().iter())
        .find(|issue| {
            matches!(
                issue.kind,
                DoctorIssueKind::Secrets(SecretIssue::SignerNotActive { .. })
            )
        })
        .unwrap_or_else(|| panic!("{:#?}", broken.issues()));
    assert!(refused.actions.is_empty());
}

/// A store wrapped for a key of the reader's that their keystore cannot read
/// is held up by that key, which members.approval reports, rather than left
/// unshared with the reader.
#[test]
fn test_store_wrapped_for_an_unreadable_key_of_the_reader_points_at_that_key() {
    let (scene, _) = scene_with_listed_second_key(BOB, true);

    let report = scene.run(BOB);

    assert!(is_blocked(&report, CheckId::StoreReader));
    let shared = |issue: &&DoctorIssue| {
        matches!(
            issue.kind,
            DoctorIssueKind::Secrets(SecretIssue::ReaderNotRecipient { .. })
        ) || issue
            .actions
            .iter()
            .any(|action| matches!(action, DoctorAction::Ask { .. }))
    };
    assert_eq!(report.issues().iter().find(shared), None);
    assert_prerequisites_honored(&report);
}

/// A store wrapped for a key of the reader's handle that lives on another
/// device stays out of reach whatever the reader approves, as their
/// keystore holds nothing to open the wrap with.
#[test]
fn test_store_wrapped_for_a_key_of_the_reader_on_another_device_is_unreadable() {
    let (scene, second) = scene_with_listed_second_key(BOB, false);
    scene.forget_key(BOB, &second);

    let report = scene.run(BOB);

    assert_eq!(report.workspaces()[0].secrets.readable, 0);
}
