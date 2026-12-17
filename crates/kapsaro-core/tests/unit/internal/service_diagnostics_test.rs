// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Runs doctor through the service over local state and workspaces in the
//! states an operator meets, and checks which check of the catalog reports
//! each one, and which checks resting on it stay out.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

use crate::feature::context::crypto::SigningContext;
use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
use crate::format::token::TokenCodec;
use crate::service::config::LocalStateSession;
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::ci::{DoctorCiReadiness, DoctorStrictKeyChecking};
use crate::service::doctor::finding::{
    DeviceIssue, DoctorIssueKind, KeyIssue, MemberIssue, SecretIssue, Severity, TrustStoreFault,
    UnsafeEntryReason,
};
use crate::service::doctor::service_doctor_fixtures::{
    assert_single_issue, checks_of, execute_doctor, is_blocked, kid_of, Scene,
};
use crate::service::doctor::types::{DoctorCheck, DoctorReason, DoctorReport, DoctorSubject};
use crate::service::doctor::DoctorWorkspaceSource;
use crate::support::path::format_path_relative_to_cwd;
use crate::test_support::storage::keystore::storage::load_public_key;
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::{
    local_state_temp_dir, permission_denial_can_be_staged, setup_member_key_context_at,
    ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE,
};

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;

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

/// The catalog ids of the checks that kept the one check of `id` from running.
fn blocker_ids(report: &DoctorReport, id: CheckId) -> Vec<CheckId> {
    let checks = checks_of(report, id);
    let [check] = checks.as_slice() else {
        panic!("{id}: {checks:#?}");
    };
    let blockers = check.blocked_by.as_deref().unwrap_or_default();
    (blockers.iter())
        .map(|index| report.checks()[*index].id)
        .collect()
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Run `reader`'s doctor with the key from the environment, or the reason it
/// could not be loaded, under `strict`.
fn run_with_env_key_error(scene: &Scene, strict: DoctorStrictKeyChecking) -> DoctorReport {
    let ci = DoctorCiReadiness::active(Err("invalid environment key".to_string()));
    let mut request = scene.build_request(DoctorWorkspaceSource::Cli, Ok(None), ci);
    request.strict_key_checking = strict;
    execute_doctor(request)
}

/// A store ALICE signs for BOB's key, labeled with ALICE's handle.
fn encrypt_store_for_mislabeled_bob(scene: &Scene) -> String {
    let keystore_root = scene.keys_dir();
    let signer_kid = kid_of(ALICE);
    let key_ctx = setup_member_key_context_at(scene.home.path(), ALICE, Some(&signer_kid));
    let mut mislabeled_bob = load_public_key(&keystore_root, BOB, &kid_of(BOB)).unwrap();
    mislabeled_bob.protected.subject_handle = ALICE.to_string();
    let mut values = HashMap::new();
    values.insert("API_TOKEN".to_string(), "secret".to_string());
    let signing = SigningContext {
        signing_key: key_ctx.signing_key(),
        signer_kid: &signer_kid,
        signer_pub: load_public_key(&keystore_root, ALICE, &signer_kid).unwrap(),
    };
    encrypt_kv_map_with_wrap_mutation(
        &values,
        &build_verified_recipient_keys(&[mislabeled_bob]),
        &signing,
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap()
}

/// A key from the environment that cannot be loaded is key.env's must fix.
#[test]
fn test_doctor_env_key_that_cannot_be_loaded_is_a_key_issue() {
    let scene = Scene::new(&[ALICE]);

    let report = run_with_env_key_error(&scene, DoctorStrictKeyChecking::Disabled);

    let env_key = find_check(&report, CheckId::KeyEnv, Grade::MustFix);
    assert_eq!(
        env_key.issue_kind(),
        Some(&KeyIssue::EnvKeyUnloadable.into())
    );
    assert_eq!(
        env_key.reason_line().as_deref(),
        Some("invalid environment key")
    );
    assert!(has_check(&report, CheckId::DeviceStrict, Grade::Note));
}

#[test]
fn test_doctor_unreadable_strict_key_checking_is_a_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let reason = "Invalid KAPSARO_STRICT_KEY_CHECKING value 'maybe'. Expected 'yes' or 'no'.";
    let mut request = scene.build_request(
        DoctorWorkspaceSource::Cli,
        Ok(Some(ALICE.to_string())),
        DoctorCiReadiness::Inactive,
    );
    request.strict_key_checking = DoctorStrictKeyChecking::Invalid(reason.to_string());

    let report = execute_doctor(request);

    let strict = find_check(&report, CheckId::DeviceStrict, Grade::MustFix);
    assert_eq!(
        strict.issue_kind(),
        Some(&DeviceIssue::StrictKeyCheckingInvalid.into())
    );
    assert!(strict
        .reason_line()
        .is_some_and(|line| line.contains("Expected 'yes' or 'no'")));
}

/// A reader with their own key uses no environment key.
#[test]
fn test_doctor_keystore_reader_has_no_env_key_to_judge() {
    let scene = Scene::new(&[ALICE]);

    let report = scene.run(ALICE);

    assert!(has_check(&report, CheckId::KeyEnv, Grade::NotApplicable));
    assert!(has_check(&report, CheckId::DeviceStrict, Grade::Ok));
}

#[test]
fn test_doctor_reports_a_missing_keystore_as_a_key_issue() {
    let scene = Scene::new(&[ALICE]);
    fs::remove_dir_all(scene.keys_dir()).unwrap();

    let report = scene.run(ALICE);

    let keystore = find_check(&report, CheckId::KeyKeystore, Grade::MustFix);
    assert!(matches!(
        keystore.issue_kind(),
        Some(DoctorIssueKind::Key(KeyIssue::NoKeystore { .. }))
    ));
}

/// The caller names the owner, so a handle it resolved is the one every later
/// check is bound to, without the diagnosis reading the configuration itself.
#[test]
fn test_doctor_uses_the_caller_resolved_owner_for_the_keystore_checks() {
    let scene = Scene::new(&[ALICE, BOB]);

    let report = scene.run(BOB);

    let keystore = find_check(&report, CheckId::KeyKeystore, Grade::Ok);
    assert_eq!(keystore.subject, DoctorSubject::Member(BOB.to_string()));
    let member = find_check(&report, CheckId::KeyMember, Grade::Ok);
    assert_eq!(member.subject, DoctorSubject::General(kid_of(BOB)));
}

#[test]
fn test_doctor_reports_a_missing_active_private_key_as_a_key_pair_issue() {
    let scene = Scene::new(&[ALICE]);
    fs::remove_file(scene.private_key_path(ALICE)).unwrap();

    let report = scene.run(ALICE);

    let pair = find_check(&report, CheckId::KeyPair, Grade::MustFix);
    assert!(matches!(
        pair.issue_kind(),
        Some(DoctorIssueKind::Key(KeyIssue::KeyPairUnloadable { .. }))
    ));
}

/// The active public key replaced by a symlink is device.files' issue alone:
/// neither the key pair nor its expiry is read.
#[test]
fn test_doctor_reports_a_symlinked_active_public_key_as_one_device_issue() {
    let scene = Scene::new(&[ALICE]);
    let public_key = scene.public_key_path(ALICE);
    let outside = scene.home.path().join("outside-public.json");
    fs::rename(&public_key, &outside).unwrap();
    symlink(&outside, &public_key).unwrap();

    let report = scene.run(ALICE);

    let unsafe_entry = DeviceIssue::UnsafeEntry {
        path: public_key,
        reason: UnsafeEntryReason::UnexpectedType,
    };
    assert!(issue_kinds(&report).contains(&&unsafe_entry.into()));
    assert_eq!(
        blocker_ids(&report, CheckId::KeyPair),
        vec![CheckId::DeviceFiles]
    );
    assert!(is_blocked(&report, CheckId::KeyExpiry));
}

#[test]
fn test_doctor_reports_an_invalid_trust_store_as_a_device_issue() {
    let scene = Scene::new(&[ALICE]);
    fs::create_dir_all(scene.home.path().join("trust")).unwrap();
    set_mode(&scene.home.path().join("trust"), 0o700);
    fs::write(scene.trust_path(ALICE), "{invalid-json").unwrap();
    set_mode(&scene.trust_path(ALICE), 0o600);

    let report = scene.run(ALICE);

    let trust = find_check(&report, CheckId::DeviceTrustStore, Grade::MustFix);
    assert!(
        matches!(
            trust.issue_kind(),
            Some(DoctorIssueKind::Device(
                DeviceIssue::TrustStoreUnverifiable {
                    fault: TrustStoreFault::Invalid,
                    ..
                }
            ))
        ),
        "{trust:#?}"
    );
    assert_eq!(trust.message, "Local trust store cannot be verified");
}

/// An approval record whose signer's public key is gone is key.pair's issue:
/// the record is read only once the reader's key is, so it is not judged.
#[test]
fn test_doctor_reports_a_missing_trust_signer_public_key_as_a_key_pair_issue() {
    let scene = Scene::new(&[ALICE]);
    scene.save_empty_trust_store(ALICE);
    fs::remove_file(scene.public_key_path(ALICE)).unwrap();

    let report = scene.run(ALICE);

    assert!(has_check(&report, CheckId::KeyPair, Grade::MustFix));
    assert_eq!(
        blocker_ids(&report, CheckId::DeviceTrustStore),
        vec![CheckId::KeyPair]
    );
    assert_eq!(report.exit_code(), 1);
}

/// A local state root selected through a symlink is a supported setup, so
/// the trust store behind the link is verified, under the name the operator
/// selected.
#[test]
fn test_doctor_verifies_the_trust_store_through_a_symlinked_home() {
    let scene = Scene::new(&[ALICE]);
    scene.save_empty_trust_store(ALICE);
    let links = local_state_temp_dir();
    let selected_home = links.path().join("selected-home");
    symlink(scene.home.path(), &selected_home).unwrap();
    let mut request = scene.build_request(
        DoctorWorkspaceSource::Cli,
        Ok(Some(ALICE.to_string())),
        DoctorCiReadiness::Inactive,
    );
    request.local_state = LocalStateSession::open(selected_home.clone());

    let report = execute_doctor(request);

    let trust = find_check(&report, CheckId::DeviceTrustStore, Grade::Ok);
    assert_eq!(trust.message, "Local trust store is present and verified");
    assert_eq!(
        trust.subject,
        DoctorSubject::Path(format!("{}/trust/{ALICE}.json", selected_home.display()))
    );
}

/// A local state root that cannot be opened is device.home's must fix under
/// the unsafe path rule, naming the root itself; the workspace is still
/// diagnosed.
#[test]
fn test_doctor_reports_an_unopenable_local_state_root_with_the_unsafe_path_rule() {
    let scene = Scene::new(&[ALICE]);
    let base_dir = scene.home.path().join("x".repeat(300));
    let mut request = scene.build_request(
        DoctorWorkspaceSource::Cli,
        Ok(Some(ALICE.to_string())),
        DoctorCiReadiness::Inactive,
    );
    request.local_state = LocalStateSession::open(base_dir);

    let report = execute_doctor(request);

    let home = find_check(&report, CheckId::DeviceHome, Grade::MustFix);
    assert_eq!(home.rule.as_deref(), Some("E_LOCAL_STATE_PATH_UNSAFE"));
    assert!(home.reason_line().unwrap().contains(&"x".repeat(300)));
    assert!(has_check(&report, CheckId::MembersIncoming, Grade::Ok));
}

/// A keystore root other users can read is to tighten and one they can write
/// must be fixed; either way the keystore is still read.
#[test]
fn test_doctor_grades_keystore_root_permissions_by_who_can_write_it() {
    for (mode, expected) in [(0o755, Grade::ToDo), (0o777, Grade::MustFix)] {
        let scene = Scene::new(&[ALICE]);
        let keystore_root = scene.keys_dir();
        set_mode(&keystore_root, mode);

        let report = scene.run(ALICE);

        let check = (checks_of(&report, CheckId::DeviceFiles).into_iter())
            .find(|check| check.issue_kind().is_some())
            .unwrap_or_else(|| panic!("mode {mode:o}: {:#?}", report.checks()));
        assert_eq!(grade(&check.outcome), expected, "mode {mode:o}");
        assert_eq!(check.message, "Entry is reachable by other users");
        assert_eq!(check.rule.as_deref(), Some("W_LOCAL_STATE_PERMISSIONS"));
        assert!(
            (check.reason_line()).is_some_and(|reason| reason.contains(&format!("{mode:04o}"))),
            "mode {mode:o}"
        );
        assert!(
            has_check(&report, CheckId::KeyKeystore, Grade::Ok),
            "mode {mode:o}"
        );
        assert!(
            has_check(&report, CheckId::KeyPair, Grade::Ok),
            "mode {mode:o}"
        );
    }
}

/// A member key directory doctor cannot open is reported, and the workspace
/// checks after the key checks still run.
#[test]
fn test_doctor_reports_an_unreadable_member_directory_and_keeps_going() {
    if !permission_denial_can_be_staged(
        "test_doctor_reports_an_unreadable_member_directory_and_keeps_going",
    ) {
        return;
    }
    let scene = Scene::new(&[ALICE]);
    let member_dir = scene.keys_dir().join(ALICE);
    set_mode(&member_dir, 0o000);

    let report = scene.run(ALICE);

    set_mode(&member_dir, 0o700);
    assert_eq!(report.exit_code(), 1);
    for id in [
        CheckId::MembersFiles,
        CheckId::SecretsListing,
        CheckId::KeyEnv,
    ] {
        assert!(
            !checks_of(&report, id).is_empty(),
            "{id}: {:#?}",
            report.checks()
        );
    }
}

/// A safe entry in keys/ that no member is read from is to do, named in the
/// reason, whether the reader was named or found as the only member.
#[test]
fn test_doctor_names_a_keystore_entry_no_member_is_read_from() {
    for member_handle in [None, Some(ALICE.to_string())] {
        let scene = Scene::new(&[ALICE]);
        let entry = scene.keys_dir().join("unexpected");
        fs::write(&entry, "unexpected").unwrap();
        set_mode(&entry, 0o600);

        let report = scene.run_with(Ok(member_handle.clone()), DoctorCiReadiness::Inactive);

        let ignored = find_check(&report, CheckId::KeyKeystore, Grade::ToDo);
        assert_eq!(
            ignored.message,
            "Keystore holds entries no member is read from"
        );
        assert!(ignored.rule.is_none());
        assert_eq!(
            ignored.reason,
            Some(DoctorReason::Names(vec!["unexpected".to_string()]))
        );
        let owner = find_check(&report, CheckId::KeyKeystore, Grade::Ok);
        assert_eq!(owner.subject, DoctorSubject::Member(ALICE.to_string()));
        assert_eq!(
            report.exit_code(),
            0,
            "{member_handle:?}: {:#?}",
            report.issues()
        );
    }
}

/// keys/ names its stray entries whether or not it names the reader: with
/// several members and no handle given, and with no member at all, the
/// entry is reported beside the issue about the reader.
#[test]
fn test_doctor_names_a_keystore_entry_no_member_is_read_from_without_a_reader() {
    let several = Scene::new(&[ALICE, BOB]);
    let empty = Scene::new(&[ALICE]);
    fs::remove_dir_all(empty.keys_dir().join(ALICE)).unwrap();
    for (scene, reader_issue) in [
        (&several, KeyIssue::OwnerUnresolvable),
        (
            &empty,
            KeyIssue::EmptyKeystore {
                path: format_path_relative_to_cwd(&empty.keys_dir()),
            },
        ),
    ] {
        let entry = scene.keys_dir().join("unexpected");
        fs::write(&entry, "unexpected").unwrap();
        set_mode(&entry, 0o600);

        let report = scene.run_with(Ok(None), DoctorCiReadiness::Inactive);

        let ignored = find_check(&report, CheckId::KeyKeystore, Grade::ToDo);
        assert_eq!(
            ignored.reason,
            Some(DoctorReason::Names(vec!["unexpected".to_string()]))
        );
        assert!(
            issue_kinds(&report).contains(&&reader_issue.clone().into()),
            "{reader_issue:?}: {:#?}",
            report.issues()
        );
    }
}

/// An entry inside the reader's key directory that is not a key leaves the
/// active key as it is.
#[test]
fn test_doctor_accepts_an_unrelated_entry_in_the_member_directory() {
    let scene = Scene::new(&[ALICE]);
    fs::create_dir(scene.keys_dir().join(ALICE).join(".tmp-stale")).unwrap();

    let report = scene.run(ALICE);

    let member = find_check(&report, CheckId::KeyMember, Grade::Ok);
    assert!(member.reason.is_none());
    assert!(member.rule.is_none());
    assert_eq!(report.exit_code(), 0, "{:#?}", report.issues());
}

/// A staging file left in trust/ is not the reader's approval record, so the
/// record is still missing, which approves nobody yet.
#[test]
fn test_doctor_ignores_an_unrelated_trust_file_when_the_store_is_missing() {
    let scene = Scene::new(&[ALICE]);
    let trust_dir = scene.home.path().join("trust");
    fs::create_dir_all(&trust_dir).unwrap();
    set_mode(&trust_dir, 0o700);
    let staging = trust_dir.join(format!(".{ALICE}.json.tmp.stale"));
    fs::write(&staging, "staging").unwrap();
    set_mode(&staging, 0o600);

    let report = scene.run(ALICE);

    let trust = find_check(&report, CheckId::DeviceTrustStore, Grade::Ok);
    assert_eq!(
        trust.message,
        "No local trust store yet, so no member is approved"
    );
    assert!(trust.rule.is_none());
}

#[test]
fn test_doctor_reports_an_unapproved_active_member_as_to_do() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.save_empty_trust_store(ALICE);

    let report = scene.run(ALICE);

    let approval = find_check(&report, CheckId::MembersApproval, Grade::ToDo);
    assert!(matches!(
        approval.issue_kind(),
        Some(DoctorIssueKind::Members(MemberIssue::NotApproved { .. }))
    ));
}

/// A member file filed under a name its handle does not match does not
/// verify; that is members.files' issue, and the checks over the whole member
/// set wait for it.
#[test]
fn test_doctor_reports_an_incoming_member_file_under_another_name_once() {
    let scene = Scene::new(&[ALICE]);
    let incoming = scene.workspace.join("members/incoming/duplicate.json");
    fs::copy(scene.member_file(ALICE), &incoming).unwrap();

    let report = scene.run(ALICE);

    let files = find_check(&report, CheckId::MembersFiles, Grade::MustFix);
    assert!(
        matches!(
            files.issue_kind(),
            Some(DoctorIssueKind::Members(MemberIssue::IncomingMemberFileInvalid { member, .. }))
                if member == "duplicate"
        ),
        "{files:#?}"
    );
    assert_eq!(
        blocker_ids(&report, CheckId::MembersUnique),
        vec![CheckId::MembersFiles]
    );
    assert!(is_blocked(&report, CheckId::MembersIncoming));
}

#[test]
fn test_doctor_reports_an_unreadable_store_as_damaged() {
    let scene = Scene::new(&[ALICE]);
    fs::write(scene.store_path("bad"), "not an encrypted artifact").unwrap();

    let report = scene.run(ALICE);

    let integrity = find_check(&report, CheckId::StoreIntegrity, Grade::MustFix);
    assert!(matches!(
        integrity.issue_kind(),
        Some(DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. }))
    ));
}

/// A store an active member is missing from verifies and names an active
/// signer; only its recipients are to do.
#[test]
fn test_doctor_reports_recipients_that_differ_from_the_active_members() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(ALICE);

    assert!(has_check(&report, CheckId::StoreIntegrity, Grade::Ok));
    assert!(has_check(&report, CheckId::StoreSigner, Grade::Ok));
    let recipients = find_check(&report, CheckId::StoreRecipients, Grade::ToDo);
    assert!(matches!(
        recipients.issue_kind(),
        Some(DoctorIssueKind::Secrets(
            SecretIssue::MissingRecipients { .. }
        ))
    ));
}

/// A member removed from members/active who is still a recipient can read the
/// store, so the recipients must be fixed even though every active member can
/// read it.
#[test]
fn test_doctor_fails_when_a_removed_member_is_still_a_recipient() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    scene.remove_member(BOB);

    let report = scene.run(ALICE);

    let recipients = checks_of(&report, CheckId::StoreRecipients);
    let [stale] = recipients.as_slice() else {
        panic!("{recipients:#?}");
    };
    assert!(matches!(
        stale.issue_kind(),
        Some(DoctorIssueKind::Secrets(
            SecretIssue::StaleRecipients { .. }
        ))
    ));
    assert_eq!(grade(&stale.outcome), Grade::MustFix);
    assert!(
        (stale.reason_line()).is_some_and(|reason| reason.contains(BOB)),
        "{stale:#?}"
    );
    assert_eq!(report.exit_code(), 1);
}

/// A store whose signature does not verify is one must fix of
/// store.integrity; nothing else about the store is reported.
#[test]
fn test_doctor_reports_a_tampered_store_signature_as_damaged() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);
    let content = fs::read_to_string(scene.store_path("default")).unwrap();
    let tampered = content.replacen("API_TOKEN", "API_TOKFN", 1);
    fs::write(scene.store_path("default"), tampered).unwrap();

    let report = scene.run(ALICE);

    assert_single_issue(&report, Severity::MustFix, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. })
        )
    });
}

#[test]
fn test_doctor_reports_a_recipient_handle_conflict() {
    let scene = Scene::new(&[ALICE, BOB]);
    let content = encrypt_store_for_mislabeled_bob(&scene);
    fs::write(scene.store_path("default"), content).unwrap();

    let report = scene.run(ALICE);

    let recipients = find_check(&report, CheckId::StoreRecipients, Grade::MustFix);
    assert!(matches!(
        recipients.issue_kind(),
        Some(DoctorIssueKind::Secrets(
            SecretIssue::RecipientHandleConflict { .. }
        ))
    ));
}

/// A keystore holding several members does not name the reader without a
/// handle, so the checks that need the reader do not run.
#[test]
fn test_doctor_without_a_member_handle_cannot_name_one_of_several_members() {
    let scene = Scene::new(&[ALICE, BOB]);

    let report = scene.run_with(Ok(None), DoctorCiReadiness::Inactive);

    let keystore = find_check(&report, CheckId::KeyKeystore, Grade::MustFix);
    assert_eq!(
        keystore.issue_kind(),
        Some(&KeyIssue::OwnerUnresolvable.into())
    );
    assert_eq!(
        blocker_ids(&report, CheckId::KeyMember),
        vec![CheckId::KeyKeystore]
    );
    assert_eq!(
        find_check(&report, CheckId::KeyMember, Grade::NotChecked).message,
        "Active key not checked: a check it depends on found a problem first"
    );
    assert!(is_blocked(&report, CheckId::DeviceTrustStore));
}

/// Without a key in the environment there is nothing for key.env to load, and
/// its line says which check was skipped.
#[test]
fn test_doctor_without_an_env_key_skips_the_environment_key() {
    let scene = Scene::new(&[ALICE]);

    let report = scene.run(ALICE);

    assert_eq!(
        find_check(&report, CheckId::KeyEnv, Grade::NotApplicable).message,
        "Environment key skipped because KAPSARO_PRIVATE_KEY is not set"
    );
}

/// A key from the environment replaces the keystore, so a local state root
/// that does not exist is left uncreated and the keystore is not used.
#[test]
fn test_doctor_env_key_leaves_a_missing_home_uncreated() {
    let scene = Scene::new(&[ALICE]);
    let temp = local_state_temp_dir();
    let missing_home = temp.path().join("missing-home");
    let ci = DoctorCiReadiness::active(Err("invalid test key".to_string()));
    let mut request = scene.build_request(DoctorWorkspaceSource::Cli, Ok(None), ci);
    request.local_state = LocalStateSession::open(missing_home.clone());

    let report = execute_doctor(request);

    assert!(!missing_home.exists());
    for id in [CheckId::KeyKeystore, CheckId::KeyMember, CheckId::KeyPair] {
        assert!(has_check(&report, id, Grade::NotApplicable), "{id}");
    }
}

/// A key from the environment names its own member, so the keystore is not
/// searched for one, and the approval record waits for that key to load.
#[test]
fn test_doctor_env_key_skips_the_keystore_owner_fallback() {
    let scene = Scene::new(&[ALICE]);

    let report = run_with_env_key_error(&scene, DoctorStrictKeyChecking::Enabled);

    for (id, message) in [
        (
            CheckId::KeyKeystore,
            "Keystore skipped because KAPSARO_PRIVATE_KEY is set",
        ),
        (
            CheckId::KeyMember,
            "Active key skipped because KAPSARO_PRIVATE_KEY is set",
        ),
        (
            CheckId::KeyPair,
            "Key pair skipped because KAPSARO_PRIVATE_KEY is set",
        ),
    ] {
        assert_eq!(
            find_check(&report, id, Grade::NotApplicable).message,
            message
        );
    }
    assert_eq!(
        blocker_ids(&report, CheckId::DeviceTrustStore),
        vec![CheckId::KeyEnv]
    );
}

/// An entry name is chosen by whoever can write the keystore directory, so one
/// of them may hold the separator the reported line is read with. The names
/// stay apart in the check, and a consumer reads each one whole.
#[test]
fn test_doctor_keeps_ignored_keystore_entry_names_apart() {
    let scene = Scene::new(&[ALICE]);
    for name in ["first, second", "third"] {
        let entry = scene.keys_dir().join(name);
        fs::write(&entry, b"").unwrap();
        set_mode(&entry, 0o600);
    }

    let report = scene.run(ALICE);

    let check = find_check(&report, CheckId::KeyKeystore, Grade::ToDo);
    let Some(DoctorReason::Names(names)) = check.reason.as_ref() else {
        panic!("ignored entry names must stay apart: {check:#?}");
    };
    let mut names = names.clone();
    names.sort();
    assert_eq!(
        names,
        vec!["first, second".to_string(), "third".to_string()]
    );
}

/// Normal readers ignore staging names, so doctor reports the residue and
/// offers its removal.
#[test]
fn test_doctor_reports_an_entry_an_unfinished_write_staged() {
    let scene = Scene::new(&[ALICE]);
    let staged = scene
        .keys_dir()
        .join(ALICE)
        .join(".tmp-3f2504e0-4f89-41d3-9a0c-0305e82c3301");
    fs::create_dir(&staged).unwrap();

    let report = scene.run(ALICE);

    let residue = find_check(&report, CheckId::DeviceResidue, Grade::ToDo);
    assert_eq!(
        residue.issue_kind(),
        Some(&DeviceIssue::WriteResidue { path: staged }.into())
    );
    assert!(residue
        .reason_line()
        .is_some_and(|reason| reason.contains("rm -r")));
}

/// A symlink standing as the named reader's key directory is device.files'
/// issue; the reader's key is not looked for behind it.
#[test]
fn test_doctor_reports_a_symlink_standing_in_for_the_named_owners_key_directory() {
    let scene = Scene::new(&[ALICE]);
    let member_dir = scene.keys_dir().join(ALICE);
    let moved = scene.home.path().join("moved-keys");
    fs::rename(&member_dir, &moved).unwrap();
    symlink(&moved, &member_dir).unwrap();

    let report = scene.run(ALICE);

    let unsafe_entry = DeviceIssue::UnsafeEntry {
        path: member_dir,
        reason: UnsafeEntryReason::UnexpectedType,
    };
    assert!(issue_kinds(&report).contains(&&unsafe_entry.into()));
    assert_eq!(
        blocker_ids(&report, CheckId::KeyMember),
        vec![CheckId::DeviceFiles]
    );
}

/// One member document that will not parse does not take the report with it:
/// the keystore and the approval record are still judged, and the member file
/// is members.files' issue.
#[test]
fn test_doctor_keeps_its_report_when_an_active_member_document_is_invalid() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.save_empty_trust_store(ALICE);
    fs::write(scene.member_file(BOB), "not a document").unwrap();

    let report = scene.run(ALICE);

    assert!(has_check(&report, CheckId::KeyKeystore, Grade::Ok));
    assert!(has_check(&report, CheckId::DeviceTrustStore, Grade::Ok));
    let files = find_check(&report, CheckId::MembersFiles, Grade::MustFix);
    assert!(matches!(
        files.issue_kind(),
        Some(DoctorIssueKind::Members(MemberIssue::ActiveMemberFileInvalid { member, .. }))
            if member == BOB
    ));
}
