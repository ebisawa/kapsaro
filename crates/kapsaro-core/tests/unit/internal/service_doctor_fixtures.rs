// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Shared doctor test scenes: one home holding every member's key and one
//! workspace listing them, run as a chosen reader, with helpers that put the
//! local state and the workspace into the states the doctor tests diagnose.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::api::key::KeyContext;
use crate::api::trust::{ApprovalConflictHandling, LocalTrustStore, TrustApproval};
use crate::crypto::kem::{X25519_ENC_SIZE, XWING_ENC_SIZE};
use crate::feature::context::crypto::SigningContext;
use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
use crate::feature::trust::judgment::TrustIdentity;
use crate::feature::trust::signature::sign_trust_store;
use crate::format::codec::base64_public::encode_base64url_nopad;
use crate::format::token::TokenCodec;
use crate::format::wrap::WrapAlg;
use crate::io::keystore::paths::{
    get_private_key_file_path_from_root, get_public_key_file_path_from_root,
};
use crate::io::ssh::protocol::build_sha256_fingerprint;
use crate::model::identity::{Kid, MemberHandle};
use crate::model::kv_enc::header::KvWrap;
use crate::model::public_key::PublicKey;
use crate::model::trust_store::TrustStoreProtected;
use crate::model::wire::format::LOCAL_TRUST_V1;
use crate::service::artifact::list_workspace_encrypted_artifacts_at;
use crate::service::config::LocalStateSession;
use crate::service::doctor::action::{DoctorAction, DoctorFingerprint};
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::ci::{DoctorCiReadiness, DoctorStrictKeyChecking};
use crate::service::doctor::finding::{DoctorIssueKind, DoctorMemberKey, Severity};
use crate::service::doctor::issues::DoctorIssue;
use crate::service::doctor::keyring::ReaderKeyring;
use crate::service::doctor::secrets::check_store_integrity;
use crate::service::doctor::store::StoreReading;
use crate::service::doctor::types::{CheckOutcome, DoctorCheck, DoctorCheckLog, DoctorReport};
use crate::service::doctor::{
    execute_doctor_command, DoctorRequest, DoctorSelection, DoctorWorkspaceResolution,
    DoctorWorkspaceSource,
};
use crate::service::key::EnvironmentKeyIdentity;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::test_support::storage::keystore::active::{load_active_kid, set_active_kid};
use crate::test_support::storage::keystore::storage::load_public_key;
use crate::test_support::storage::trust::store::save_trust_store;
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::{
    add_member_to_keystore, load_fixture_public_key, restrict_local_state_file,
    setup_member_key_context, setup_member_key_context_at, setup_test_workspace_from_fixtures,
    ALICE_MEMBER_HANDLE,
};
use tempfile::TempDir;

/// One home holding every member's key and one workspace listing them.
///
/// The fixture builds the workspace inside the home; it is moved out so the
/// local state holds only what kapsaro writes there.
pub(crate) struct Scene {
    pub(crate) home: TempDir,
    _checkout: TempDir,
    pub(crate) workspace: PathBuf,
}

impl Scene {
    pub(crate) fn new(members: &[&str]) -> Self {
        let (home, fixture_workspace) = setup_test_workspace_from_fixtures(members);
        let checkout = TempDir::new().unwrap();
        let workspace = checkout.path().join("workspace");
        fs::rename(fixture_workspace, &workspace).unwrap();
        restrict_local_state_file(&home.path().join(".ssh/test_ed25519.pub"));
        for member in members {
            set_active_kid(member, &kid_of(member), &home.path().join("keys")).unwrap();
        }
        Self {
            home,
            _checkout: checkout,
            workspace,
        }
    }

    /// Keep the workspace the way kapsaro keeps a global one: owner-only
    /// modes, and none of the fixture's own keystore copy.
    pub(crate) fn restrict_workspace(&self) {
        fs::remove_dir_all(self.workspace.join("keystore")).unwrap();
        restrict_tree(&self.workspace);
    }

    pub(crate) fn move_to_incoming(&self, member: &str) {
        let name = format!("{member}.json");
        fs::rename(
            self.workspace.join("members/active").join(&name),
            self.workspace.join("members/incoming").join(&name),
        )
        .unwrap();
    }

    /// Give `member` a new key, active in the keystore and in members/active,
    /// and return the kid of the key it replaces, which the keystore keeps.
    pub(crate) fn rotate_key(&self, member: &str) -> String {
        let keystore_root = self.home.path().join("keys");
        let former = load_active_kid(member, &keystore_root).unwrap().unwrap();
        let kid = add_member_to_keystore(self.home.path(), member);
        set_active_kid(member, &kid, &keystore_root).unwrap();
        let public_key = load_public_key(&keystore_root, member, &kid).unwrap();
        fs::write(
            self.member_file(member),
            serde_json::to_vec(&public_key).unwrap(),
        )
        .unwrap();
        former
    }

    /// Add a key to `member`'s keystore without activating it, and return its kid.
    pub(crate) fn add_key(&self, member: &str) -> String {
        add_member_to_keystore(self.home.path(), member)
    }

    /// Make members/active list `member` under the key `kid` of their keystore.
    pub(crate) fn list_key(&self, member: &str, kid: &str) {
        let public_key = load_public_key(&self.keys_dir(), member, kid).unwrap();
        fs::write(
            self.member_file(member),
            serde_json::to_vec(&public_key).unwrap(),
        )
        .unwrap();
    }

    /// Drop the key `kid` from `member`'s keystore, as if it lived on another device.
    pub(crate) fn forget_key(&self, member: &str, kid: &str) {
        let handle = MemberHandle::try_from(member).unwrap();
        let kid = Kid::from_canonical(kid.to_string()).unwrap();
        let file = get_private_key_file_path_from_root(&self.keys_dir(), &handle, &kid);
        fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    /// Make the key `kid` the one active in `member`'s keystore.
    pub(crate) fn activate_key(&self, member: &str, kid: &str) {
        set_active_kid(member, kid, &self.keys_dir()).unwrap();
    }

    /// Break the public key file of `member`'s key `kid` in their keystore,
    /// which a read of the keystore cannot load any more.
    pub(crate) fn break_public_key(&self, member: &str, kid: &str) {
        let handle = MemberHandle::try_from(member).unwrap();
        let kid = Kid::from_canonical(kid.to_string()).unwrap();
        let file = get_public_key_file_path_from_root(&self.keys_dir(), &handle, &kid);
        fs::write(file, "not a public key").unwrap();
    }

    /// The public key `member` reads with: the one active in the keystore.
    pub(crate) fn load_active_public_key(&self, member: &str) -> PublicKey {
        let keystore_root = self.home.path().join("keys");
        let kid = load_active_kid(member, &keystore_root).unwrap().unwrap();
        load_public_key(&keystore_root, member, &kid).unwrap()
    }

    pub(crate) fn remove_member(&self, member: &str) {
        fs::remove_file(self.member_file(member)).unwrap();
    }

    pub(crate) fn member_file(&self, member: &str) -> PathBuf {
        self.workspace.join(format!("members/active/{member}.json"))
    }

    /// Record in `owner`'s local trust store that `owner` approved `member`'s key.
    pub(crate) fn approve(&self, owner: &str, member: &str) {
        self.record_known_key(owner, member, &kid_of(member));
    }

    /// Record in `owner`'s local trust store that `kid` is `member`'s key,
    /// whoever members/active says holds it.
    pub(crate) fn record_known_key(&self, owner: &str, member: &str, kid: &str) {
        let owner_kid = kid_of(owner);
        let key_ctx = setup_member_key_context_at(self.home.path(), owner, Some(&owner_kid));
        let store = LocalTrustStore::open(self.home.path(), MemberHandle::try_from(owner).unwrap());
        store
            .unwrap()
            .apply_approvals_with_conflict_handling(
                vec![TrustApproval::known_key_for_test(member, kid)],
                &KeyContext::from_inner(key_ctx),
                ApprovalConflictHandling::merge(),
            )
            .unwrap();
    }

    /// Sign an approval record for `owner` that approves nobody yet.
    pub(crate) fn save_empty_trust_store(&self, owner: &str) {
        let key_ctx = setup_member_key_context(&self.home, owner, Some(&kid_of(owner)));
        let protected = TrustStoreProtected {
            format: LOCAL_TRUST_V1.to_string(),
            owner_handle: owner.to_string(),
            created_at: "2026-05-10T00:00:00Z".to_string(),
            updated_at: "2026-05-10T00:00:00Z".to_string(),
            known_keys: Vec::new(),
            recipient_sets: Vec::new(),
        };
        let document = sign_trust_store(&protected, key_ctx.signing_key(), key_ctx.kid()).unwrap();
        save_trust_store(&self.trust_path(owner), &document).unwrap();
    }

    /// Write a store `signer` signs with the key `kid` names rather than their
    /// active key, for the recipients' active keys.
    pub(crate) fn write_store_signed_with(
        &self,
        name: &str,
        signer: (&str, &str),
        recipients: &[&str],
    ) {
        let content = encrypt_store_signed_with(self.home.path(), signer, recipients, |_| ());
        fs::write(self.store_path(name), content).unwrap();
    }

    pub(crate) fn write_store(&self, name: &str, signer: &str, recipients: &[&str]) {
        self.write_store_with(name, (signer, recipients), |_| ());
    }

    /// Write a store `signer` signs for `recipients` after `mutate` changed
    /// its wrap items, so the signature covers the change.
    pub(crate) fn write_store_with(
        &self,
        name: &str,
        (signer, recipients): (&str, &[&str]),
        mutate: impl FnOnce(&mut KvWrap),
    ) {
        let content = encrypt_store(self.home.path(), (signer, recipients), mutate);
        fs::write(self.store_path(name), content).unwrap();
    }

    /// Read and verify the store `name` as store.integrity reads it.
    pub(in crate::service::doctor) fn load_store(&self, name: &str) -> StoreReading {
        let workspace = WorkspaceAccess::open(&self.workspace, WorkspaceKind::Regular).unwrap();
        let listing = list_workspace_encrypted_artifacts_at(workspace.directory()).unwrap();
        let file = format!("{name}.kvenc");
        let artifact = (listing.artifacts.iter())
            .find(|artifact| artifact.name() == file)
            .unwrap();
        check_store_integrity(&mut DoctorCheckLog::new(), artifact).unwrap()
    }

    pub(crate) fn store_path(&self, name: &str) -> PathBuf {
        self.workspace.join("secrets").join(format!("{name}.kvenc"))
    }

    pub(crate) fn keys_dir(&self) -> PathBuf {
        self.home.path().join("keys")
    }

    pub(crate) fn private_key_path(&self, member: &str) -> PathBuf {
        let kid = Kid::from_canonical(kid_of(member)).unwrap();
        let handle = MemberHandle::try_from(member).unwrap();
        get_private_key_file_path_from_root(&self.keys_dir(), &handle, &kid)
    }

    pub(crate) fn public_key_path(&self, member: &str) -> PathBuf {
        let kid = Kid::from_canonical(kid_of(member)).unwrap();
        let handle = MemberHandle::try_from(member).unwrap();
        get_public_key_file_path_from_root(&self.keys_dir(), &handle, &kid)
    }

    pub(crate) fn trust_path(&self, owner: &str) -> PathBuf {
        self.home.path().join("trust").join(format!("{owner}.json"))
    }

    pub(crate) fn config_path(&self) -> PathBuf {
        self.home.path().join("config.toml")
    }

    pub(crate) fn run(&self, reader: &str) -> DoctorReport {
        self.run_with(Ok(Some(reader.to_string())), DoctorCiReadiness::Inactive)
    }

    /// Run as `reader` with the scene's workspace selected as the global one.
    pub(crate) fn run_global(&self, reader: &str) -> DoctorReport {
        let member_handle = Ok(Some(reader.to_string()));
        let ci = DoctorCiReadiness::Inactive;
        let mut request = self.build_request(DoctorWorkspaceSource::Global, member_handle, ci);
        request.workspaces = vec![self.open_global(&self.workspace)];
        execute_doctor(request)
    }

    /// Run as `reader` over the scene's workspace and a copy of it standing as
    /// the global workspace at `global`.
    pub(crate) fn run_with_global_copy(&self, reader: &str, global: &Path) -> DoctorReport {
        self.copy_workspace_as_global(global);
        let member_handle = Ok(Some(reader.to_string()));
        let ci = DoctorCiReadiness::Inactive;
        let mut request = self.build_request(DoctorWorkspaceSource::AutoDetect, member_handle, ci);
        request.workspaces.push(self.open_global(global));
        execute_doctor(request)
    }

    /// Copy the workspace to `global`, kept as kapsaro keeps a global one.
    pub(crate) fn copy_workspace_as_global(&self, global: &Path) {
        copy_dir(&self.workspace, global);
        fs::remove_dir_all(global.join("keystore")).unwrap();
        restrict_tree(global);
    }

    /// Copy the local state to `home`, kept owner-only as kapsaro keeps it.
    pub(crate) fn copy_home_to(&self, home: &Path) {
        copy_dir(self.home.path(), home);
        restrict_tree(home);
    }

    pub(crate) fn open_global(&self, path: &Path) -> DoctorWorkspaceResolution {
        DoctorWorkspaceResolution::Selection {
            access: WorkspaceAccess::open(path, WorkspaceKind::Global).unwrap(),
            source: DoctorWorkspaceSource::Global,
        }
    }

    pub(crate) fn run_with_env_key(&self, member: &str, strict: bool) -> DoctorReport {
        execute_doctor(self.build_env_key_request(member, strict))
    }

    /// The request of a runner reading with `member`'s active key from the
    /// environment.
    pub(crate) fn build_env_key_request(&self, member: &str, strict: bool) -> DoctorRequest {
        let identity = identify_env_key(&self.load_active_public_key(member));
        let ci = DoctorCiReadiness::active(Ok(identity));
        let mut request = self.build_request(DoctorWorkspaceSource::AutoDetect, Ok(None), ci);
        request.strict_key_checking = strict_key_checking(strict);
        request
    }

    /// The request of `member` reading with their own key.
    pub(crate) fn build_keystore_request(&self, member: &str, strict: bool) -> DoctorRequest {
        let member_handle = Ok(Some(member.to_string()));
        let ci = DoctorCiReadiness::Inactive;
        let mut request = self.build_request(DoctorWorkspaceSource::AutoDetect, member_handle, ci);
        request.strict_key_checking = strict_key_checking(strict);
        request
    }

    pub(crate) fn run_with(
        &self,
        member_handle: crate::Result<Option<String>>,
        ci: DoctorCiReadiness,
    ) -> DoctorReport {
        let request = self.build_request(DoctorWorkspaceSource::AutoDetect, member_handle, ci);
        execute_doctor(request)
    }

    /// Run as `reader` with `selection` named on the command line.
    pub(crate) fn run_selected(&self, reader: &str, selection: DoctorSelection) -> DoctorReport {
        let member_handle = Ok(Some(reader.to_string()));
        let ci = DoctorCiReadiness::Inactive;
        let mut request = self.build_request(DoctorWorkspaceSource::Cli, member_handle, ci);
        request.selection = selection;
        execute_doctor(request)
    }

    /// This scene's home, `reader` and its workspace, all named on the command line.
    pub(crate) fn selection(&self, reader: &str) -> DoctorSelection {
        DoctorSelection {
            home: Some(self.home.path().to_path_buf()),
            member_handle: Some(reader.to_string()),
            workspace: Some(self.workspace.clone()),
        }
    }

    /// The options a command repeats from [`Self::selection`].
    pub(crate) fn selected_options(&self, reader: &str) -> Vec<String> {
        let home = self.home.path().to_str().unwrap();
        let workspace = self.workspace.to_str().unwrap();
        argv(&["--home", home, "-m", reader, "-w", workspace])
    }

    pub(crate) fn build_request(
        &self,
        source: DoctorWorkspaceSource,
        member_handle: crate::Result<Option<String>>,
        ci: DoctorCiReadiness,
    ) -> DoctorRequest {
        DoctorRequest {
            workspaces: vec![DoctorWorkspaceResolution::Selection {
                access: WorkspaceAccess::open(&self.workspace, WorkspaceKind::Regular).unwrap(),
                source,
            }],
            local_state: LocalStateSession::open(self.home.path().to_path_buf()),
            member_handle,
            ci,
            strict_key_checking: DoctorStrictKeyChecking::Enabled,
            selection: DoctorSelection::default(),
            workspace_creatable: false,
            current_dir: None,
        }
    }
}

fn strict_key_checking(strict: bool) -> DoctorStrictKeyChecking {
    match strict {
        true => DoctorStrictKeyChecking::Enabled,
        false => DoctorStrictKeyChecking::Disabled,
    }
}

fn restrict_tree(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            restrict_tree(&entry.path());
        } else {
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

pub(crate) fn kid_of(member: &str) -> String {
    load_fixture_public_key(member).protected.kid
}

pub(crate) fn member_key(member: &str) -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: member.to_string(),
        kid: kid_of(member),
    }
}

pub(crate) fn fingerprint_of(member: &str) -> DoctorFingerprint {
    let document = load_fixture_public_key(member);
    DoctorFingerprint {
        member_handle: member.to_string(),
        fingerprint: build_sha256_fingerprint(&document.protected.attestation.pub_).unwrap(),
    }
}

/// The keys of a reader holding only `member`'s fixture key.
pub(in crate::service::doctor) fn reader_keyring(member: &str) -> ReaderKeyring {
    ReaderKeyring::from_environment(&env_identity(member)).unwrap()
}

pub(crate) fn env_identity(member: &str) -> EnvironmentKeyIdentity {
    identify_env_key(&load_fixture_public_key(member))
}

/// The identity an environment key holding `document`'s key loads as.
fn identify_env_key(document: &PublicKey) -> EnvironmentKeyIdentity {
    let identity = TrustIdentity::from_public_key(document).unwrap();
    EnvironmentKeyIdentity {
        member_handle: document.protected.subject_handle.clone(),
        kid: document.protected.kid.clone(),
        expires_at: document.protected.expires_at.clone(),
        signing_public_key: identity.sig_public_key().clone(),
    }
}

/// A store `signer` signs for `recipients`, each with the key active in the
/// keystore, which is the fixture key unless a test rotated it, after
/// `mutate` changed its wrap items.
pub(crate) fn encrypt_store(
    home: &Path,
    (signer, recipients): (&str, &[&str]),
    mutate: impl FnOnce(&mut KvWrap),
) -> String {
    let signer_kid = load_active_kid(signer, &home.join("keys"))
        .unwrap()
        .unwrap();
    encrypt_store_signed_with(home, (signer, &signer_kid), recipients, mutate)
}

/// A store `signer` signs with the key `signer_kid` names, for each
/// recipient's active key, after `mutate` changed its wrap items.
fn encrypt_store_signed_with(
    home: &Path,
    (signer, signer_kid): (&str, &str),
    recipients: &[&str],
    mutate: impl FnOnce(&mut KvWrap),
) -> String {
    let keystore_root = home.join("keys");
    let active = |member: &str| load_active_kid(member, &keystore_root).unwrap().unwrap();
    let key_ctx = setup_member_key_context_at(home, signer, Some(signer_kid));
    let recipients = recipients
        .iter()
        .map(|member| load_public_key(&keystore_root, member, &active(member)).unwrap())
        .collect::<Vec<_>>();
    let mut values = HashMap::new();
    values.insert("API_TOKEN".to_string(), "secret".to_string());
    let signing = SigningContext {
        signing_key: key_ctx.signing_key(),
        signer_kid,
        signer_pub: load_public_key(&keystore_root, signer, signer_kid).unwrap(),
    };
    encrypt_kv_map_with_wrap_mutation(
        &values,
        &build_verified_recipient_keys(&recipients),
        &signing,
        TokenCodec::JsonJcs,
        false,
        |wrap| {
            mutate(wrap);
            Ok(())
        },
    )
    .unwrap()
}

/// Relabel the wrap addressed to `kid` with the suite of the other key kind,
/// with an encapsulation of that suite's length, so the store still parses
/// and its signature still covers the wrap.
pub(crate) fn relabel_wrap_suite(wrap: &mut KvWrap, kid: &str) {
    let item = (wrap.wrap.iter_mut()).find(|item| item.kid == kid).unwrap();
    let other = match WrapAlg::parse(&item.alg).unwrap() {
        WrapAlg::XWing => WrapAlg::X25519,
        WrapAlg::X25519 => WrapAlg::XWing,
    };
    let size = match other {
        WrapAlg::X25519 => X25519_ENC_SIZE,
        WrapAlg::XWing => XWING_ENC_SIZE,
    };
    item.alg = other.as_str().to_string();
    item.enc = encode_base64url_nopad(&vec![7; size]);
}

/// Name `handle` on the wrap addressed to `kid`, which still opens with the
/// key of that kid.
pub(crate) fn relabel_wrap_handle(wrap: &mut KvWrap, kid: &str, handle: &str) {
    let item = (wrap.wrap.iter_mut()).find(|item| item.kid == kid).unwrap();
    item.recipient_handle = handle.to_string();
}

/// A workspace where a store encrypted for bob's second key, which
/// members/active lists for bob, is read by bob with his first key. `broken`
/// breaks the public key file of the second key in bob's keystore.
pub(crate) fn scene_with_listed_second_key(member: &str, broken: bool) -> (Scene, String) {
    let scene = Scene::new(&[ALICE_MEMBER_HANDLE, member]);
    scene.approve(member, ALICE_MEMBER_HANDLE);
    let first = kid_of(member);
    let second = scene.add_key(member);
    scene.activate_key(member, &second);
    scene.write_store(
        "default",
        ALICE_MEMBER_HANDLE,
        &[ALICE_MEMBER_HANDLE, member],
    );
    scene.activate_key(member, &first);
    scene.list_key(member, &second);
    if broken {
        scene.break_public_key(member, &second);
    }
    (scene, second)
}

/// A workspace where bob signs a store with a second key that members/active
/// lists for him, and bob's keystore holds it with a public key file `broken`
/// or not. Bob reads with his first key.
pub(crate) fn scene_with_listed_signer_key(member: &str, broken: bool) -> (Scene, String) {
    let scene = Scene::new(&[ALICE_MEMBER_HANDLE, member]);
    scene.approve(member, ALICE_MEMBER_HANDLE);
    let second = scene.add_key(member);
    scene.list_key(member, &second);
    let recipients = [ALICE_MEMBER_HANDLE, member];
    scene.write_store_signed_with("default", (member, &second), &recipients);
    if broken {
        scene.break_public_key(member, &second);
    }
    (scene, second)
}

/// A workspace where a store is signed by a former key of bob's that
/// members/active no longer lists, and bob's keystore holds it with a public
/// key file `broken` or not. Nobody is approved, as the approval record is
/// signed with the key that is broken.
pub(crate) fn scene_with_former_signer(member: &str, broken: bool) -> (Scene, String) {
    let scene = Scene::new(&[ALICE_MEMBER_HANDLE, member]);
    let former = scene.rotate_key(member);
    let recipients = [ALICE_MEMBER_HANDLE, member];
    scene.write_store_signed_with("default", (member, &former), &recipients);
    if broken {
        scene.break_public_key(member, &former);
    }
    (scene, former)
}

pub(crate) fn run(argv: &[&str]) -> DoctorAction {
    DoctorAction::Run {
        argv: argv.iter().map(ToString::to_string).collect(),
    }
}

pub(crate) fn ask(member: &str, argv: &[&str]) -> DoctorAction {
    DoctorAction::Ask {
        member: member.to_string(),
        argv: argv.iter().map(ToString::to_string).collect(),
    }
}

pub(crate) fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(ToString::to_string).collect()
}

/// Run doctor over `request`, and check that every check the report skipped
/// names a prerequisite issue.
pub(crate) fn execute_doctor(request: DoctorRequest) -> DoctorReport {
    let report = execute_doctor_command(request).unwrap();
    assert_prerequisites_honored(&report);
    report
}

/// The one issue a report holds, checked for its severity and kind, after
/// checking that every check the report skipped names a prerequisite issue.
pub(crate) fn assert_single_issue(
    report: &DoctorReport,
    severity: Severity,
    matches: impl Fn(&DoctorIssueKind) -> bool,
) -> &DoctorIssue {
    assert_prerequisites_honored(report);
    assert_nothing_unconfirmed(report);
    let [issue] = report.issues() else {
        panic!("expected one issue, got {:#?}", report.issues());
    };
    assert!(matches(&issue.kind), "unexpected issue: {issue:#?}");
    assert_eq!(issue.severity(), severity, "{issue:#?}");
    issue
}

/// No check went unconfirmed for a reason of its own: such a check is shown
/// as a note beside the issue, which would say the one state a second time.
pub(crate) fn assert_nothing_unconfirmed(report: &DoctorReport) {
    let unconfirmed: Vec<&DoctorCheck> = (report.checks().iter())
        .filter(|check| check.outcome == CheckOutcome::NotChecked && !check.is_blocked())
        .collect();
    assert!(unconfirmed.is_empty(), "{unconfirmed:#?}");
}

/// Every check that did not run points only at issues its prerequisites
/// produced, directly or through prerequisites that did not run themselves,
/// and each of those is an issue of the report.
pub(crate) fn assert_prerequisites_honored(report: &DoctorReport) {
    for check in report.checks() {
        let Some(blockers) = &check.blocked_by else {
            continue;
        };
        assert_eq!(check.outcome, CheckOutcome::NotChecked, "{check:#?}");
        let upstream = collect_upstream_checks(check.id);
        for &index in blockers {
            let blocker = &report.checks()[index];
            assert!(
                upstream.contains(&blocker.id),
                "{} was stopped by {}, which it does not rest on",
                check.id,
                blocker.id
            );
            assert!(blocker.issue_kind().is_some(), "{blocker:#?}");
            assert!(
                (report.issues().iter()).any(|issue| issue.checks.contains(&index)),
                "{} points at {} whose finding is not an issue",
                check.id,
                blocker.id
            );
        }
    }
}

/// Every check `id` rests on, directly or through its prerequisites.
fn collect_upstream_checks(id: CheckId) -> BTreeSet<CheckId> {
    let mut upstream = BTreeSet::new();
    let mut pending = id.prerequisites().to_vec();
    while let Some(prerequisite) = pending.pop() {
        if upstream.insert(prerequisite) {
            pending.extend_from_slice(prerequisite.prerequisites());
        }
    }
    upstream
}

/// The checks of one id the report holds.
pub(crate) fn checks_of(report: &DoctorReport, id: CheckId) -> Vec<&DoctorCheck> {
    report
        .checks()
        .iter()
        .filter(|check| check.id == id)
        .collect()
}

/// Whether a check of `id` stayed out because of a prerequisite.
pub(crate) fn is_blocked(report: &DoctorReport, id: CheckId) -> bool {
    checks_of(report, id).iter().any(|check| check.is_blocked())
}
