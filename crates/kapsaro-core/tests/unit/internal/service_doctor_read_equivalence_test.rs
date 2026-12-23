// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Doctor's verdict on whether the reader can read each store, held against
//! the judgment a read makes. For every state below and every kind of reader,
//! the two agree store by store, and both give the verdict the state calls for.

use std::collections::BTreeMap;
use std::fs;

use super::{collect_workspace, WorkspaceContext};
use crate::api::key::KeyContext;
use crate::feature::envelope::unwrap::unwrap_master_key_for_kv_with_context;
use crate::io::keystore::access::KeystoreAccess;
use crate::io::trust::paths::TRUST_DIR_NAME;
use crate::model::identity::MemberHandle;
use crate::model::kv_enc::header::KvWrap;
use crate::service::artifact::list_workspace_encrypted_artifacts_at;
use crate::service::artifact::verified::VerifiedEncArtifact;
use crate::service::doctor::local::{collect_local_state, LocalInput};
use crate::service::doctor::reader::StoreReach;
use crate::service::doctor::service_doctor_fixtures::{
    kid_of, relabel_wrap_handle, relabel_wrap_suite, scene_with_former_signer,
    scene_with_listed_second_key, scene_with_listed_signer_key, Scene,
};
use crate::service::doctor::types::DoctorCheckLog;
use crate::service::kv::VerifiedKvEncArtifact;
use crate::service::operation::OperationOptions;
use crate::service::trust::store::load_verified_local_trust_store;
use crate::service::trust::{
    CurrentMemberSnapshot, KnownKeyReview, ReadTrustExceptions, TrustPolicyEvaluator,
    VerifiedLocalTrustStore,
};
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::relative::{open_optional_child_dir, DirectoryScope};
use crate::test_utils::{
    setup_member_key_context_at, ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE, CAROL_MEMBER_HANDLE,
};

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;
const CAROL: &str = CAROL_MEMBER_HANDLE;
const STORE: &str = "default";

/// Who reads, always as bob, with strict key checking on or off.
#[derive(Debug, Clone, Copy)]
enum Reader {
    /// bob with his own key, who can approve keys at a read's prompt.
    Keystore { strict: bool },
    /// A runner reading with bob's key from the environment.
    Runner { strict: bool },
}

impl Reader {
    fn strict(self) -> bool {
        match self {
            Self::Keystore { strict } | Self::Runner { strict } => strict,
        }
    }
}

const READERS: [Reader; 4] = [
    Reader::Keystore { strict: true },
    Reader::Keystore { strict: false },
    Reader::Runner { strict: true },
    Reader::Runner { strict: false },
];

/// One state of a workspace bob reads, and whether each reader in
/// [`READERS`] reads the store it holds.
struct State {
    name: &'static str,
    scene: Scene,
    readable: [bool; 4],
}

fn state(name: &'static str, scene: Scene, readable: [bool; 4]) -> State {
    State {
        name,
        scene,
        readable,
    }
}

/// What doctor concluded about each store whose signature verified.
fn judge_as_doctor(scene: &Scene, reader: Reader) -> BTreeMap<String, bool> {
    let request = match reader {
        Reader::Keystore { strict } => scene.build_keystore_request(BOB, strict),
        Reader::Runner { strict } => scene.build_env_key_request(BOB, strict),
    };
    let mut log = DoctorCheckLog::new();
    let local = collect_local_state(
        &mut log,
        LocalInput {
            local_state: &request.local_state,
            member_handle: &request.member_handle,
            ci: &request.ci,
            strict: &request.strict_key_checking,
            global_roots: Vec::new(),
        },
    );
    let context = WorkspaceContext::new(&local);
    let view = collect_workspace(&mut log, &request.workspaces[0], (0, false), &context).unwrap();
    (view.stores.into_iter())
        .map(|store| (store.name, store.reach == StoreReach::Readable))
        .collect()
}

/// What a read concludes about each store, verified and judged as a read
/// verifies and judges it: refused outright, or allowed once the keys it asks
/// about are approved, which only a reader with a prompt can do, and only
/// when the read unwraps the store's master key with a key of bob's.
fn judge_as_read(scene: &Scene, reader: Reader) -> BTreeMap<String, bool> {
    let workspace = WorkspaceAccess::open(&scene.workspace, WorkspaceKind::Regular).unwrap();
    let members = CurrentMemberSnapshot::load_at(workspace.directory()).unwrap();
    let evaluator = TrustPolicyEvaluator::new(members, load_approvals(scene, BOB));
    let key_ctx = build_key_context(scene, reader);
    let self_trust = evaluator.self_trust(&key_ctx).unwrap();
    let review = match reader.strict() {
        false => KnownKeyReview::Skipped,
        true => KnownKeyReview::Required,
    };
    let exceptions = ReadTrustExceptions::none().with_known_key_review(review);
    let listing = list_workspace_encrypted_artifacts_at(workspace.directory()).unwrap();
    let judge = |text: &str| {
        let artifact = VerifiedKvEncArtifact::verify_text(text, OperationOptions::new()).unwrap();
        let sid = &artifact.inner().document().head().sid;
        let wraps = artifact.wrap_items();
        let unwrapped =
            unwrap_master_key_for_kv_with_context(sid, wraps, BOB, key_ctx.inner()).is_ok();
        let subject = artifact.recipient_set_subject().unwrap();
        let verdict =
            evaluator.evaluate_read_trust(artifact.proof(), &subject, &self_trust, &exceptions);
        let allowed = match verdict {
            Err(_) => false,
            Ok(requests) => requests.is_empty() || matches!(reader, Reader::Keystore { .. }),
        };
        unwrapped && allowed
    };
    (listing.artifacts.iter())
        .map(|artifact| {
            let text = fs::read_to_string(artifact.path()).unwrap();
            (artifact.name().to_string(), judge(&text))
        })
        .collect()
}

/// bob's active key as his read loads it: with his own key, able to open
/// any key his keystore holds; with the environment key, that key alone.
fn build_key_context(scene: &Scene, reader: Reader) -> KeyContext {
    let key_ctx = setup_member_key_context_at(scene.home.path(), BOB, None);
    KeyContext::from_inner(match reader {
        Reader::Keystore { .. } => key_ctx,
        Reader::Runner { .. } => key_ctx.with_local_key_access(None, None),
    })
}

/// bob's approvals as a read loads them; none before bob approves anybody.
fn load_approvals(scene: &Scene, owner: &str) -> Option<VerifiedLocalTrustStore> {
    let root = AnchoredDir::open(scene.home.path(), DirectoryScope::LocalState, "root").unwrap();
    let trust_dir = open_optional_child_dir(&root, TRUST_DIR_NAME).unwrap();
    let keystore = KeystoreAccess::open_from_anchored_home(&root).ok();
    let owner = MemberHandle::try_from(owner).unwrap();
    let loaded =
        load_verified_local_trust_store(&root, trust_dir.as_ref(), owner, keystore.as_ref());
    loaded.unwrap().map(|loaded| loaded.into_store())
}

/// A workspace of `members` in which bob approved `approved`.
fn scene_with(members: &[&str], approved: &[&str]) -> Scene {
    let scene = Scene::new(members);
    for member in approved {
        scene.approve(BOB, member);
    }
    scene
}

fn build_states() -> Vec<State> {
    let fresh = scene_with(&[BOB], &[]);
    fresh.write_store(STORE, BOB, &[BOB]);
    let approved = scene_with(&[ALICE, BOB], &[ALICE]);
    approved.write_store(STORE, ALICE, &[ALICE, BOB]);
    let unapproved_signer = scene_with(&[ALICE, BOB], &[]);
    unapproved_signer.write_store(STORE, ALICE, &[BOB]);
    let unapproved_recipient = scene_with(&[ALICE, BOB], &[]);
    unapproved_recipient.write_store(STORE, BOB, &[ALICE, BOB]);
    let signer_gone = scene_with(&[ALICE, BOB], &[ALICE]);
    signer_gone.write_store(STORE, ALICE, &[ALICE, BOB]);
    signer_gone.remove_member(ALICE);
    let wrap_mismatch = scene_with(&[ALICE, BOB], &[ALICE]);
    let alice = kid_of(ALICE);
    let mutate = |wrap: &mut KvWrap| relabel_wrap_suite(wrap, &alice);
    wrap_mismatch.write_store_with(STORE, (ALICE, &[ALICE, BOB]), mutate);
    let removed_mislabelled = scene_with(&[ALICE, BOB], &[ALICE]);
    let bob = kid_of(BOB);
    let mutate = |wrap: &mut KvWrap| relabel_wrap_handle(wrap, &bob, CAROL);
    removed_mislabelled.write_store_with(STORE, (ALICE, &[ALICE, BOB]), mutate);
    removed_mislabelled.remove_member(BOB);
    let anomaly = scene_with(&[ALICE, BOB], &[]);
    anomaly.record_known_key(BOB, CAROL, &kid_of(ALICE));
    anomaly.write_store(STORE, ALICE, &[ALICE, BOB]);
    let not_recipient = scene_with(&[ALICE, BOB], &[ALICE]);
    not_recipient.write_store(STORE, ALICE, &[ALICE]);
    let unapproved_elsewhere = scene_with(&[ALICE, BOB, CAROL], &[ALICE]);
    unapproved_elsewhere.write_store(STORE, ALICE, &[ALICE, BOB]);
    let anomaly_elsewhere = scene_with(&[ALICE, BOB, CAROL], &[ALICE]);
    anomaly_elsewhere.record_known_key(BOB, "dave", &kid_of(CAROL));
    anomaly_elsewhere.write_store(STORE, ALICE, &[ALICE, BOB]);
    let stale = scene_with(&[ALICE, BOB, CAROL], &[ALICE]);
    stale.write_store(STORE, BOB, &[ALICE, BOB, CAROL]);
    stale.remove_member(CAROL);
    let removed = scene_with(&[ALICE, BOB], &[ALICE]);
    removed.write_store(STORE, ALICE, &[ALICE, BOB]);
    removed.remove_member(BOB);
    let removed_signer = scene_with(&[ALICE, BOB], &[ALICE]);
    removed_signer.write_store(STORE, BOB, &[ALICE, BOB]);
    removed_signer.remove_member(BOB);
    let incoming = scene_with(&[ALICE, BOB], &[ALICE]);
    incoming.write_store(STORE, ALICE, &[ALICE, BOB]);
    incoming.move_to_incoming(BOB);
    let incoming_anomaly = scene_with(&[ALICE, BOB], &[]);
    incoming_anomaly.record_known_key(BOB, CAROL, &kid_of(ALICE));
    incoming_anomaly.write_store(STORE, ALICE, &[ALICE, BOB]);
    incoming_anomaly.move_to_incoming(BOB);
    let own_anomaly_signed = scene_with(&[ALICE, BOB], &[ALICE]);
    own_anomaly_signed.record_known_key(BOB, CAROL, &kid_of(BOB));
    own_anomaly_signed.write_store(STORE, BOB, &[ALICE, BOB]);
    let own_anomaly_read = scene_with(&[ALICE, BOB], &[ALICE]);
    own_anomaly_read.record_known_key(BOB, CAROL, &kid_of(BOB));
    own_anomaly_read.write_store(STORE, ALICE, &[ALICE, BOB]);
    let former_key_signed = scene_with(&[ALICE, BOB], &[ALICE]);
    let former = former_key_signed.rotate_key(BOB);
    former_key_signed.write_store_signed_with(STORE, (BOB, &former), &[ALICE, BOB]);
    let rotated = scene_with(&[ALICE, BOB], &[ALICE]);
    rotated.write_store(STORE, BOB, &[ALICE, BOB]);
    rotated.rotate_key(BOB);
    let other_device = scene_with(&[ALICE, BOB], &[ALICE]);
    let elsewhere = other_device.add_key(BOB);
    other_device.list_key(BOB, &elsewhere);
    other_device.write_store_signed_with(STORE, (BOB, &elsewhere), &[ALICE, BOB]);
    other_device.forget_key(BOB, &elsewhere);
    let listed_former = scene_with(&[ALICE, BOB], &[ALICE]);
    let former = listed_former.rotate_key(BOB);
    listed_former.list_key(BOB, &former);
    listed_former.write_store_signed_with(STORE, (BOB, &former), &[ALICE, BOB]);
    let second_key = scene_with_listed_second_key(BOB, false).0;
    let second_key_broken = scene_with_listed_second_key(BOB, true).0;
    let listed_signer = scene_with_listed_signer_key(BOB, false).0;
    let listed_signer_broken = scene_with_listed_signer_key(BOB, true).0;
    let former_signer = scene_with_former_signer(BOB, false).0;
    let former_signer_broken = scene_with_former_signer(BOB, true).0;
    vec![
        state("fresh", fresh, [true, true, true, true]),
        state("approved", approved, [true, true, true, true]),
        state(
            "unapproved signer",
            unapproved_signer,
            [true, true, false, true],
        ),
        state(
            "unapproved recipient",
            unapproved_recipient,
            [true, true, false, true],
        ),
        state(
            "signer not active",
            signer_gone,
            [false, false, false, false],
        ),
        state("wrap mismatch", wrap_mismatch, [false, false, false, false]),
        state(
            "removed reader's wrap under another handle",
            removed_mislabelled,
            [false, false, false, false],
        ),
        state("identity anomaly", anomaly, [false, false, false, false]),
        state(
            "reader not a recipient",
            not_recipient,
            [false, false, false, false],
        ),
        state(
            "unapproved key elsewhere",
            unapproved_elsewhere,
            [true, true, true, true],
        ),
        state(
            "identity anomaly elsewhere",
            anomaly_elsewhere,
            [true, true, true, true],
        ),
        state("stale recipient", stale, [true, true, true, true]),
        state(
            "removed reader still a recipient",
            removed,
            [true, true, true, true],
        ),
        state(
            "removed reader, signed by the reader",
            removed_signer,
            [true, true, true, true],
        ),
        state(
            "incoming reader still a recipient",
            incoming,
            [true, true, true, true],
        ),
        state(
            "incoming reader still a recipient, identity anomaly",
            incoming_anomaly,
            [false, false, false, false],
        ),
        state(
            "own key under another handle, signed by the reader",
            own_anomaly_signed,
            [false, false, false, false],
        ),
        state(
            "own key under another handle, signed by another",
            own_anomaly_read,
            [false, false, false, false],
        ),
        state(
            "signed by the reader's former key",
            former_key_signed,
            [true, true, false, false],
        ),
        state(
            "signed and encrypted for the key the reader replaced",
            rotated,
            [true, true, false, false],
        ),
        state(
            "signed by a key of the reader's handle the reader does not hold",
            other_device,
            [true, true, false, true],
        ),
        state(
            "signed by the reader's former key, listed as the active key",
            listed_former,
            [true, true, false, true],
        ),
        state(
            "encrypted for another key of the reader's, listed as theirs",
            second_key,
            [true, true, false, false],
        ),
        state(
            "encrypted for another key of the reader's whose file is broken",
            second_key_broken,
            [false, false, false, false],
        ),
        state(
            "signed by another key of the reader's, listed as theirs",
            listed_signer,
            [true, true, false, true],
        ),
        state(
            "signed by another key of the reader's whose file is broken",
            listed_signer_broken,
            [false, false, false, true],
        ),
        state(
            "signed by the reader's former key, which the keystore reads",
            former_signer,
            [true, true, false, false],
        ),
        state(
            "signed by the reader's former key whose file is broken",
            former_signer_broken,
            [false, false, false, false],
        ),
    ]
}

#[test]
fn test_doctor_reads_each_store_as_a_read_judges_it() {
    let mut mismatches = Vec::new();
    for state in build_states() {
        for (reader, expected) in READERS.into_iter().zip(state.readable) {
            let name = state.name;
            let read = judge_as_read(&state.scene, reader);
            let doctor = judge_as_doctor(&state.scene, reader);
            let store = format!("{STORE}.kvenc");
            if read.get(&store) != Some(&expected) || doctor != read {
                mismatches.push(format!(
                    "{name}, {reader:?}: read {read:?}, doctor {doctor:?}"
                ));
            }
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
