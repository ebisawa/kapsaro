// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests members.key_kinds, which names the verified active members still on
//! X25519 or Ed25519 keys and calls the team hybrid only when every active
//! member file verified.

use std::path::PathBuf;

use super::{check_members_key_kinds, MemberFile, MemberFiles};
use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::crypto::sign::{derive_signing_key, generate_signing_key_seed, SigKeyKind};
use crate::format::kem_key::encode_kem_public_key;
use crate::format::sig_key::encode_sig_public_key;
use crate::model::public_key::PublicKey;
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::types::{Blockers, DoctorCheck, DoctorCheckLog};
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::keygen_helpers::build_dummy_public_key;

const HYBRID_KEM: &str = "All verified active members use hybrid post-quantum (X-Wing) keys";
const HYBRID_SIG: &str =
    "All verified active members use hybrid post-quantum (ML-DSA-65 + Ed25519) signing keys";

fn member(handle: &str, kem: KemKeyKind, sig: SigKeyKind) -> PublicKey {
    let (_, kem_public) = generate_keypair(kem).unwrap();
    let seed = generate_signing_key_seed(sig).unwrap();
    let mut key = build_dummy_public_key("KAD1AAAA1111BBBB2222CCCC3333DDDD");
    key.protected.subject_handle = handle.to_string();
    key.protected.keys.kem = encode_kem_public_key(&kem_public);
    key.protected.keys.sig = encode_sig_public_key(derive_signing_key(&seed).unwrap().public_key());
    key
}

fn hybrid(handle: &str) -> PublicKey {
    member(handle, KemKeyKind::XWing, SigKeyKind::MlDsa65Ed25519)
}

/// The active member files that verified; with `all_verified` false another
/// active file did not.
fn files(active: Vec<PublicKey>, all_verified: bool) -> MemberFiles {
    let set = match all_verified {
        true => Ok(()),
        false => Err(Blockers::none()),
    };
    let active = (active.into_iter())
        .map(|key| MemberFile {
            path: PathBuf::from("members/active").join(&key.protected.subject_handle),
            key,
        })
        .collect();
    MemberFiles {
        active_dir: PathBuf::from("members/active"),
        active,
        incoming: Vec::new(),
        active_set: set.clone(),
        all_set: set,
    }
}

fn run(files: &MemberFiles) -> Vec<DoctorCheck> {
    let mut log = DoctorCheckLog::new();
    check_members_key_kinds(&mut log, files);
    log.into_checks()
}

fn messages(files: &MemberFiles) -> Vec<String> {
    run(files).into_iter().map(|check| check.message).collect()
}

#[test]
fn test_member_key_kinds_calls_the_team_hybrid_when_every_active_file_verified() {
    let verified = files(vec![hybrid("alice"), hybrid("bob")], true);

    assert_eq!(messages(&verified), vec![HYBRID_KEM, HYBRID_SIG]);
}

#[test]
fn test_member_key_kinds_claims_no_hybrid_team_while_an_active_file_failed() {
    let partial = files(vec![hybrid("alice"), hybrid("bob")], false);

    assert!(messages(&partial).is_empty());
}

#[test]
fn test_member_key_kinds_names_x25519_members_even_when_some_files_failed() {
    let keys = || {
        vec![
            hybrid("alice"),
            member("bob", KemKeyKind::X25519, SigKeyKind::MlDsa65Ed25519),
        ]
    };
    let named = "Verified active members with X25519 keys: bob";

    assert_eq!(messages(&files(keys(), true)), vec![named, HYBRID_SIG]);
    assert_eq!(messages(&files(keys(), false)), vec![named]);
}

#[test]
fn test_member_key_kinds_names_ed25519_members_in_member_order_even_when_some_files_failed() {
    let keys = || {
        vec![
            member("alice", KemKeyKind::XWing, SigKeyKind::Ed25519),
            hybrid("bob"),
            member("carol", KemKeyKind::XWing, SigKeyKind::Ed25519),
        ]
    };
    let named = "Verified active members with Ed25519 signing keys: alice, carol";

    assert_eq!(messages(&files(keys(), true)), vec![HYBRID_KEM, named]);
    assert_eq!(messages(&files(keys(), false)), vec![named]);
}

#[test]
fn test_member_key_kinds_reports_nothing_when_no_member_verified() {
    assert!(messages(&files(Vec::new(), false)).is_empty());
}

/// Traditional keys are worth knowing, never an issue to fix.
#[test]
fn test_member_key_kinds_is_informational_only() {
    let traditional = member("alice", KemKeyKind::X25519, SigKeyKind::Ed25519);

    let checks = run(&files(vec![traditional], true));

    assert_eq!(checks.len(), 2);
    for check in checks {
        assert_eq!(check.id, CheckId::MembersKeyKinds);
        assert_eq!(grade(&check.outcome), Grade::Ok);
    }
}
