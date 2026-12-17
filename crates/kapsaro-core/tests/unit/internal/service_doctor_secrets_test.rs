// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests store.algorithms, which reports the signature and wrap suites a
//! verified store declares, as information only.

use super::{build_signature_alg_check, check_store_algorithms};
use crate::format::signature::SigAlg;
use crate::service::doctor::catalog::CheckId;
use crate::service::doctor::service_doctor_fixtures::Scene;
use crate::service::doctor::types::{DoctorCheckLog, DoctorSubject};
use crate::test_utils::doctor_grade::{grade, Grade};
use crate::test_utils::{ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE};

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;

fn subject() -> DoctorSubject {
    DoctorSubject::Artifact("default.kvenc".to_string())
}

#[test]
fn test_signature_alg_check_reports_the_composite_signature() {
    let check = build_signature_alg_check(SigAlg::MlDsa65Ed25519, &subject());

    assert_eq!(check.id, CheckId::StoreAlgorithms);
    assert_eq!(grade(&check.outcome), Grade::Ok);
    assert_eq!(
        check.message,
        "Signed with the hybrid post-quantum signature (mldsa65-ed25519-sha512)"
    );
}

/// A store signed with Ed25519 alone is worth knowing, not an issue.
#[test]
fn test_signature_alg_check_reports_ed25519_as_information() {
    let check = build_signature_alg_check(SigAlg::Ed25519, &subject());

    assert_eq!(grade(&check.outcome), Grade::Ok);
    assert_eq!(check.message, "Signed with Ed25519 (eddsa-ed25519)");
}

/// A store written with the fixture members' traditional keys reports its
/// Ed25519 signature and the members it wraps under X25519, both as
/// information on the store itself.
#[test]
fn test_store_algorithms_reports_the_signature_and_wraps_of_a_verified_store() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    let store = scene.load_store("default");
    let mut log = DoctorCheckLog::new();

    check_store_algorithms(&mut log, &store);

    let checks = log.into_checks();
    let messages: Vec<&str> = checks.iter().map(|check| check.message.as_str()).collect();
    let wraps = format!("Not fully hybrid; X25519 recipients: {ALICE}, {BOB}");
    assert_eq!(
        messages,
        vec!["Signed with Ed25519 (eddsa-ed25519)", wraps.as_str()]
    );
    for check in &checks {
        assert_eq!(check.id, CheckId::StoreAlgorithms);
        assert_eq!(check.subject, subject());
        assert_eq!(grade(&check.outcome), Grade::Ok);
    }
}
