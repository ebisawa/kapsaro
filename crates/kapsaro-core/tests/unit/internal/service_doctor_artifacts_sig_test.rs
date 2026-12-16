// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the artifact signature algorithm check, which only reports what the artifact declares.

use super::{build_signature_alg_check, check_signature_alg};
use crate::format::content::{EncContent, FileEncContent};
use crate::format::signature::SigAlg;
use crate::service::doctor::types::DoctorSubject;
use crate::test_utils::doctor_grade::{grade, Grade};

const FILE_ENC_ED25519: &str = include_str!("../../fixtures/golden/xwing/file_enc.json");

fn subject() -> DoctorSubject {
    DoctorSubject::Artifact("secrets/file.encrypted".to_string())
}

#[test]
fn test_signature_alg_check_reports_the_composite_signature() {
    let check = build_signature_alg_check(SigAlg::MlDsa65Ed25519, &subject());

    assert_eq!(check.id, "artifact.signature_alg");
    assert_eq!(grade(&check.outcome), Grade::Ok);
    assert_eq!(
        check.message,
        "Signed with the hybrid post-quantum signature (mldsa65-ed25519-sha512)"
    );
}

#[test]
fn test_signature_alg_check_reports_ed25519_for_a_stored_artifact() {
    let content = EncContent::FileEnc(FileEncContent::new_unchecked(FILE_ENC_ED25519.to_string()));

    let check = check_signature_alg(&content, &subject()).unwrap();

    assert_eq!(grade(&check.outcome), Grade::Ok);
    assert_eq!(check.message, "Signed with Ed25519 (eddsa-ed25519)");
}

#[test]
fn test_signature_alg_check_reports_nothing_for_an_unreadable_signature() {
    let json = FILE_ENC_ED25519.replace("\"alg\": \"eddsa-ed25519\"", "\"alg\": \"rsa-pss\"");
    let content = EncContent::FileEnc(FileEncContent::new_unchecked(json));

    assert!(check_signature_alg(&content, &subject()).is_none());
}
