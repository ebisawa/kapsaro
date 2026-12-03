// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests the wrap suite assessment that drives mixed-suite warnings and rotation advice.
//! Each rule is fixed against the wrap suites before and after a write.

use super::{assess_wrap_suites, MasterKeyContinuity, WrapSuiteSet};
use crate::format::wrap::WrapAlg;

fn suites(entries: &[(&str, WrapAlg)]) -> WrapSuiteSet {
    WrapSuiteSet::new(
        entries
            .iter()
            .map(|(handle, alg)| (handle.to_string(), *alg))
            .collect(),
    )
}

const X: WrapAlg = WrapAlg::X25519;
const H: WrapAlg = WrapAlg::XWing;

#[test]
fn test_all_x25519_recipients_raise_no_mixed_warning() {
    let after = suites(&[("a", X), ("b", X)]);
    let assessment = assess_wrap_suites(None, &after, MasterKeyContinuity::Rotated);
    assert_eq!(assessment.mixed, None);
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_mixed_recipients_name_the_x25519_handles_in_wrap_order() {
    let after = suites(&[("a", H), ("b", X), ("c", H), ("d", X)]);
    let assessment = assess_wrap_suites(None, &after, MasterKeyContinuity::Rotated);
    let mixed = assessment.mixed.unwrap();
    assert_eq!(mixed.x25519_recipients, vec!["b", "d"]);
    assert!(!mixed.history_exposure);
}

#[test]
fn test_fully_hybrid_result_raises_no_warning_for_a_new_artifact() {
    let after = suites(&[("a", H), ("b", H)]);
    let assessment = assess_wrap_suites(None, &after, MasterKeyContinuity::Rotated);
    assert_eq!(assessment.mixed, None);
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_new_mk_after_x25519_removal_gives_no_advice() {
    let before = suites(&[("a", H), ("b", X)]);
    let after = suites(&[("a", H)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Rotated);
    assert_eq!(assessment.mixed, None);
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_kept_mk_after_last_x25519_wrap_disappears_advises_rotation() {
    let before = suites(&[("a", H), ("b", X)]);
    let after = suites(&[("a", H), ("b", H)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Kept);
    assert_eq!(assessment.mixed, None);
    assert!(assessment.rotation_advised);
}

#[test]
fn test_kept_mk_with_remaining_x25519_wrap_gives_no_advice() {
    let before = suites(&[("a", H), ("b", X), ("c", X)]);
    let after = suites(&[("a", H), ("b", H), ("c", X)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Kept);
    assert!(assessment.mixed.is_some());
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_kept_mk_stays_hybrid_gives_no_advice() {
    let before = suites(&[("a", H)]);
    let after = suites(&[("a", H), ("b", H)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Kept);
    assert_eq!(assessment.mixed, None);
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_x25519_added_to_fully_hybrid_artifact_with_kept_mk_exposes_history() {
    let before = suites(&[("a", H), ("b", H)]);
    let after = suites(&[("a", H), ("b", H), ("c", X)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Kept);
    let mixed = assessment.mixed.unwrap();
    assert_eq!(mixed.x25519_recipients, vec!["c"]);
    assert!(mixed.history_exposure);
}

#[test]
fn test_x25519_added_with_rotated_mk_does_not_expose_history() {
    let before = suites(&[("a", H), ("b", H)]);
    let after = suites(&[("a", H), ("c", X)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Rotated);
    assert!(!assessment.mixed.unwrap().history_exposure);
}

#[test]
fn test_x25519_added_to_mixed_artifact_does_not_expose_history() {
    let before = suites(&[("a", H), ("b", X)]);
    let after = suites(&[("a", H), ("b", X), ("c", X)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Kept);
    assert!(!assessment.mixed.unwrap().history_exposure);
}
