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
fn test_mixed_recipients_name_the_x25519_handles_in_wrap_order() {
    let after = suites(&[("a", H), ("b", X), ("c", H), ("d", X)]);
    let assessment = assess_wrap_suites(None, &after, MasterKeyContinuity::Rotated);
    let mixed = assessment.mixed.unwrap();
    assert_eq!(mixed.x25519_recipients, vec!["b", "d"]);
    assert!(!assessment.history_exposure);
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
fn test_x25519_added_to_fully_hybrid_artifact_with_kept_mk_exposes_history() {
    let before = suites(&[("a", H), ("b", H)]);
    let after = suites(&[("a", H), ("b", H), ("c", X)]);
    let assessment = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Kept);
    let mixed = assessment.mixed.unwrap();
    assert_eq!(mixed.x25519_recipients, vec!["c"]);
    assert!(assessment.history_exposure);
}

#[test]
fn test_fully_hybrid_artifact_rewritten_for_x25519_only_recipients_exposes_history() {
    let before = suites(&[("a", H), ("b", H)]);
    let after = suites(&[("a", X), ("b", X)]);
    let kept = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Kept);
    assert_eq!(kept.mixed, None);
    assert!(kept.history_exposure);
    assert!(!kept.rotation_advised);

    let rotated = assess_wrap_suites(Some(&before), &after, MasterKeyContinuity::Rotated);
    assert!(!rotated.history_exposure);
}

#[test]
fn test_cases_without_a_mixed_state_or_a_remaining_x25519_wrap_give_no_warning_or_advice() {
    let cases = [
        (
            "all x25519 in a new artifact",
            None,
            suites(&[("a", X), ("b", X)]),
            MasterKeyContinuity::Rotated,
        ),
        (
            "fully hybrid in a new artifact",
            None,
            suites(&[("a", H), ("b", H)]),
            MasterKeyContinuity::Rotated,
        ),
        (
            "new mk after x25519 removal",
            Some(suites(&[("a", H), ("b", X)])),
            suites(&[("a", H)]),
            MasterKeyContinuity::Rotated,
        ),
        (
            "kept mk stays hybrid",
            Some(suites(&[("a", H)])),
            suites(&[("a", H), ("b", H)]),
            MasterKeyContinuity::Kept,
        ),
    ];

    for (name, before, after, continuity) in cases {
        let assessment = assess_wrap_suites(before.as_ref(), &after, continuity);
        assert_eq!(assessment.mixed, None, "{name}");
        assert!(!assessment.rotation_advised, "{name}");
    }
}

#[test]
fn test_x25519_added_without_keeping_a_hybrid_only_mk_does_not_expose_history() {
    let cases = [
        (
            "rotated mk",
            suites(&[("a", H), ("b", H)]),
            suites(&[("a", H), ("c", X)]),
            MasterKeyContinuity::Rotated,
        ),
        (
            "already mixed artifact",
            suites(&[("a", H), ("b", X)]),
            suites(&[("a", H), ("b", X), ("c", X)]),
            MasterKeyContinuity::Kept,
        ),
    ];

    for (name, before, after, continuity) in cases {
        let assessment = assess_wrap_suites(Some(&before), &after, continuity);
        assert!(!assessment.history_exposure, "{name}");
    }
}
