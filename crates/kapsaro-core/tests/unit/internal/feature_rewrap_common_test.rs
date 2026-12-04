// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::{
    build_rewrap_operation_plan, rewrite_with_rewrap_operation_plan, RecipientAdditionRule,
    RewrapExecutor, RewrapOptions,
};

const KEEPS: RecipientAdditionRule = RecipientAdditionRule::KeepsMasterKey;
const REGENERATES: RecipientAdditionRule = RecipientAdditionRule::RegeneratesMasterKey;
use crate::format::token::TokenCodec;
use crate::Result;

fn options(rotate_key: bool, clear_disclosure_history: bool) -> RewrapOptions {
    RewrapOptions {
        rotate_key,
        clear_disclosure_history,
        token_codec: Some(TokenCodec::JsonJcs),
    }
}

#[test]
fn test_build_rewrap_operation_plan_tracks_common_skeleton_inputs() {
    let current = vec!["alice".to_string(), "carol".to_string()];
    let target = vec!["alice".to_string(), "bob".to_string()];
    let stale = vec!["alice".to_string()];

    let plan = build_rewrap_operation_plan(&current, &target, &stale, KEEPS, &options(true, true));

    assert_eq!(plan.remove_recipients, vec!["carol"]);
    assert_eq!(plan.stale_recipient_handles, vec!["alice"]);
    assert_eq!(plan.add_recipients, vec!["bob"]);
    assert!(plan.rotate_key);
    assert!(plan.clear_disclosure_history);
}

#[derive(Default)]
struct RecordingExecutor {
    calls: Vec<String>,
}

impl RecordingExecutor {
    fn record(&mut self, name: &str, recipients: &[String]) {
        self.calls
            .push(format!("{}:{}", name, recipients.join(",")));
    }
}

impl RewrapExecutor for RecordingExecutor {
    fn add_recipients(&mut self, recipients: &[String]) -> Result<()> {
        self.record("add", recipients);
        Ok(())
    }

    fn rewrite_recipient_wraps(&mut self, recipients: &[String]) -> Result<()> {
        self.record("stale", recipients);
        Ok(())
    }

    fn remove_recipients(&mut self, recipients: &[String]) -> Result<()> {
        self.record("remove", recipients);
        Ok(())
    }

    fn rotate_key(&mut self) -> Result<()> {
        self.calls.push("rotate".to_string());
        Ok(())
    }

    fn clear_disclosure_history(&mut self) -> Result<()> {
        self.calls.push("clear".to_string());
        Ok(())
    }

    fn finalize(mut self) -> Result<String> {
        self.calls.push("finalize".to_string());
        Ok(self.calls.join("|"))
    }
}

#[test]
fn test_rewrite_with_rewrap_operation_plan_applies_operations_in_common_order() {
    let current = vec!["alice".to_string(), "carol".to_string()];
    let target = vec!["alice".to_string(), "bob".to_string()];
    let stale = vec!["alice".to_string()];
    let plan = build_rewrap_operation_plan(&current, &target, &stale, KEEPS, &options(true, true));

    let result = rewrite_with_rewrap_operation_plan(RecordingExecutor::default(), plan).unwrap();

    assert_eq!(result, "remove:carol|rotate|add:bob|clear|finalize");
}

#[test]
fn test_rewrite_with_rewrap_operation_plan_skips_empty_operations() {
    let current = vec!["alice".to_string()];
    let target = vec!["alice".to_string()];
    let stale = Vec::new();
    let plan =
        build_rewrap_operation_plan(&current, &target, &stale, KEEPS, &options(false, false));

    let result = rewrite_with_rewrap_operation_plan(RecordingExecutor::default(), plan).unwrap();

    assert_eq!(result, "finalize");
}

#[test]
fn test_plan_master_key_follows_removal_rotation_and_the_addition_rule() {
    use crate::feature::envelope::suite::MasterKeyContinuity::{Kept, Rotated};
    let alice = vec!["alice".to_string()];
    let both = vec!["alice".to_string(), "bob".to_string()];
    let plan = |current: &[String],
                target: &[String],
                stale: &[String],
                addition: RecipientAdditionRule,
                rotate| {
        build_rewrap_operation_plan(current, target, stale, addition, &options(rotate, false))
            .master_key()
    };

    assert_eq!(
        plan(&both, &both, &alice, REGENERATES, false),
        Kept,
        "kid-only change"
    );
    assert_eq!(
        plan(&alice, &both, &[], KEEPS, false),
        Kept,
        "file addition"
    );
    assert_eq!(
        plan(&alice, &both, &[], REGENERATES, false),
        Rotated,
        "kv addition"
    );
    assert_eq!(
        plan(&both, &alice, &[], KEEPS, false),
        Rotated,
        "recipient removed"
    );
    assert_eq!(
        plan(&both, &both, &[], KEEPS, true),
        Rotated,
        "explicit rotation"
    );
}

#[test]
fn test_rewrite_regenerates_the_key_before_adding_and_skips_stale_rewrites() {
    let current = vec!["alice".to_string()];
    let target = vec!["alice".to_string(), "bob".to_string()];
    let stale = vec!["alice".to_string()];
    let plan = build_rewrap_operation_plan(
        &current,
        &target,
        &stale,
        REGENERATES,
        &options(false, false),
    );

    let result = rewrite_with_rewrap_operation_plan(RecordingExecutor::default(), plan).unwrap();

    assert_eq!(result, "rotate|add:bob|finalize");
}

#[test]
fn test_plan_replaced_key_handles_exist_only_while_the_master_key_is_kept() {
    let alice = vec!["alice".to_string()];
    let both = vec!["alice".to_string(), "bob".to_string()];
    // (scene, current members, target members, rotate, addition, expected handles)
    let scenes = [
        ("kid-only change", &both, &both, false, KEEPS, alice.clone()),
        ("explicit rotation", &both, &both, true, KEEPS, vec![]),
        ("recipient removed", &both, &alice, false, KEEPS, vec![]),
        (
            "addition keeps the key",
            &alice,
            &both,
            false,
            KEEPS,
            alice.clone(),
        ),
        (
            "addition regenerates the key",
            &alice,
            &both,
            false,
            REGENERATES,
            vec![],
        ),
    ];
    for (scene, current, target, rotate, addition, expected) in scenes {
        let plan =
            build_rewrap_operation_plan(current, target, &alice, addition, &options(rotate, false));

        assert_eq!(plan.replaced_key_handles(), expected, "{scene}");
    }
}
