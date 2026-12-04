// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for disclosed-flag behavior in feature/kv.

use crate::feature::context::crypto::CryptoContext;
use crate::feature::context::crypto::SigningContext;
use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
use crate::feature::kv::mutate::{set_existing_kv_entries, KvWriteContext};
use crate::feature::kv::types::KvInputEntry;
use crate::feature::rewrap::{rewrap_content, RewrapRequest};
use crate::format::content::{EncContent, KvEncContent};
use crate::format::kv::document::parse_kv_document;
use crate::format::schema::document::parse_kv_entry_token_with_source;
use crate::format::token::TokenCodec;
use crate::model::kv_enc::entry::KvEntryValue;
use crate::model::kv_enc::line::KvEncLine;
use crate::test_support::storage::keystore::storage::{list_kids, load_public_key};
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::{
    add_member_to_keystore, setup_member_key_context, setup_test_keystore_from_fixtures,
};
use crate::test_utils::{ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE};
use std::fs;
use tempfile::TempDir;

fn setup_two_member_keystore() -> (TempDir, String, String) {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");
    let alice_kid = list_kids(&keystore_root, ALICE_MEMBER_HANDLE)
        .unwrap()
        .first()
        .unwrap()
        .clone();
    let bob_kid = add_member_to_keystore(temp_dir.path(), BOB_MEMBER_HANDLE);

    (temp_dir, alice_kid, bob_kid)
}

fn setup_workspace_members(temp_dir: &TempDir, member_handle: &str, kid: &str) {
    let keystore_root = temp_dir.path().join("keys");
    let public_key = load_public_key(&keystore_root, member_handle, kid).unwrap();
    let members_dir = temp_dir.path().join("members/active");
    fs::create_dir_all(&members_dir).unwrap();
    fs::create_dir_all(temp_dir.path().join("members/incoming")).unwrap();
    let member_file = members_dir.join(format!("{}.json", member_handle));
    fs::write(
        &member_file,
        serde_json::to_string_pretty(&public_key).unwrap(),
    )
    .unwrap();
}

fn extract_disclosed_flags(content: &str) -> Vec<(String, bool)> {
    let document = parse_kv_document(content).unwrap();
    document
        .lines()
        .iter()
        .filter_map(|line| match line {
            KvEncLine::KV { key, token } => {
                let entry: KvEntryValue =
                    parse_kv_entry_token_with_source(token, "KV entry token").unwrap();
                Some((key.clone(), entry.disclosed))
            }
            _ => None,
        })
        .collect()
}

fn rewrap_kv_content(
    content: &KvEncContent,
    request: &RewrapRequest<'_>,
) -> kapsaro_core::Result<String> {
    rewrap_content(&EncContent::KvEnc(content.clone()), request)
}

fn encrypt_two_member_document(
    temp_dir: &TempDir,
    alice_kid: &str,
    bob_kid: &str,
    key_ctx: &CryptoContext,
) -> String {
    let keystore_root = temp_dir.path().join("keys");
    let alice_pub = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, alice_kid).unwrap();
    let bob_pub = load_public_key(&keystore_root, BOB_MEMBER_HANDLE, bob_kid).unwrap();
    let members = build_verified_recipient_keys(&[alice_pub.clone(), bob_pub]);
    let kv_map = std::collections::HashMap::from([
        ("KEY1".to_string(), "value1".to_string()),
        ("KEY2".to_string(), "value2".to_string()),
    ]);

    encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: alice_kid,
            signer_pub: alice_pub.clone(),
        },
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap()
}

fn single_rewrap_request<'a>(
    key_ctx: &'a CryptoContext,
    workspace_root: Option<&std::path::Path>,
) -> RewrapRequest<'a> {
    let target_members = workspace_root
        .map(|workspace_root| {
            let public_keys =
                crate::io::workspace::members::load_active_member_files(workspace_root).unwrap();
            build_verified_recipient_keys(&public_keys)
        })
        .unwrap_or_default();
    RewrapRequest {
        member_handle: ALICE_MEMBER_HANDLE,
        key_ctx,
        target_members,
        rotate_key: false,
        clear_disclosure_history: false,
    }
}

fn remove_bob_recipient(
    temp_dir: &TempDir,
    encrypted: String,
    key_ctx: &CryptoContext,
    kid: &str,
) -> String {
    setup_workspace_members(temp_dir, ALICE_MEMBER_HANDLE, kid);
    let request = single_rewrap_request(key_ctx, Some(temp_dir.path()));
    let encrypted = KvEncContent::new_unchecked(encrypted);

    rewrap_kv_content(&encrypted, &request).unwrap()
}

fn set_kv_entry(
    existing_content: &KvEncContent,
    entries: &[(String, String)],
    ctx: &KvWriteContext<'_>,
) -> kapsaro_core::Result<KvEncContent> {
    let entries = entries
        .iter()
        .map(|(key, value)| KvInputEntry::new(key.clone(), value.clone()))
        .collect::<Vec<_>>();
    set_existing_kv_entries(existing_content, &entries, ctx)
}

#[test]
fn test_set_kv_entry_keeps_disclosed_for_untouched_entries_after_recipient_removal() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let encrypted = encrypt_two_member_document(&temp_dir, &alice_kid, &bob_kid, &key_ctx);

    let original_flags = extract_disclosed_flags(&encrypted);
    assert!(original_flags.iter().all(|(_, disclosed)| !disclosed));

    let after_remove = remove_bob_recipient(&temp_dir, encrypted, &key_ctx, &alice_kid);
    let flags_after_remove = extract_disclosed_flags(&after_remove);
    assert!(flags_after_remove.iter().all(|(_, disclosed)| *disclosed));
    let after_remove = KvEncContent::new_unchecked(after_remove);
    let ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);

    // (scene, written key, expected disclosed flag per key after the write)
    let scenes = [
        (
            "an existing entry is replaced",
            "KEY1",
            vec![("KEY1", false), ("KEY2", true)],
        ),
        (
            "a new entry is added",
            "KEY3",
            vec![("KEY1", true), ("KEY2", true), ("KEY3", false)],
        ),
    ];
    for (scene, key, expected) in scenes {
        let result = set_kv_entry(
            &after_remove,
            &[(key.to_string(), "new_value".to_string())],
            &ctx,
        )
        .unwrap();

        let mut flags = extract_disclosed_flags(result.as_str());
        flags.sort();
        let expected = expected
            .into_iter()
            .map(|(key, disclosed)| (key.to_string(), disclosed))
            .collect::<Vec<_>>();
        assert_eq!(flags, expected, "{scene}");
    }
}
