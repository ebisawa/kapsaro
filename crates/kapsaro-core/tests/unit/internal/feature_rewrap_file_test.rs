// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for feature/rewrap/file module (file-enc document rewrap operations).

use crate::feature::context::crypto::CryptoContext;
use crate::feature::context::crypto::SigningContext;
use crate::feature::encrypt::file::encrypt_file_document;
use crate::feature::envelope::suite::MasterKeyContinuity;
use crate::feature::envelope::unwrap::unwrap_master_key_for_file_with_context;
use crate::feature::rewrap::file::FILE_RECIPIENT_ADDITION;
use crate::feature::rewrap::{plan_rewrap_for_wraps, rewrap_content, RewrapOptions, RewrapRequest};
use crate::feature::verify::file::verify_file_document;
use crate::format::content::{EncContent, FileEncContent};
use crate::model::public_key::VerifiedRecipientKey;
use crate::test_support::storage::keystore::storage::{list_kids, load_public_key};
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::{
    add_member_to_keystore, save_active_public_key_to_workspace, setup_member_key_context,
    setup_test_keystore_from_fixtures, update_active_private_key_expires_at,
};
use crate::test_utils::{ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE};
use std::fs;
use tempfile::TempDir;

/// Create workspace members directory with the member's public key file.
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

fn single_rewrap_request<'a>(
    key_ctx: &'a CryptoContext,
    target_members: Vec<VerifiedRecipientKey>,
    rotate_key: bool,
    clear_disclosure_history: bool,
) -> RewrapRequest<'a> {
    RewrapRequest {
        member_handle: ALICE_MEMBER_HANDLE,
        key_ctx,
        target_members,
        rotate_key,
        clear_disclosure_history,
    }
}

fn build_rewrap_targets(temp_dir: &TempDir, members: &[(&str, &str)]) -> Vec<VerifiedRecipientKey> {
    let keystore_root = temp_dir.path().join("keys");
    let public_keys = members
        .iter()
        .map(|(member_handle, kid)| load_public_key(&keystore_root, member_handle, kid).unwrap())
        .collect::<Vec<_>>();
    build_verified_recipient_keys(&public_keys)
}

fn rewrap_file_content(
    content: &FileEncContent,
    request: &RewrapRequest<'_>,
) -> kapsaro_core::Result<String> {
    rewrap_content(&EncContent::FileEnc(content.clone()), request)
}

fn parse_file_document(content: &str) -> crate::model::file_enc::FileEncDocument {
    serde_json::from_str(content).unwrap()
}

fn file_wrap_recipient_handles(document: &crate::model::file_enc::FileEncDocument) -> Vec<&str> {
    document
        .protected
        .wrap
        .iter()
        .map(|item| item.recipient_handle.as_str())
        .collect()
}

fn file_removed_recipient_handles(document: &crate::model::file_enc::FileEncDocument) -> Vec<&str> {
    document
        .protected
        .removed_recipients
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|item| item.recipient_handle.as_str())
        .collect()
}

/// Encrypt file content for alice (single recipient), returning the JSON string.
fn encrypt_file_for_alice(temp_dir: &TempDir, kid: &str, key_ctx: &CryptoContext) -> String {
    let keystore_root = temp_dir.path().join("keys");
    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, kid).unwrap();
    let members = build_verified_recipient_keys(std::slice::from_ref(&public_key));
    let content = b"test secret data";
    let recipient_handles = vec![ALICE_MEMBER_HANDLE.to_string()];

    let file_enc_doc = encrypt_file_document(
        content,
        &recipient_handles,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: kid,
            signer_pub: public_key,
        },
    )
    .unwrap();

    serde_json::to_string_pretty(&file_enc_doc).unwrap()
}

/// Encrypt file content for alice and bob (two recipients), returning the JSON string.
fn encrypt_file_for_alice_and_bob(
    temp_dir: &TempDir,
    alice_kid: &str,
    bob_kid: &str,
    key_ctx: &CryptoContext,
) -> String {
    let keystore_root = temp_dir.path().join("keys");
    let alice_pub = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, alice_kid).unwrap();
    let bob_pub = load_public_key(&keystore_root, BOB_MEMBER_HANDLE, bob_kid).unwrap();
    let members = build_verified_recipient_keys(&[alice_pub.clone(), bob_pub]);
    let content = b"test secret data";
    let recipient_handles = vec![
        ALICE_MEMBER_HANDLE.to_string(),
        BOB_MEMBER_HANDLE.to_string(),
    ];

    let file_enc_doc = encrypt_file_document(
        content,
        &recipient_handles,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: alice_kid,
            signer_pub: alice_pub,
        },
    )
    .unwrap();

    serde_json::to_string_pretty(&file_enc_doc).unwrap()
}

/// Setup a two-member keystore (alice + bob) in one TempDir.
///
/// Returns (temp_dir, alice_kid, bob_kid).
fn setup_two_member_keystore() -> (TempDir, String, String) {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");

    let alice_kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let alice_kid = alice_kids.first().unwrap().clone();
    let bob_kid = add_member_to_keystore(temp_dir.path(), BOB_MEMBER_HANDLE);

    (temp_dir, alice_kid, bob_kid)
}

#[test]
fn test_rewrap_file_succeeds_when_only_old_self_wrap_exists() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");

    let old_key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    let old_kid = old_key_ctx.kid().to_string();
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &old_kid);
    let json = encrypt_file_for_alice(&temp_dir, &old_kid, &old_key_ctx);

    update_active_private_key_expires_at(
        temp_dir.path(),
        ALICE_MEMBER_HANDLE,
        "2028-01-01T00:00:00Z",
    );
    save_active_public_key_to_workspace(temp_dir.path(), temp_dir.path(), ALICE_MEMBER_HANDLE)
        .unwrap();

    let new_key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    let new_kid = new_key_ctx.kid().to_string();
    assert_ne!(new_kid, old_kid);
    assert!(load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &new_kid).is_ok());

    let target_members = build_rewrap_targets(&temp_dir, &[(ALICE_MEMBER_HANDLE, &new_kid)]);
    let request = single_rewrap_request(&new_key_ctx, target_members, false, false);
    let before = json.clone();
    let result = rewrap_file_content(&FileEncContent::new_unchecked(json), &request);
    assert_plan_master_key_matches_rewrap(
        &before,
        result.as_ref().unwrap(),
        &request,
        MasterKeyContinuity::Kept,
    );

    assert!(
        result.is_ok(),
        "rewrap with only old self wrap must succeed: {:?}",
        result.err()
    );

    let rewrapped = result.unwrap();
    let doc = parse_file_document(&rewrapped);
    let alice_wrap = doc
        .protected
        .wrap
        .iter()
        .find(|wrap| wrap.recipient_handle == ALICE_MEMBER_HANDLE)
        .unwrap();
    assert_eq!(alice_wrap.kid, new_kid);
    assert_eq!(doc.signature.kid, new_key_ctx.kid().to_string());
}

#[test]
fn test_rewrap_file_remove_recipient_updates_wrap_and_history() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let json = encrypt_file_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);
    let target_members = build_rewrap_targets(&temp_dir, &[(ALICE_MEMBER_HANDLE, &alice_kid)]);
    let request = single_rewrap_request(&key_ctx, target_members, false, false);

    let rewrapped = rewrap_file_content(&FileEncContent::new_unchecked(json), &request).unwrap();
    let document = parse_file_document(&rewrapped);
    let recipient_handles = file_wrap_recipient_handles(&document);
    assert!(recipient_handles.contains(&ALICE_MEMBER_HANDLE));
    assert!(!recipient_handles.contains(&BOB_MEMBER_HANDLE));

    let removed_recipient_handles = file_removed_recipient_handles(&document);
    assert!(removed_recipient_handles.contains(&BOB_MEMBER_HANDLE));
}

#[test]
fn test_rewrap_file_clear_disclosure_history() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice and bob
    let json = encrypt_file_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);

    // Setup workspace with only alice (bob removed) => removal creates disclosure history
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);

    let target_members = build_rewrap_targets(&temp_dir, &[(ALICE_MEMBER_HANDLE, &alice_kid)]);
    let remove_request = single_rewrap_request(&key_ctx, target_members.clone(), false, false);
    let after_remove =
        rewrap_file_content(&FileEncContent::new_unchecked(json), &remove_request).unwrap();

    // Verify disclosure history exists after removal
    let after_remove_doc = parse_file_document(&after_remove);
    assert!(
        after_remove_doc.protected.removed_recipients.is_some(),
        "removed_recipients should exist after removing bob"
    );

    // Now rewrap again with clear_disclosure_history
    let clear_request = single_rewrap_request(&key_ctx, target_members, false, true);
    let result = rewrap_file_content(&FileEncContent::new_unchecked(after_remove), &clear_request);

    assert!(
        result.is_ok(),
        "rewrap with clear_disclosure_history must succeed: {:?}",
        result.err()
    );

    // After clearing, removed_recipients should be None
    let cleared = result.unwrap();
    let cleared_doc = parse_file_document(&cleared);
    assert!(
        cleared_doc.protected.removed_recipients.is_none(),
        "removed_recipients must be cleared after clear_disclosure_history"
    );
}

#[test]
fn test_rewrap_file_uses_fixed_target_member_snapshot() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");

    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    let json = encrypt_file_for_alice(&temp_dir, kid, &key_ctx);

    let target_members = build_rewrap_targets(&temp_dir, &[(ALICE_MEMBER_HANDLE, kid)]);
    let request = single_rewrap_request(&key_ctx, target_members, false, false);
    let result = rewrap_file_content(&FileEncContent::new_unchecked(json), &request);

    assert!(
        result.is_ok(),
        "rewrap_file_document should use the supplied target member snapshot: {:?}",
        result.err()
    );
}

/// The content key a remaining recipient opens, read off its own wrap.
fn open_master_key(content: &str, key_ctx: &CryptoContext) -> Vec<u8> {
    let verified = verify_file_document(&parse_file_document(content)).unwrap();
    unwrap_master_key_for_file_with_context(&verified, ALICE_MEMBER_HANDLE, key_ctx)
        .unwrap()
        .value
        .as_bytes()
        .to_vec()
}

/// The content key a remaining recipient opens changes exactly when the rewrap regenerated it.
fn assert_plan_master_key_matches_rewrap(
    before: &str,
    after: &str,
    request: &RewrapRequest<'_>,
    expected: MasterKeyContinuity,
) {
    let options = RewrapOptions {
        rotate_key: request.rotate_key,
        clear_disclosure_history: false,
        token_codec: None,
    };
    let wraps = parse_file_document(before).protected.wrap;
    let plan = plan_rewrap_for_wraps(
        &wraps,
        &request.target_members,
        FILE_RECIPIENT_ADDITION,
        &options,
    );
    assert_eq!(plan.master_key(), expected);

    let key_ctx = request.key_ctx;
    let master_key_changed = open_master_key(before, key_ctx) != open_master_key(after, key_ctx);
    assert_eq!(master_key_changed, expected == MasterKeyContinuity::Rotated);
}

#[test]
fn test_rewrap_file_master_key_follows_the_plan() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let alice_only = encrypt_file_for_alice(&temp_dir, &alice_kid, &key_ctx);
    let alice_and_bob = encrypt_file_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);
    let alice = [(ALICE_MEMBER_HANDLE, alice_kid.as_str())];
    let both = [
        (ALICE_MEMBER_HANDLE, alice_kid.as_str()),
        (BOB_MEMBER_HANDLE, bob_kid.as_str()),
    ];
    let cases = [
        (&alice_only, &both[..], false, MasterKeyContinuity::Kept),
        (&alice_only, &alice[..], false, MasterKeyContinuity::Kept),
        (&alice_only, &alice[..], true, MasterKeyContinuity::Rotated),
        (
            &alice_and_bob,
            &alice[..],
            false,
            MasterKeyContinuity::Rotated,
        ),
    ];

    for (original, members, rotate_key, expected) in cases {
        let request = single_rewrap_request(
            &key_ctx,
            build_rewrap_targets(&temp_dir, members),
            rotate_key,
            false,
        );
        let rewrapped =
            rewrap_file_content(&FileEncContent::new_unchecked(original.clone()), &request)
                .unwrap();
        assert_plan_master_key_matches_rewrap(original, &rewrapped, &request, expected);
    }
}
