// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for feature/rewrap/kv module (KV document rewrap operations).

use crate::feature::context::crypto::CryptoContext;
use crate::feature::context::crypto::SigningContext;
use crate::feature::envelope::suite::MasterKeyContinuity;
use crate::feature::envelope::unwrap::unwrap_master_key_for_kv_with_context;
use crate::feature::kv::decrypt::decrypt_kv_document_with_context;
use crate::feature::kv::encrypt::{encrypt_kv_map_with_wrap_mutation, EntryDisclosure};
use crate::feature::rewrap::kv::KV_RECIPIENT_ADDITION;
use crate::feature::rewrap::{plan_rewrap_for_wraps, rewrap_content, RewrapOptions, RewrapRequest};
use crate::feature::verify::kv::signature::verify_kv_content;
use crate::format::content::{EncContent, KvEncContent};
use crate::format::kv::document::parse_kv_document;
use crate::format::kv::dotenv::parse_dotenv;
use crate::format::schema::document::{parse_kv_entry_token_with_source, parse_kv_wrap_token};
use crate::format::token::TokenCodec;
use crate::model::kv_enc::entry::KvEntryValue;
use crate::model::kv_enc::header::KvWrap;
use crate::model::kv_enc::line::KvEncLine;
use crate::test_support::storage::keystore::storage::{list_kids, load_public_key};
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::{
    add_member_to_keystore, save_active_public_key_to_workspace, setup_member_key_context,
    setup_test_keystore_from_fixtures, update_active_private_key_expires_at,
};
use crate::test_utils::{ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE};
use std::collections::HashMap;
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
    workspace_root: Option<&std::path::Path>,
    rotate_key: bool,
    clear_disclosure_history: bool,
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
        rotate_key,
        clear_disclosure_history,
    }
}

fn rewrap_kv_content(
    content: &KvEncContent,
    request: &RewrapRequest<'_>,
) -> kapsaro_core::Result<String> {
    rewrap_content(&EncContent::KvEnc(content.clone()), request)
}

fn parse_wrap_from_content(content: &str) -> KvWrap {
    let wrap_token = content
        .lines()
        .find(|line| line.starts_with(":WRAP "))
        .unwrap()
        .strip_prefix(":WRAP ")
        .unwrap();
    parse_kv_wrap_token(wrap_token).unwrap()
}

fn recipient_handles_from_wrap(wrap: &KvWrap) -> Vec<&str> {
    wrap.wrap
        .iter()
        .map(|item| item.recipient_handle.as_str())
        .collect()
}

/// Decrypt every entry of kv-enc content as the given member.
fn decrypt_kv_values_as(
    content: &str,
    member_handle: &str,
    key_ctx: &CryptoContext,
) -> HashMap<String, String> {
    let verified = verify_kv_content(&KvEncContent::new_unchecked(content.to_string())).unwrap();
    decrypt_kv_document_with_context(&verified, member_handle, key_ctx)
        .unwrap()
        .value
        .into_iter()
        .map(|(key, value)| (key, String::from_utf8(value.to_vec()).unwrap()))
        .collect()
}

fn removed_recipient_handles_from_wrap(wrap: &KvWrap) -> Vec<&str> {
    wrap.removed_recipients
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|item| item.recipient_handle.as_str())
        .collect()
}

/// Encrypt a simple KV document for alice (single recipient).
fn encrypt_kv_for_alice(temp_dir: &TempDir, kid: &str, key_ctx: &CryptoContext) -> String {
    let keystore_root = temp_dir.path().join("keys");
    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, kid).unwrap();
    let members = build_verified_recipient_keys(std::slice::from_ref(&public_key));
    let kv_map = parse_dotenv("DATABASE_URL=postgres://localhost\n").unwrap();
    encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: kid,
            signer_pub: public_key.clone(),
        },
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap()
}

/// Encrypt a KV document for alice and bob (two recipients).
fn encrypt_kv_for_alice_and_bob(
    temp_dir: &TempDir,
    alice_kid: &str,
    bob_kid: &str,
    key_ctx: &CryptoContext,
) -> String {
    let keystore_root = temp_dir.path().join("keys");
    let alice_pub = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, alice_kid).unwrap();
    let bob_pub = load_public_key(&keystore_root, BOB_MEMBER_HANDLE, bob_kid).unwrap();
    let members = build_verified_recipient_keys(&[alice_pub.clone(), bob_pub]);
    let kv_map = parse_dotenv("DATABASE_URL=postgres://localhost\n").unwrap();
    encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: alice_kid,
            signer_pub: alice_pub,
        },
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap()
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
fn test_rewrap_kv_document_rotate_key() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");

    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, kid);

    let encrypted = encrypt_kv_for_alice(&temp_dir, kid, &key_ctx);

    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let result = rewrap_kv_content(&encrypted, &request);

    assert!(
        result.is_ok(),
        "rewrap with rotate_key must succeed: {:?}",
        result.err()
    );

    // Rotated content must be parseable and differ from original (new WRAP tokens)
    let rewrapped = result.unwrap();
    let doc = parse_kv_document(&rewrapped);
    assert!(
        doc.is_ok(),
        "rotated content must be parseable: {:?}",
        doc.err()
    );

    // WRAP tokens should differ because the master key was rotated
    let original_wrap: String = encrypted
        .as_str()
        .lines()
        .find(|l| l.starts_with(":WRAP "))
        .unwrap()
        .to_string();
    let rotated_wrap: String = rewrapped
        .lines()
        .find(|l| l.starts_with(":WRAP "))
        .unwrap()
        .to_string();
    assert_ne!(
        original_wrap, rotated_wrap,
        "WRAP token must change after key rotation"
    );
    let wrap = parse_wrap_from_content(&rewrapped);
    assert!(recipient_handles_from_wrap(&wrap).contains(&ALICE_MEMBER_HANDLE));
}

#[test]
fn test_rewrap_kv_succeeds_when_only_old_self_wrap_exists() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);

    let old_key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    let old_kid = old_key_ctx.kid().to_string();
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &old_kid);
    let encrypted = encrypt_kv_for_alice(&temp_dir, &old_kid, &old_key_ctx);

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

    let request = single_rewrap_request(&new_key_ctx, Some(temp_dir.path()), false, false);
    let before = encrypted.clone();
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let result = rewrap_kv_content(&encrypted, &request);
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
    let wrap_data = parse_wrap_from_content(&rewrapped);
    let alice_wrap = wrap_data
        .wrap
        .iter()
        .find(|wrap| wrap.recipient_handle == ALICE_MEMBER_HANDLE)
        .unwrap();
    assert_eq!(alice_wrap.kid, new_kid);
}

#[test]
fn test_rewrap_kv_add_recipient() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice only
    let encrypted = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);

    // Setup workspace with both alice and bob as active members
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);

    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let result = rewrap_kv_content(&encrypted, &request);

    assert!(
        result.is_ok(),
        "rewrap adding recipient must succeed: {:?}",
        result.err()
    );

    // Parse the rewrapped WRAP token to verify bob was added as a recipient
    let rewrapped = result.unwrap();
    let wrap_data = parse_wrap_from_content(&rewrapped);
    let recipient_handles = recipient_handles_from_wrap(&wrap_data);
    assert!(
        recipient_handles.contains(&BOB_MEMBER_HANDLE),
        "rewrapped WRAP must include bob as a recipient, got: {:?}",
        recipient_handles
    );
    assert!(
        recipient_handles.contains(&ALICE_MEMBER_HANDLE),
        "rewrapped WRAP must still include alice as a recipient, got: {:?}",
        recipient_handles
    );
}

#[test]
fn test_rewrap_kv_add_recipient_with_rotate_key_keeps_added_recipient() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice only
    let encrypted = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);

    // Setup workspace with both alice and bob as active members (adding bob)
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);

    // Add bob and rotate the master key in the same rewrap
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let rewrapped = rewrap_kv_content(&encrypted, &request).unwrap();

    let wrap = parse_wrap_from_content(&rewrapped);
    let recipient_handles = recipient_handles_from_wrap(&wrap);
    assert!(
        recipient_handles.contains(&BOB_MEMBER_HANDLE),
        "rotated WRAP must keep bob as a recipient, got: {:?}",
        recipient_handles
    );
    assert!(
        recipient_handles.contains(&ALICE_MEMBER_HANDLE),
        "rotated WRAP must keep alice as a recipient, got: {:?}",
        recipient_handles
    );

    let bob_key_ctx = setup_member_key_context(&temp_dir, BOB_MEMBER_HANDLE, Some(&bob_kid));
    let values = decrypt_kv_values_as(&rewrapped, BOB_MEMBER_HANDLE, &bob_key_ctx);
    assert_eq!(
        values.get("DATABASE_URL").map(String::as_str),
        Some("postgres://localhost"),
        "bob must be able to decrypt the rotated document"
    );
}

#[test]
fn test_rewrap_kv_remove_recipient_with_rotate_key_keeps_history() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let encrypted = encrypt_kv_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);

    // Setup workspace with only alice (bob removed)
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);

    // Remove bob and rotate the master key in the same rewrap
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let rewrapped = rewrap_kv_content(&encrypted, &request).unwrap();

    let wrap = parse_wrap_from_content(&rewrapped);
    let recipient_handles = recipient_handles_from_wrap(&wrap);
    assert!(recipient_handles.contains(&ALICE_MEMBER_HANDLE));
    assert!(!recipient_handles.contains(&BOB_MEMBER_HANDLE));

    let removed_recipient_handles = removed_recipient_handles_from_wrap(&wrap);
    assert!(
        removed_recipient_handles.contains(&BOB_MEMBER_HANDLE),
        "disclosure history must survive remove + rotate, got: {:?}",
        removed_recipient_handles
    );

    let values = decrypt_kv_values_as(&rewrapped, ALICE_MEMBER_HANDLE, &key_ctx);
    assert_eq!(
        values.get("DATABASE_URL").map(String::as_str),
        Some("postgres://localhost"),
        "alice must be able to decrypt the rewrapped document"
    );
}

#[test]
fn test_rewrap_kv_remove_recipient_updates_wrap_and_history() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let encrypted = encrypt_kv_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);

    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let rewrapped = rewrap_kv_content(&encrypted, &request).unwrap();

    let wrap = parse_wrap_from_content(&rewrapped);
    let recipient_handles = recipient_handles_from_wrap(&wrap);
    assert!(recipient_handles.contains(&ALICE_MEMBER_HANDLE));
    assert!(!recipient_handles.contains(&BOB_MEMBER_HANDLE));

    let removed_recipient_handles = removed_recipient_handles_from_wrap(&wrap);
    assert!(removed_recipient_handles.contains(&BOB_MEMBER_HANDLE));
}

#[test]
fn test_rewrap_kv_clear_disclosure_history() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice and bob
    let encrypted = encrypt_kv_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);

    // Setup workspace with only alice (bob removed) => removal creates disclosure history
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);

    let remove_request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let after_remove = rewrap_kv_content(&encrypted, &remove_request).unwrap();

    // Now rewrap again with clear_disclosure_history
    let clear_request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, true);
    let after_remove = KvEncContent::new_unchecked(after_remove);
    let result = rewrap_kv_content(&after_remove, &clear_request);

    assert!(
        result.is_ok(),
        "rewrap with clear_disclosure_history must succeed: {:?}",
        result.err()
    );

    // The cleared content should not contain removed_recipients
    let cleared = result.unwrap();
    assert!(
        !cleared.contains("removed_recipients"),
        "cleared content must not contain removed_recipients disclosure history"
    );
}

#[test]
fn test_rewrap_kv_invalid_signature_error() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");

    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, kid);

    let encrypted = encrypt_kv_for_alice(&temp_dir, kid, &key_ctx);

    // Tamper the :SIG line
    let tampered = encrypted
        .lines()
        .map(|line| {
            if line.starts_with(":SIG ") {
                ":SIG TAMPERED_INVALID_SIGNATURE_DATA".to_string()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let tampered = KvEncContent::new_unchecked(tampered);
    let result = rewrap_kv_content(&tampered, &request);

    assert!(
        result.is_err(),
        "rewrap_kv_document must fail on tampered signature"
    );
}

/// Extract disclosed flags from all KV entries in kv-enc content.
fn extract_disclosed_flags(content: &str) -> Vec<(String, bool)> {
    let doc = parse_kv_document(content).unwrap();
    doc.lines()
        .iter()
        .filter_map(|line| {
            if let KvEncLine::KV { key, token } = line {
                let entry: KvEntryValue =
                    parse_kv_entry_token_with_source(token, "KV entry token").unwrap();
                Some((key.clone(), entry.disclosed))
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn test_rewrap_kv_remove_recipient_sets_disclosed_true() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice and bob
    let encrypted = encrypt_kv_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);

    // Verify original entries have disclosed: false
    let original_flags = extract_disclosed_flags(&encrypted);
    assert!(
        original_flags.iter().all(|(_, d)| !d),
        "original entries must have disclosed: false"
    );

    // Setup workspace with only alice (bob removed)
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);

    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let rewrapped = rewrap_kv_content(&encrypted, &request).unwrap();

    // After removing bob, all entries must have disclosed: true
    let flags = extract_disclosed_flags(&rewrapped);
    assert!(
        !flags.is_empty(),
        "rewrapped content must contain KV entries"
    );
    for (key, disclosed) in &flags {
        assert!(
            *disclosed,
            "entry '{}' must have disclosed: true after recipient removal",
            key
        );
    }
}

#[test]
fn test_rewrap_kv_add_recipient_preserves_disclosed() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice only
    let encrypted = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);

    // Verify original entries have disclosed: false
    let original_flags = extract_disclosed_flags(&encrypted);
    assert!(
        original_flags.iter().all(|(_, d)| !d),
        "original entries must have disclosed: false"
    );

    // Setup workspace with both alice and bob as active members (adding bob)
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);

    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let rewrapped = rewrap_kv_content(&encrypted, &request).unwrap();

    // After adding bob (no removal), entries must preserve disclosed: false
    let flags = extract_disclosed_flags(&rewrapped);
    assert!(
        !flags.is_empty(),
        "rewrapped content must contain KV entries"
    );
    for (key, disclosed) in &flags {
        assert!(
            !*disclosed,
            "entry '{}' must have disclosed: false after add-only rewrap",
            key
        );
    }
}

#[test]
fn test_rewrap_kv_rotate_key_preserves_disclosed() {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");

    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, kid);

    let encrypted = encrypt_kv_for_alice(&temp_dir, kid, &key_ctx);

    // Verify original entries have disclosed: false
    let original_flags = extract_disclosed_flags(&encrypted);
    assert!(
        original_flags.iter().all(|(_, d)| !d),
        "original entries must have disclosed: false"
    );

    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let rewrapped = rewrap_kv_content(&encrypted, &request).unwrap();

    // After rotate-key without removal, entries must preserve disclosed: false
    let flags = extract_disclosed_flags(&rewrapped);
    assert!(!flags.is_empty(), "rotated content must contain KV entries");
    for (key, disclosed) in &flags {
        assert!(
            !*disclosed,
            "entry '{}' must have disclosed: false after rotate-key without removal",
            key
        );
    }
}

#[test]
fn test_rewrap_kv_remove_then_rotate_preserves_disclosed_true() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice and bob with two entries
    let keystore_root = temp_dir.path().join("keys");
    let alice_pub = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &alice_kid).unwrap();
    let bob_pub = load_public_key(&keystore_root, BOB_MEMBER_HANDLE, &bob_kid).unwrap();
    let members = build_verified_recipient_keys(&[alice_pub.clone(), bob_pub]);
    let kv_map = parse_dotenv("DATABASE_URL=postgres://localhost\nAPI_KEY=secret123\n").unwrap();
    let encrypted = encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: &alice_kid,
            signer_pub: alice_pub,
        },
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap();

    // Setup workspace with only alice (bob removed)
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);

    // Step 1: Remove bob (sets disclosed: true on all entries) + rotate key
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let rewrapped = rewrap_kv_content(&encrypted, &request).unwrap();

    // After remove + rotate, all entries must still have disclosed: true
    let flags = extract_disclosed_flags(&rewrapped);
    assert!(
        flags.len() >= 2,
        "rewrapped content must contain at least 2 KV entries, got {}",
        flags.len()
    );
    for (key, disclosed) in &flags {
        assert!(
            *disclosed,
            "entry '{}' must have disclosed: true after remove + rotate, but got false",
            key
        );
    }
}

#[test]
fn test_rewrap_kv_clear_disclosure_history_resets_disclosed_flags() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));

    // Encrypt for alice and bob with two entries
    let keystore_root = temp_dir.path().join("keys");
    let alice_pub = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &alice_kid).unwrap();
    let bob_pub = load_public_key(&keystore_root, BOB_MEMBER_HANDLE, &bob_kid).unwrap();
    let members = build_verified_recipient_keys(&[alice_pub.clone(), bob_pub]);
    let kv_map = parse_dotenv("DATABASE_URL=postgres://localhost\nAPI_KEY=secret123\n").unwrap();
    let encrypted = encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: &alice_kid,
            signer_pub: alice_pub,
        },
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap();

    // Setup workspace with only alice (bob removed)
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);

    // Step 1: Remove bob => disclosed: true on all entries, removed_recipients populated
    let remove_request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let after_remove = rewrap_kv_content(&encrypted, &remove_request).unwrap();

    // Verify disclosed: true after removal
    let flags_after_remove = extract_disclosed_flags(&after_remove);
    assert!(
        flags_after_remove.len() >= 2,
        "must have at least 2 entries"
    );
    for (key, disclosed) in &flags_after_remove {
        assert!(
            *disclosed,
            "entry '{}' must have disclosed: true after removal",
            key
        );
    }
    // Verify removed_recipients present by parsing the WRAP token
    let wrap_after_remove = parse_wrap_from_content(&after_remove);
    assert!(
        wrap_after_remove.removed_recipients.is_some(),
        "removed_recipients must be present after removal"
    );

    // Step 2: Clear disclosure history => disclosed: false, removed_recipients gone
    let clear_request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, true);
    let after_remove = KvEncContent::new_unchecked(after_remove);
    let after_clear = rewrap_kv_content(&after_remove, &clear_request).unwrap();

    // Verify all entries have disclosed: false (field omitted)
    let flags_after_clear = extract_disclosed_flags(&after_clear);
    assert!(
        flags_after_clear.len() >= 2,
        "must have at least 2 entries after clear"
    );
    for (key, disclosed) in &flags_after_clear {
        assert!(
            !*disclosed,
            "entry '{}' must have disclosed: false after clear_disclosure_history",
            key
        );
    }

    // Verify removed_recipients is gone by parsing the WRAP token
    let wrap_after_clear = parse_wrap_from_content(&after_clear);
    assert!(
        wrap_after_clear.removed_recipients.is_none(),
        "removed_recipients must be None after clear_disclosure_history"
    );

    // Verify the cleared content is still valid (parseable and verifiable)
    let doc = parse_kv_document(&after_clear);
    assert!(
        doc.is_ok(),
        "cleared content must be parseable: {:?}",
        doc.err()
    );
}

/// The content key a remaining recipient opens, read off its own wrap.
fn open_master_key(content: &str, key_ctx: &CryptoContext) -> Vec<u8> {
    open_master_key_as(content, ALICE_MEMBER_HANDLE, key_ctx)
}

fn open_master_key_as(content: &str, member_handle: &str, key_ctx: &CryptoContext) -> Vec<u8> {
    let document = parse_kv_document(content).unwrap();
    unwrap_master_key_for_kv_with_context(
        &document.head().sid,
        &document.wrap().wrap,
        member_handle,
        key_ctx,
    )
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
        token_codec: Some(TokenCodec::JsonJcs),
    };
    let wraps = parse_wrap_from_content(before).wrap;
    let plan = plan_rewrap_for_wraps(
        &wraps,
        &request.target_members,
        KV_RECIPIENT_ADDITION,
        &options,
    );
    assert_eq!(plan.master_key(), expected);

    let key_ctx = request.key_ctx;
    let master_key_changed = open_master_key(before, key_ctx) != open_master_key(after, key_ctx);
    assert_eq!(master_key_changed, expected == MasterKeyContinuity::Rotated);
}

#[test]
fn test_rewrap_kv_master_key_follows_the_plan() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);
    let alice_only = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);
    let alice_and_bob = encrypt_kv_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);
    let rewrap_and_check = |original: &String, rotate_key, expected| {
        let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), rotate_key, false);
        let rewrapped =
            rewrap_kv_content(&KvEncContent::new_unchecked(original.clone()), &request).unwrap();
        assert_plan_master_key_matches_rewrap(original, &rewrapped, &request, expected);
    };

    rewrap_and_check(&alice_only, false, MasterKeyContinuity::Rotated);
    rewrap_and_check(&alice_only, true, MasterKeyContinuity::Rotated);
    rewrap_and_check(&alice_and_bob, false, MasterKeyContinuity::Kept);

    fs::remove_file(temp_dir.path().join("members/active/bob@example.com.json")).unwrap();
    rewrap_and_check(&alice_and_bob, false, MasterKeyContinuity::Rotated);
}

/// A document for alice whose entries carry the given disclosed flags.
fn encrypt_kv_for_alice_with_flags(
    temp_dir: &TempDir,
    alice_kid: &str,
    key_ctx: &CryptoContext,
    flags: &HashMap<String, bool>,
) -> String {
    let keystore_root = temp_dir.path().join("keys");
    let alice_pub = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, alice_kid).unwrap();
    let members = build_verified_recipient_keys(std::slice::from_ref(&alice_pub));
    let kv_map = parse_dotenv("OPEN_ENTRY=one\nCLOSED_ENTRY=two\n").unwrap();
    encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &members,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: alice_kid,
            signer_pub: alice_pub,
        },
        TokenCodec::JsonJcs,
        EntryDisclosure::PerEntry(flags),
        |_| Ok(()),
    )
    .unwrap()
}

/// A document in which bob was removed once and both members are active again.
fn setup_removed_then_readdable() -> (TempDir, String, String, CryptoContext, String) {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let both = encrypt_kv_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);
    let removed = rewrap_kv_content(&KvEncContent::new_unchecked(both), &request).unwrap();
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);
    (temp_dir, alice_kid, bob_kid, key_ctx, removed)
}

#[test]
fn test_rewrap_kv_add_recipient_gives_the_new_member_only_a_new_master_key() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let before = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);

    let after = rewrap_kv_content(&KvEncContent::new_unchecked(before.clone()), &request).unwrap();

    let bob_key_ctx = setup_member_key_context(&temp_dir, BOB_MEMBER_HANDLE, Some(&bob_kid));
    let values = decrypt_kv_values_as(&after, BOB_MEMBER_HANDLE, &bob_key_ctx);
    assert_eq!(
        values.get("DATABASE_URL").map(String::as_str),
        Some("postgres://localhost")
    );
    assert_ne!(
        open_master_key(&before, &key_ctx),
        open_master_key_as(&after, BOB_MEMBER_HANDLE, &bob_key_ctx),
        "the master key bob receives must differ from the one earlier versions use"
    );
}

#[test]
fn test_rewrap_kv_add_recipient_rewrites_wraps_under_the_current_kids() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let before = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);

    let after = rewrap_kv_content(&KvEncContent::new_unchecked(before), &request).unwrap();

    let wrap = parse_wrap_from_content(&after);
    let kid_of = |handle: &str| {
        wrap.wrap
            .iter()
            .find(|item| item.recipient_handle == handle)
            .map(|item| item.kid.to_string())
    };
    assert_eq!(kid_of(ALICE_MEMBER_HANDLE), Some(alice_kid));
    assert_eq!(kid_of(BOB_MEMBER_HANDLE), Some(bob_kid));
}

#[test]
fn test_rewrap_kv_add_recipient_keeps_removed_recipients() {
    let (temp_dir, _alice_kid, _bob_kid, key_ctx, removed) = setup_removed_then_readdable();
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);

    let added = rewrap_kv_content(&KvEncContent::new_unchecked(removed), &request).unwrap();

    let wrap = parse_wrap_from_content(&added);
    assert_eq!(
        removed_recipient_handles_from_wrap(&wrap),
        [BOB_MEMBER_HANDLE]
    );
    assert!(recipient_handles_from_wrap(&wrap).contains(&BOB_MEMBER_HANDLE));
}

#[test]
fn test_rewrap_kv_rotate_key_alone_keeps_removed_recipients() {
    let (temp_dir, _alice_kid, _bob_kid, key_ctx, removed) = setup_removed_then_readdable();
    fs::remove_file(temp_dir.path().join("members/active/bob@example.com.json")).unwrap();
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);

    let rotated = rewrap_kv_content(&KvEncContent::new_unchecked(removed), &request).unwrap();

    let wrap = parse_wrap_from_content(&rotated);
    assert_eq!(
        removed_recipient_handles_from_wrap(&wrap),
        [BOB_MEMBER_HANDLE]
    );
}

fn mixed_flags() -> HashMap<String, bool> {
    [
        ("OPEN_ENTRY".to_string(), true),
        ("CLOSED_ENTRY".to_string(), false),
    ]
    .into()
}

fn flags_of(content: &str) -> HashMap<String, bool> {
    extract_disclosed_flags(content).into_iter().collect()
}

#[test]
fn test_rewrap_kv_add_recipient_keeps_each_entry_disclosed_flag() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let before = encrypt_kv_for_alice_with_flags(&temp_dir, &alice_kid, &key_ctx, &mixed_flags());
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);

    let after = rewrap_kv_content(&KvEncContent::new_unchecked(before), &request).unwrap();

    assert_eq!(flags_of(&after), mixed_flags());
}

#[test]
fn test_rewrap_kv_rotate_key_alone_keeps_each_entry_disclosed_flag() {
    let (temp_dir, alice_kid, _bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let before = encrypt_kv_for_alice_with_flags(&temp_dir, &alice_kid, &key_ctx, &mixed_flags());
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);

    let after = rewrap_kv_content(&KvEncContent::new_unchecked(before), &request).unwrap();

    assert_eq!(flags_of(&after), mixed_flags());
}

/// The identity a rewrap keeps: sid and creation time stay, the update time does not go back.
fn assert_identity_kept(before: &str, after: &str) {
    let before = parse_kv_document(before).unwrap().head().clone();
    let after = parse_kv_document(after).unwrap().head().clone();
    assert_eq!(after.sid, before.sid);
    assert_eq!(after.created_at, before.created_at);
    assert!(after.updated_at >= before.updated_at);
}

#[test]
fn test_rewrap_kv_regeneration_keeps_sid_and_created_at_when_adding() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let before = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    setup_workspace_members(&temp_dir, BOB_MEMBER_HANDLE, &bob_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);

    let after = rewrap_kv_content(&KvEncContent::new_unchecked(before.clone()), &request).unwrap();

    assert_identity_kept(&before, &after);
}

#[test]
fn test_rewrap_kv_regeneration_keeps_sid_and_created_at_when_removing() {
    let (temp_dir, alice_kid, bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let before = encrypt_kv_for_alice_and_bob(&temp_dir, &alice_kid, &bob_kid, &key_ctx);
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), false, false);

    let after = rewrap_kv_content(&KvEncContent::new_unchecked(before.clone()), &request).unwrap();

    assert_identity_kept(&before, &after);
}

#[test]
fn test_rewrap_kv_regeneration_keeps_sid_and_created_at_when_rotating() {
    let (temp_dir, alice_kid, _bob_kid) = setup_two_member_keystore();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&alice_kid));
    let before = encrypt_kv_for_alice(&temp_dir, &alice_kid, &key_ctx);
    setup_workspace_members(&temp_dir, ALICE_MEMBER_HANDLE, &alice_kid);
    let request = single_rewrap_request(&key_ctx, Some(temp_dir.path()), true, false);

    let after = rewrap_kv_content(&KvEncContent::new_unchecked(before.clone()), &request).unwrap();

    assert_identity_kept(&before, &after);
    assert_ne!(
        open_master_key(&before, &key_ctx),
        open_master_key(&after, &key_ctx)
    );
}
