// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for feature/kv module
//!
//! Tests for KV operations (get/set/unset/list).

use crate::crypto::kem::{generate_keypair, KemKeyKind};
use crate::feature::context::crypto::SigningContext;
use crate::feature::kv::decrypt::decrypt_kv_single_entry_with_context;
use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
use crate::feature::kv::mutate::{
    set_kv_entry_with_recipients, unset_kv_entry_with_recipients, KvRecipientSnapshot,
    KvWriteContext,
};
use crate::feature::kv::types::KvInputEntry;
use crate::feature::verify::kv::signature::verify_kv_content;
use crate::format::content::KvEncContent;
use crate::format::kv::document::parse_kv_document;
use crate::format::kv::enc::canonical::extract_recipients_from_wrap;
use crate::format::token::TokenCodec;
use crate::io::workspace::members::test_support::{list_active_member_handles, load_member_files};
use crate::test_support::storage::keystore::storage::{list_kids, load_public_key};
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::ALICE_MEMBER_HANDLE;
use crate::test_utils::{
    setup_member_key_context, setup_test_keystore_from_fixtures, setup_test_workspace_from_fixtures,
};
use tempfile::TempDir;

fn build_test_kv_enc_content(
    temp_dir: &TempDir,
    kv_map: &std::collections::HashMap<String, String>,
) -> String {
    let keystore_root = temp_dir.path().join("keys");

    // Get public key from keystore first
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, kid).unwrap();

    // Load CryptoContext to get signing key
    let key_ctx = setup_member_key_context(temp_dir, ALICE_MEMBER_HANDLE, Some(kid));
    let signer_pub = public_key.clone();
    let members = vec![public_key];
    let verified_members = build_verified_recipient_keys(&members);

    let signing = SigningContext {
        signing_key: key_ctx.signing_key(),
        signer_kid: kid,
        signer_pub,
    };
    encrypt_kv_map_with_wrap_mutation(
        kv_map,
        &verified_members,
        &signing,
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap()
}

fn decrypt_kv_value(
    content: &KvEncContent,
    member_handle: &str,
    key_ctx: &crate::feature::context::crypto::CryptoContext,
    key: &str,
) -> kapsaro_core::Result<String> {
    let verified = verify_kv_content(content)?;
    let value = decrypt_kv_single_entry_with_context(&verified, member_handle, key_ctx, key)?.value;
    String::from_utf8(value.to_vec()).map_err(|e| {
        kapsaro_core::Error::build_parse_error_with_source(
            format!("Invalid UTF-8 in decrypted value: {}", e),
            e,
        )
    })
}

fn build_recipient_snapshot(
    workspace_root: &std::path::Path,
) -> kapsaro_core::Result<KvRecipientSnapshot> {
    let member_handles = list_active_member_handles(workspace_root)?;
    let public_keys = load_member_files(workspace_root, &member_handles)?;
    let verified_members =
        crate::feature::verify::public_key::verify_recipient_public_keys(&public_keys)?;
    Ok(KvRecipientSnapshot {
        member_handles,
        verified_members,
    })
}

fn set_kv_entry(
    existing_content: Option<&KvEncContent>,
    entries: &[(String, String)],
    workspace_root: &std::path::Path,
    ctx: &KvWriteContext<'_>,
) -> kapsaro_core::Result<KvEncContent> {
    let recipients = build_recipient_snapshot(workspace_root)?;
    let entries = entries
        .iter()
        .map(|(key, value)| KvInputEntry::new(key.clone(), value.clone()))
        .collect::<Vec<_>>();
    set_kv_entry_with_recipients(existing_content, &entries, &recipients, ctx)
}

fn unset_kv_entry(
    content: &KvEncContent,
    key: &str,
    workspace_root: &std::path::Path,
    ctx: &KvWriteContext<'_>,
) -> kapsaro_core::Result<String> {
    let recipients = build_recipient_snapshot(workspace_root)?;
    unset_kv_entry_with_recipients(content, key, &recipients, ctx)
}

#[test]
fn test_list_kv_keys_uses_production_query() {
    for entries in [
        vec![],
        vec![
            ("DATABASE_URL", "postgres://localhost"),
            ("API_KEY", "secret123"),
        ],
    ] {
        let values = entries
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        let home = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
        let encrypted = build_test_kv_enc_content(&home, &values);
        let content = KvEncContent::new_unchecked(encrypted);
        let keys = crate::feature::kv::query::list_kv_keys_with_disclosed(&content).unwrap();
        let mut expected = entries.iter().map(|(key, _)| *key).collect::<Vec<_>>();
        expected.sort();
        assert_eq!(
            keys.iter()
                .map(|entry| entry.key.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(keys.iter().all(|entry| !entry.disclosed));
    }
}

#[test]
fn test_decrypt_kv_value() {
    let mut kv_map = std::collections::HashMap::new();
    kv_map.insert(
        "DATABASE_URL".to_string(),
        "postgres://localhost".to_string(),
    );
    kv_map.insert("API_KEY".to_string(), "secret123".to_string());

    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let encrypted = build_test_kv_enc_content(&temp_dir, &kv_map);

    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    // Get value
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let value =
        decrypt_kv_value(&encrypted, ALICE_MEMBER_HANDLE, &key_ctx, "DATABASE_URL").unwrap();

    assert_eq!(value, "postgres://localhost");
}

#[test]
fn test_decrypt_kv_value_not_found() {
    let mut kv_map = std::collections::HashMap::new();
    kv_map.insert(
        "DATABASE_URL".to_string(),
        "postgres://localhost".to_string(),
    );

    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let encrypted = build_test_kv_enc_content(&temp_dir, &kv_map);

    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    // Get non-existent value
    let encrypted = KvEncContent::new_unchecked(encrypted);
    let result = decrypt_kv_value(&encrypted, ALICE_MEMBER_HANDLE, &key_ctx, "NONEXISTENT");

    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("not found"));
}

#[test]
fn test_set_kv_entry_new_file() {
    let (temp_dir, workspace_dir) = setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE]);
    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    // Set context
    let mut ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);
    ctx.token_codec = Some(TokenCodec::JsonJcs);

    // Set new key-value pair (new file)
    let entries = vec![(
        "DATABASE_URL".to_string(),
        "postgres://localhost".to_string(),
    )];
    let result = set_kv_entry(
        None, // No existing content
        &entries,
        &workspace_dir,
        &ctx,
    )
    .unwrap();

    // Verify result
    assert!(result.as_str().contains("DATABASE_URL"));
    let wrap = parse_kv_document(result.as_str()).unwrap().wrap;
    assert_eq!(
        extract_recipients_from_wrap(&wrap),
        vec![ALICE_MEMBER_HANDLE.to_string()]
    );
}

#[test]
fn test_set_kv_entry_existing_file() {
    // Create existing encrypted content
    let mut kv_map = std::collections::HashMap::new();
    kv_map.insert("API_KEY".to_string(), "secret123".to_string());

    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let existing_content = build_test_kv_enc_content(&temp_dir, &kv_map);

    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    // Set context
    let ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);

    // Set new key-value pair (existing file - workspace_root not used for recipient lookup)
    let entries = vec![(
        "DATABASE_URL".to_string(),
        "postgres://localhost".to_string(),
    )];
    let existing_content = KvEncContent::new_unchecked(existing_content);
    let workspace_dir = temp_dir.path().join("workspace");
    let result = set_kv_entry(Some(&existing_content), &entries, &workspace_dir, &ctx).unwrap();

    // Verify result contains both keys
    assert!(result.as_str().contains("DATABASE_URL"));
    assert!(result.as_str().contains("API_KEY"));
}

#[test]
fn test_unset_kv_entry() {
    // Create existing encrypted content
    let mut kv_map = std::collections::HashMap::new();
    kv_map.insert(
        "DATABASE_URL".to_string(),
        "postgres://localhost".to_string(),
    );
    kv_map.insert("API_KEY".to_string(), "secret123".to_string());

    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let existing_content = build_test_kv_enc_content(&temp_dir, &kv_map);

    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    // Unset context
    let ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);

    // Unset key
    let existing_content = KvEncContent::new_unchecked(existing_content);
    let result = unset_kv_entry(
        &existing_content,
        "API_KEY",
        &temp_dir.path().join("workspace"),
        &ctx,
    )
    .unwrap();

    // Verify result doesn't contain removed key
    assert!(!result.contains("API_KEY"));
    assert!(result.contains("DATABASE_URL"));
}

#[test]
fn test_unset_kv_entry_not_found() {
    // Create existing encrypted content
    let mut kv_map = std::collections::HashMap::new();
    kv_map.insert(
        "DATABASE_URL".to_string(),
        "postgres://localhost".to_string(),
    );

    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let existing_content = build_test_kv_enc_content(&temp_dir, &kv_map);

    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    // Unset context
    let ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);

    // Unset non-existent key
    let existing_content = KvEncContent::new_unchecked(existing_content);
    let result = unset_kv_entry(
        &existing_content,
        "NONEXISTENT",
        &temp_dir.path().join("workspace"),
        &ctx,
    );

    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("not found"));
}

#[test]
fn test_set_kv_entry_multiple_entries_new_file() {
    let (temp_dir, workspace_dir) = setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE]);
    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    let mut ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);
    ctx.token_codec = Some(TokenCodec::JsonJcs);

    let entries = vec![
        (
            "DATABASE_URL".to_string(),
            "postgres://localhost".to_string(),
        ),
        ("API_KEY".to_string(), "secret123".to_string()),
        ("APP_SECRET".to_string(), "my_secret".to_string()),
    ];
    let result = set_kv_entry(None, &entries, &workspace_dir, &ctx).unwrap();

    assert!(result.as_str().contains("DATABASE_URL"));
    assert!(result.as_str().contains("API_KEY"));
    assert!(result.as_str().contains("APP_SECRET"));
    let wrap = parse_kv_document(result.as_str()).unwrap().wrap;
    assert_eq!(
        extract_recipients_from_wrap(&wrap),
        vec![ALICE_MEMBER_HANDLE.to_string()]
    );
}

#[test]
fn test_set_kv_entry_multiple_entries_existing_file() {
    // Create existing encrypted content with one key
    let mut kv_map = std::collections::HashMap::new();
    kv_map.insert("EXISTING_KEY".to_string(), "existing_value".to_string());

    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let existing_content = build_test_kv_enc_content(&temp_dir, &kv_map);

    let keystore_root = temp_dir.path().join("keys");
    let kids = list_kids(&keystore_root, ALICE_MEMBER_HANDLE).unwrap();
    let kid = kids.first().unwrap();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(kid));

    let ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);

    let new_entries = vec![
        ("NEW_KEY_1".to_string(), "value1".to_string()),
        ("NEW_KEY_2".to_string(), "value2".to_string()),
    ];
    let existing_content = KvEncContent::new_unchecked(existing_content);
    let workspace_dir = temp_dir.path().join("workspace");
    let result = set_kv_entry(Some(&existing_content), &new_entries, &workspace_dir, &ctx).unwrap();

    // Verify result contains both existing and new keys
    assert!(result.as_str().contains("EXISTING_KEY"));
    assert!(result.as_str().contains("NEW_KEY_1"));
    assert!(result.as_str().contains("NEW_KEY_2"));
}

#[test]
fn test_set_kv_entry_existing_file_uses_current_workspace_recipients() {
    let (temp_dir, workspace_dir) =
        setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE, "bob@example.com"]);
    let keystore_root = temp_dir.path().join("keys");
    let kid = list_kids(&keystore_root, ALICE_MEMBER_HANDLE)
        .unwrap()
        .first()
        .unwrap()
        .clone();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
    let existing_content = KvEncContent::new_unchecked(build_test_kv_enc_content(
        &temp_dir,
        &std::collections::HashMap::from([("API_KEY".to_string(), "secret123".to_string())]),
    ));
    let recipients = build_recipient_snapshot(&workspace_dir).unwrap();
    let ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);

    let result = set_kv_entry_with_recipients(
        Some(&existing_content),
        &[KvInputEntry::new("DATABASE_URL", "postgres://localhost")],
        &recipients,
        &ctx,
    )
    .unwrap();

    let wrap = parse_kv_document(result.as_str()).unwrap().wrap;
    let mut recipient_handles = wrap
        .wrap
        .iter()
        .map(|item| item.recipient_handle.clone())
        .collect::<Vec<_>>();
    recipient_handles.sort();
    assert_eq!(
        recipient_handles,
        vec![
            ALICE_MEMBER_HANDLE.to_string(),
            "bob@example.com".to_string()
        ]
    );
}

#[test]
fn test_unset_kv_entry_existing_file_uses_current_workspace_recipients() {
    let (temp_dir, workspace_dir) =
        setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE, "bob@example.com"]);
    let keystore_root = temp_dir.path().join("keys");
    let kid = list_kids(&keystore_root, ALICE_MEMBER_HANDLE)
        .unwrap()
        .first()
        .unwrap()
        .clone();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
    let existing_content = KvEncContent::new_unchecked(build_test_kv_enc_content(
        &temp_dir,
        &std::collections::HashMap::from([("API_KEY".to_string(), "secret123".to_string())]),
    ));
    let recipients = build_recipient_snapshot(&workspace_dir).unwrap();
    let ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);

    let result =
        unset_kv_entry_with_recipients(&existing_content, "API_KEY", &recipients, &ctx).unwrap();

    let wrap = parse_kv_document(&result).unwrap().wrap;
    let mut recipient_handles = wrap
        .wrap
        .iter()
        .map(|item| item.recipient_handle.clone())
        .collect::<Vec<_>>();
    recipient_handles.sort();
    assert_eq!(
        recipient_handles,
        vec![
            ALICE_MEMBER_HANDLE.to_string(),
            "bob@example.com".to_string()
        ]
    );
}

#[test]
fn test_set_kv_entry_new_file_uses_recipients_snapshot_not_pub_key_source() {
    let (temp_dir, workspace_dir) =
        setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE, "bob@example.com"]);
    let keystore_root = temp_dir.path().join("keys");
    let kid = list_kids(&keystore_root, ALICE_MEMBER_HANDLE)
        .unwrap()
        .first()
        .unwrap()
        .clone();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
    std::fs::remove_dir_all(keystore_root.join("bob@example.com")).unwrap();
    let recipients = build_recipient_snapshot(&workspace_dir).unwrap();
    let mut ctx = KvWriteContext::new(ALICE_MEMBER_HANDLE, &key_ctx);
    ctx.token_codec = Some(TokenCodec::JsonJcs);

    let result = set_kv_entry_with_recipients(
        None,
        &[KvInputEntry::new("DATABASE_URL", "postgres://localhost")],
        &recipients,
        &ctx,
    )
    .unwrap();

    let wrap = parse_kv_document(result.as_str()).unwrap().wrap;
    let mut recipient_handles = wrap
        .wrap
        .iter()
        .map(|item| item.recipient_handle.clone())
        .collect::<Vec<_>>();
    recipient_handles.sort();
    assert_eq!(
        recipient_handles,
        vec![
            ALICE_MEMBER_HANDLE.to_string(),
            "bob@example.com".to_string()
        ]
    );
}

/// The `:WRAP` token of 1000 X-Wing recipients is far past 1 MiB, and the document
/// must still be written, parsed back and opened by one of them.
#[test]
fn test_kv_document_for_1000_x_wing_recipients_round_trips() {
    use crate::format::kem_key::encode_kem_public_key;
    use crate::test_support::storage::keystore::active::load_active_kid;
    use crate::test_utils::keygen_helpers::build_dummy_public_key;
    use crate::test_utils::{build_expiring_soon_timestamp, update_active_private_key_expires_at};

    const RECIPIENT_COUNT: usize = 1000;
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    update_active_private_key_expires_at(
        temp_dir.path(),
        ALICE_MEMBER_HANDLE,
        &build_expiring_soon_timestamp(365),
    );
    let keystore_root = temp_dir.path().join("keys");
    let kid = load_active_kid(ALICE_MEMBER_HANDLE, &keystore_root)
        .unwrap()
        .expect("the generated key is active");
    let alice = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
    let mut members = vec![alice.clone()];
    for index in 1..RECIPIENT_COUNT {
        let mut member = build_dummy_public_key(&format!("{index:032X}"));
        member.protected.subject_handle = format!("user{index}@example.com");
        let (_, public) = generate_keypair(KemKeyKind::XWing).unwrap();
        member.protected.keys.kem = encode_kem_public_key(&public);
        members.push(member);
    }
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
    let signing = SigningContext {
        signing_key: key_ctx.signing_key(),
        signer_kid: &kid,
        signer_pub: alice,
    };
    let kv_map = std::collections::HashMap::from([("API_KEY".to_string(), "secret".to_string())]);

    let encrypted = encrypt_kv_map_with_wrap_mutation(
        &kv_map,
        &build_verified_recipient_keys(&members),
        &signing,
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap();

    let wrap_line = encrypted
        .lines()
        .find(|line| line.starts_with(":WRAP"))
        .expect("the document has a wrap line");
    assert!(wrap_line.len() > 1024 * 1024, "{}", wrap_line.len());
    let content = KvEncContent::new_unchecked(encrypted);
    assert_eq!(
        decrypt_kv_value(&content, ALICE_MEMBER_HANDLE, &key_ctx, "API_KEY").unwrap(),
        "secret"
    );
}
