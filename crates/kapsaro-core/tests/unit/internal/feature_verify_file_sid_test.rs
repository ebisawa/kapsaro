// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the sid consistency check of file-enc verification.
//!
//! The document is re-signed after the payload sid is changed, so the signature is
//! valid and only the sid consistency is at fault.

use crate::feature::context::crypto::{CryptoContext, SigningContext};
use crate::feature::encrypt::file::encrypt_file_document;
use crate::feature::envelope::key_schedule::FileKeySchedule;
use crate::feature::envelope::signature::sign_file_document;
use crate::feature::envelope::unwrap::unwrap_master_key_for_file_with_context;
use crate::feature::rewrap::{rewrap_content, RewrapRequest};
use crate::feature::verify::file::{verify_file_document, verify_file_document_report};
use crate::format::content::{EncContent, FileEncContent};
use crate::model::file_enc::FileEncDocument;
use crate::test_support::storage::keystore::storage::{list_kids, load_public_key};
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::{
    setup_member_key_context, setup_test_keystore_from_fixtures, ALICE_MEMBER_HANDLE,
};
use tempfile::TempDir;

/// Encrypt for alice, change the payload sid, and sign the result with alice's key.
fn build_signed_document_with_sid_mismatch() -> (FileEncDocument, CryptoContext, TempDir, String) {
    let temp_dir = setup_test_keystore_from_fixtures(ALICE_MEMBER_HANDLE);
    let keystore_root = temp_dir.path().join("keys");
    let kid = list_kids(&keystore_root, ALICE_MEMBER_HANDLE)
        .unwrap()
        .first()
        .unwrap()
        .clone();
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, Some(&kid));
    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
    let recipients = build_verified_recipient_keys(std::slice::from_ref(&public_key));

    let mut document = encrypt_file_document(
        b"secret",
        &[ALICE_MEMBER_HANDLE.to_string()],
        &recipients,
        &SigningContext {
            signing_key: key_ctx.signing_key(),
            signer_kid: &kid,
            signer_pub: public_key.clone(),
        },
    )
    .unwrap();

    let verified = verify_file_document(&document).unwrap();
    let master_key =
        unwrap_master_key_for_file_with_context(&verified, ALICE_MEMBER_HANDLE, &key_ctx)
            .unwrap()
            .value;
    document.protected.payload.protected.sid = uuid::Uuid::new_v4();
    let mac_key = FileKeySchedule::extract(&master_key, &document.protected.sid)
        .unwrap()
        .derive_mac_key()
        .unwrap();
    document.signature = sign_file_document(
        &document.protected,
        &mac_key,
        key_ctx.signing_key(),
        &kid,
        public_key,
    )
    .unwrap();
    (document, key_ctx, temp_dir, kid)
}

#[test]
fn test_verify_file_document_rejects_sid_mismatch_with_valid_signature() {
    let (document, _key_ctx, _temp_dir, _kid) = build_signed_document_with_sid_mismatch();

    let error = verify_file_document(&document).unwrap_err();

    assert_eq!(error.rule(), Some("E_SCHEMA_INVALID"), "{error}");
    assert!(
        error.to_string().contains("sid"),
        "unexpected error: {error}"
    );
}

#[test]
fn test_verify_file_document_report_fails_on_sid_mismatch_with_valid_signature() {
    let (document, _key_ctx, _temp_dir, _kid) = build_signed_document_with_sid_mismatch();

    let report = verify_file_document_report(&document);

    assert!(!report.verified);
    assert!(
        report.message.contains("SID mismatch"),
        "unexpected message: {}",
        report.message
    );
}

#[test]
fn test_rewrap_file_content_rejects_sid_mismatch_with_valid_signature() {
    let (document, key_ctx, temp_dir, kid) = build_signed_document_with_sid_mismatch();
    let keystore_root = temp_dir.path().join("keys");
    let public_key = load_public_key(&keystore_root, ALICE_MEMBER_HANDLE, &kid).unwrap();
    let request = RewrapRequest {
        member_handle: ALICE_MEMBER_HANDLE,
        key_ctx: &key_ctx,
        target_members: build_verified_recipient_keys(std::slice::from_ref(&public_key)),
        rotate_key: false,
        clear_disclosure_history: false,
    };
    let content = FileEncContent::new_unchecked(serde_json::to_string(&document).unwrap());

    let error = rewrap_content(&EncContent::FileEnc(content), &request).unwrap_err();

    assert_eq!(error.rule(), Some("E_SCHEMA_INVALID"), "{error}");
}
