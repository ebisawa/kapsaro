// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::{
    format_key_export_summary_lines, format_key_list_lines, is_online_verification_verified,
};
use crate::cli::common::output::key::view::{
    CompleteKeyInfoView, KeyInfoView, KeyListView, KeyMemberView,
};
use crate::cli::common::output::text::layout::{format_kid_display_text, KidDisplayFallback};
use kapsaro_core::api::key::types::{KemAlgorithm, KeyAlgorithms, SignatureAlgorithm};
use kapsaro_core::api::online::OnlineVerificationStatus;
use std::path::PathBuf;

#[test]
fn test_display_kid_or_raw_formats_valid_kid() {
    assert_eq!(
        format_kid_display_text("KAD1AAAA1111BBBB2222CCCC3333DDDD", KidDisplayFallback::Raw),
        "KAD1-AAAA-1111-BBBB-2222-CCCC-3333-DDDD"
    );
}

#[test]
fn test_display_kid_or_raw_keeps_invalid_kid() {
    assert_eq!(
        format_kid_display_text("not-a-kid", KidDisplayFallback::Raw),
        "not-a-kid"
    );
}

#[test]
fn test_is_online_verification_verified_only_accepts_verified_status() {
    assert!(is_online_verification_verified(
        OnlineVerificationStatus::Verified
    ));
    assert!(!is_online_verification_verified(
        OnlineVerificationStatus::NotConfigured
    ));
    assert!(!is_online_verification_verified(
        OnlineVerificationStatus::Failed
    ));
}

#[test]
fn test_format_key_list_lines_keeps_long_member_handles_and_kids_inline() {
    let member_handle = format!("{}@example.com", "release.engineering.".repeat(4));
    let raw_kid = "invalid-kid-fragment".repeat(8);
    let view = KeyListView {
        entries: vec![KeyMemberView {
            member_handle: &member_handle,
            keys: vec![KeyInfoView::Complete(CompleteKeyInfoView {
                kid: &raw_kid,
                member_handle: &member_handle,
                created_at: Some("2026-05-01T00:00:00Z"),
                expires_at: "2027-05-01T00:00:00Z",
                active: true,
                format: "kapsaro-public-key-v5",
                algorithms: KeyAlgorithms {
                    kem: KemAlgorithm::XWing,
                    sig: SignatureAlgorithm::MlDsa65Ed25519,
                },
            })],
        }],
        total_keys: 1,
    };

    let lines = format_key_list_lines(&view, true);
    let rendered = lines.join("\n");

    assert!(rendered.contains(&member_handle));
    assert!(rendered.contains(&raw_kid));
}

#[test]
fn test_format_key_export_summary_lines_keeps_long_paths_inline() {
    let member_handle = format!("{}@example.com", "release.engineering.".repeat(4));
    let raw_kid = "invalid-kid-fragment".repeat(8);
    let path = PathBuf::from(format!(
        "target/{}public-key.json",
        "very-long-directory-name/".repeat(8)
    ));

    let lines = format_key_export_summary_lines(&member_handle, &raw_kid, &path);
    let rendered = lines.join("\n");

    assert!(rendered.contains(&member_handle));
    assert!(rendered.contains(&raw_kid));
    assert!(rendered.contains(path.to_string_lossy().as_ref()));
}

#[test]
fn test_format_key_list_lines_omits_the_created_field_when_the_key_has_no_timestamp() {
    let view = KeyListView {
        entries: vec![KeyMemberView {
            member_handle: "alice@example.com",
            keys: vec![KeyInfoView::Complete(CompleteKeyInfoView {
                created_at: None,
                ..complete_key_view(KemAlgorithm::XWing, SignatureAlgorithm::MlDsa65Ed25519)
            })],
        }],
        total_keys: 1,
    };

    let rendered = format_key_list_lines(&view, true).join("\n");

    assert!(
        !rendered.contains("Created"),
        "a key without a stored timestamp must not render an empty Created field: {rendered}"
    );
    assert!(rendered.contains("Expires"));
}

#[test]
fn test_format_key_list_lines_shows_an_incomplete_active_key() {
    let view = KeyListView {
        entries: vec![KeyMemberView {
            member_handle: "alice@example.com",
            keys: vec![KeyInfoView::Incomplete {
                kid: "rdkj8yhmppjhw7qc3446gpnxhnrtx61n",
                member_handle: "alice@example.com",
                active: true,
                missing_document: "public.json",
            }],
        }],
        total_keys: 1,
    };

    let rendered = format_key_list_lines(&view, false).join("\n");

    assert!(rendered.contains("ACTIVE"), "{rendered}");
    assert!(
        rendered.contains("Incomplete (missing public.json)"),
        "{rendered}"
    );
    assert!(rendered.contains("Total: 1 key(s)"), "{rendered}");
}

fn complete_key_view(kem: KemAlgorithm, sig: SignatureAlgorithm) -> CompleteKeyInfoView<'static> {
    CompleteKeyInfoView {
        kid: "rdkj8yhmppjhw7qc3446gpnxhnrtx61n",
        member_handle: "alice@example.com",
        created_at: Some("2026-05-01T00:00:00Z"),
        expires_at: "2027-05-01T00:00:00Z",
        active: true,
        format: "kapsaro-public-key-v5",
        algorithms: KeyAlgorithms { kem, sig },
    }
}

fn format_single_key_lines(kem: KemAlgorithm, sig: SignatureAlgorithm) -> Vec<String> {
    let view = KeyListView {
        entries: vec![KeyMemberView {
            member_handle: "alice@example.com",
            keys: vec![KeyInfoView::Complete(complete_key_view(kem, sig))],
        }],
        total_keys: 1,
    };
    format_key_list_lines(&view, false)
}

fn lines_starting_with<'a>(lines: &'a [String], prefix: &str) -> Vec<&'a str> {
    lines
        .iter()
        .filter(|line| line.starts_with(prefix))
        .map(String::as_str)
        .collect()
}

#[test]
fn test_format_key_list_lines_names_the_traditional_half_of_a_key() {
    let cases = [
        (
            KemAlgorithm::XWing,
            SignatureAlgorithm::MlDsa65Ed25519,
            "MLKEM768-X25519 + MLDSA65-Ed25519-SHA512",
            "yes",
        ),
        (
            KemAlgorithm::XWing,
            SignatureAlgorithm::Ed25519,
            "MLKEM768-X25519 + Ed25519",
            "no (Ed25519 signature)",
        ),
        (
            KemAlgorithm::X25519,
            SignatureAlgorithm::MlDsa65Ed25519,
            "X25519 + MLDSA65-Ed25519-SHA512",
            "no (X25519 KEM)",
        ),
        (
            KemAlgorithm::X25519,
            SignatureAlgorithm::Ed25519,
            "X25519 + Ed25519",
            "no",
        ),
    ];

    for (kem, sig, algorithm, post_quantum) in cases {
        let lines = format_single_key_lines(kem, sig);

        assert_eq!(
            lines_starting_with(&lines, "  Algorithm:"),
            [format!("  Algorithm:     {algorithm}")],
        );
        assert_eq!(
            lines_starting_with(&lines, "  Post-quantum:"),
            [format!("  Post-quantum:  {post_quantum}")],
        );
    }
}
