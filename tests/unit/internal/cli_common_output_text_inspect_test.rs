// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::test_utils::{build_signature_metadata, StdoutColorGuard};
use serial_test::serial;

use kapsaro_core::api::inspect::{WrapDataMetadata, WrapItemMetadata};

use super::{
    build_signature_lines, build_wrap_lines, colorize_inspect_line, format_inspect_banner_lines,
    format_inspect_output, InspectOutput, InspectSection,
};

#[test]
#[serial]
fn test_colorize_inspect_line_keeps_warning_plain_when_stdout_colors_disabled() {
    let _guard = StdoutColorGuard::new(false);

    let rendered = colorize_inspect_line(
        "  Warning:     \u{26a0} PublicKey for 'ebisawa' has expired (expires_at: 2026-04-10T12:08:05Z)",
    );

    assert_eq!(
        rendered,
        "  Warning:     \u{26a0} PublicKey for 'ebisawa' has expired (expires_at: 2026-04-10T12:08:05Z)"
    );
}

#[test]
#[serial]
fn test_colorize_inspect_line_keeps_ok_status_colored_when_stdout_colors_enabled() {
    let _guard = StdoutColorGuard::new(true);

    let rendered = colorize_inspect_line("  Status:      \u{2714} OK");

    assert!(rendered.contains("\u{1b}[32m\u{2714} OK\u{1b}[0m"));
}

#[test]
#[serial]
fn test_format_inspect_output_keeps_long_section_lines_inline() {
    let _guard = StdoutColorGuard::new(false);
    let output = InspectOutput {
        title: "File Encryption".to_string(),
        sections: vec![InspectSection {
            title: "Verification".to_string(),
            lines: vec![format!(
                "  Warning:     PublicKey for '{}' has expired and needs rotation before reuse",
                "release.engineering.".repeat(6)
            )],
        }],
    };

    let rendered = format_inspect_output(&output);

    assert!(rendered.contains("  Warning:     PublicKey"));
    assert!(rendered.contains("release.engineering."));
}

#[test]
#[serial]
fn test_format_inspect_banner_lines_keeps_long_input_display_inline() {
    let _guard = StdoutColorGuard::new(false);
    let input_display = format!(
        "target/{}/secret.env.encrypted",
        "very-long-directory-name/".repeat(6)
    );

    let lines = format_inspect_banner_lines(&input_display);

    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("Inspecting: "));
    assert!(lines[0].contains(&input_display));
}

#[test]
#[serial]
fn test_format_inspect_output_keeps_long_title_and_section_title_inline() {
    let _guard = StdoutColorGuard::new(false);
    let output = InspectOutput {
        title: format!("File Encryption {}", "release engineering ".repeat(8)),
        sections: vec![InspectSection {
            title: format!("Signature Verification {}", "long section title ".repeat(8)),
            lines: vec!["  Status:      \u{2714} OK".to_string()],
        }],
    };

    let rendered = format_inspect_output(&output);

    assert!(rendered.contains("File Encryption"));
    assert!(rendered.contains("Signature Verification"));
    assert!(rendered.contains("release engineering"));
    assert!(rendered.contains("long section title"));
}

#[test]
fn test_signature_lines_end_with_post_quantum_line() {
    for (hybrid_signed, post_quantum_line) in [
        (true, "  Post-quantum: yes"),
        (false, "  Post-quantum: no (Ed25519 signature)"),
    ] {
        let lines = build_signature_lines(&build_signature_metadata(hybrid_signed));

        assert_eq!(lines.last().map(String::as_str), Some(post_quantum_line));
    }
}

fn value_columns(lines: &[String]) -> Vec<usize> {
    lines
        .iter()
        .filter_map(|line| {
            let colon = line.find(':')?;
            let rest = &line[colon + 1..];
            Some(colon + 1 + rest.len() - rest.trim_start().len())
        })
        .collect()
}

fn assert_single_value_column(lines: &[String]) {
    let columns = value_columns(lines);
    assert!(
        columns.windows(2).all(|pair| pair[0] == pair[1]),
        "values start at different columns {columns:?} in {lines:#?}"
    );
}

#[test]
fn test_signature_lines_start_every_value_at_the_same_column() {
    for hybrid_signed in [true, false] {
        assert_single_value_column(&build_signature_lines(&build_signature_metadata(
            hybrid_signed,
        )));
    }
}

#[test]
fn test_wrap_lines_start_every_value_at_the_same_column() {
    let item = WrapItemMetadata {
        recipient_handle: "alice@example.com".to_string(),
        kid: "KAD1AAAA1111BBBB2222CCCC3333DDDD".to_string(),
        alg: "hpke-25722-1-3".to_string(),
        enc: "AAAA".to_string(),
        ct: "BBBB".to_string(),
    };
    let wrap = WrapDataMetadata {
        recipients: vec!["alice@example.com".to_string()],
        wrap_items: vec![item; 11],
        hybrid_protected: true,
        x25519_recipients: Vec::new(),
        removed_recipients: Vec::new(),
    };

    let lines: Vec<String> = build_wrap_lines(&wrap)
        .into_iter()
        .filter(|line| !line.trim_end().ends_with(':'))
        .collect();

    assert_single_value_column(&lines);
}
