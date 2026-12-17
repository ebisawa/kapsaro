// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::support::display::{
    format_path_for_message, is_undisplayable, sanitize_display_field,
    sanitize_display_field_with_limit,
};
use crate::support::kid::format_kid_display_lossy;

#[test]
fn test_sanitize_display_field_escapes_newlines_and_controls() {
    let input = "alice@example.com\nbob\r\t\x07";
    let out = sanitize_display_field(input);
    assert!(!out.contains('\n'));
    assert!(!out.contains('\r'));
    assert!(out.contains("\\n"));
    assert!(out.contains("\\r"));
    assert!(out.contains("\\t"));
}

/// The limit bounds what a reader is shown, and the truncation mark is part of
/// that, so the mark has to fit inside the limit rather than beyond it.
#[test]
fn test_sanitize_display_field_truncates_within_the_limit() {
    let input = "a".repeat(300);

    let out = sanitize_display_field_with_limit(&input, 50);

    assert_eq!(out.len(), 50);
    assert!(out.contains('…'));
}

/// An escaped character is two bytes and the mark is three, so a limit reached
/// midway through one still leaves an output no longer than it was given.
#[test]
fn test_sanitize_display_field_stays_within_the_limit_around_an_escape() {
    let input = format!("{}\n{}", "a".repeat(7), "a".repeat(20));

    let out = sanitize_display_field_with_limit(&input, 8);

    assert!(out.len() <= 8, "{out}");
    assert!(out.ends_with('…'), "{out}");
}

/// Truncation must land on a character boundary, not a byte offset.
#[test]
fn test_sanitize_display_field_keeps_multibyte_characters_intact() {
    let input = format!("{}{}", "A".repeat(59), '\u{3042}');

    let out = sanitize_display_field_with_limit(&input, 60);

    assert_eq!(out, format!("{}\u{2026}", "A".repeat(57)));
}

#[test]
fn test_sanitize_display_field_omits_the_mark_when_the_input_fits() {
    let input = "A".repeat(60);

    let out = sanitize_display_field_with_limit(&input, 60);

    assert_eq!(out, input);
}

/// A bidirectional override reorders what follows it, so a name carrying one
/// can be displayed as a different name entirely. It sits outside the control
/// block, which is why the escaping names it directly.
#[test]
fn test_sanitize_display_field_escapes_bidirectional_overrides() {
    let input = "alice\u{202E}bob\u{202C}";

    let out = sanitize_display_field(input);

    assert_eq!(out, "alice?bob?");
}

/// A zero-width or other format character renders as nothing, so it can hide
/// the difference between two names that must not be confused.
#[test]
fn test_sanitize_display_field_escapes_invisible_characters() {
    let input = "ali\u{200B}ce\u{FEFF}\u{2066}x\u{2069}";

    let out = sanitize_display_field(input);

    assert_eq!(out, "ali?ce??x?");
}

/// A line or paragraph separator ends the line wherever it is rendered, and one
/// inside a JSON string ends the literal for a JavaScript parser reading the
/// diagnostic. Neither sits in the control block, so the escaping names them.
#[test]
fn test_sanitize_display_field_escapes_line_and_paragraph_separators() {
    let input = "alice\u{2028}bob\u{2029}carol";

    let out = sanitize_display_field(input);

    assert_eq!(out, "alice?bob?carol");
}

/// Ordinary text outside ASCII stays as it is: the escaping is aimed at what
/// reorders or hides, not at every character a member handle may hold.
#[test]
fn test_sanitize_display_field_keeps_printable_non_ascii_text() {
    let input = "田中\u{00E9}";

    let out = sanitize_display_field(input);

    assert_eq!(out, input);
}

/// A control character and every format character (general category Cf),
/// the visible prepended number marks included, are not shown as themselves;
/// ordinary text is.
#[test]
fn test_is_undisplayable_covers_controls_and_every_format_character() {
    let undisplayable = [
        '\u{7}',
        '\u{1b}',
        '\u{ad}',
        '\u{600}',
        '\u{605}',
        '\u{61c}',
        '\u{6dd}',
        '\u{70f}',
        '\u{890}',
        '\u{891}',
        '\u{8e2}',
        '\u{180e}',
        '\u{200b}',
        '\u{200e}',
        '\u{200f}',
        '\u{202e}',
        '\u{2066}',
        '\u{2069}',
        '\u{feff}',
        '\u{110bd}',
        '\u{110cd}',
        '\u{13430}',
        '\u{1343f}',
        '\u{1bca0}',
        '\u{1bca3}',
        '\u{1d173}',
        '\u{e0001}',
        '\u{e007f}',
    ];
    let shown: Vec<char> = (undisplayable.into_iter())
        .filter(|ch| !is_undisplayable(*ch))
        .collect();

    assert_eq!(shown, Vec::<char>::new());
    assert!(['a', ' ', '\u{7530}', '\u{e9}', '\u{606}']
        .into_iter()
        .all(|ch| !is_undisplayable(ch)));
}

#[test]
fn test_format_path_for_message_spells_out_a_newline_in_a_name() {
    let rendered = format_path_for_message("/tmp/first\nWarning: forged");

    assert_eq!(rendered, "/tmp/first\\nWarning: forged");
}

#[test]
fn test_format_kid_display_lossy_sanitizes_invalid_kid() {
    let kid = "BADKID\nINJECT";
    let out = format_kid_display_lossy(kid);
    assert!(!out.contains('\n'));
    assert!(out.contains("\\n"));
}
