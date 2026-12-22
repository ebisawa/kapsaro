// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for dotenv format parsing

use crate::format::kv::dotenv::{is_valid_key_name, parse_dotenv, parse_dotenv_value};
use crate::Error;

/// Assert that a refusal names the line and repeats none of the given text in
/// any representation an operator or a log could surface.
fn assert_error_names_only_line(error: &Error, line_number: usize, line_parts: &[&str]) {
    let display = error.to_string();
    let debug = format!("{error:?}");

    assert!(
        display.contains(&format!("Line {line_number}:")),
        "unexpected message: {display}"
    );
    for part in line_parts {
        assert!(!display.contains(part), "message repeats {part}: {display}");
        assert!(!debug.contains(part), "debug repeats {part}: {debug}");
    }
    assert!(std::error::Error::source(error).is_none());
}

#[test]
fn test_is_valid_key_name() {
    assert!(is_valid_key_name("KEY"));
    assert!(is_valid_key_name("_KEY"));
    assert!(is_valid_key_name("KEY_123"));
    assert!(is_valid_key_name("key"));
    assert!(!is_valid_key_name("123KEY"));
    assert!(!is_valid_key_name("KEY-VAL"));
    assert!(!is_valid_key_name("KEY.VAL"));
}

#[test]
fn test_parse_dotenv_value() {
    let cases = [
        // Unquoted
        ("value", "value"),
        ("it's \"fine\"", "it's \"fine\""),
        // Single-quoted (no escaping)
        ("'value'", "value"),
        ("''", ""),
        ("'val\\nue'", "val\\nue"),
        ("'ends with \\'", "ends with \\"),
        // Double-quoted (with escaping)
        ("\"value\"", "value"),
        ("\"\"", ""),
        ("\"val\\nue\"", "val\nue"),
        ("\"val\\\"ue\"", "val\"ue"),
        ("\"val\\\\nue\"", "val\\nue"), // \\ -> \
        ("\"a\0b\\rc\\td\"", "a\0b\rc\td"),
        // The closing quote follows a complete escape
        ("\"ends with \\\\\"", "ends with \\"),
        ("\"ends with \\\"\"", "ends with \""),
    ];
    for (input, expected) in cases {
        let value = parse_dotenv_value(input, 1).unwrap();
        assert_eq!(value.as_str(), expected, "input: {input}");
    }
}

/// A value that opens a quote and does not end with it may continue on the next
/// line, where the parser would take a piece of the secret for a key name.
#[test]
fn test_parse_dotenv_value_requires_closing_quote_error() {
    let cases = [
        "\"",
        "'",
        "\"hunter2",
        "'hunter2",
        "\"hunter2'",
        "\"hunter2\\\"",
        "\"hunter2\\\\\\\"",
        "\"hunter2\" # comment",
        "'hunter2' # comment",
    ];
    for input in cases {
        let error = parse_dotenv_value(input, 7).unwrap_err();
        assert_error_names_only_line(&error, 7, &["hunter2", "comment"]);
    }
}

#[test]
fn test_parse_dotenv_preserves_unquoted_whitespace() {
    let entries = parse_dotenv(
        "TOKEN=value  \n  export CODE =abc \t\r\nPAD=  \nRAW= a=b \nQUOTED= \" padded \"  \n",
    )
    .unwrap();
    assert_eq!(entries["TOKEN"].as_str(), "value  ");
    assert_eq!(entries["CODE"].as_str(), "abc \t");
    assert_eq!(entries["PAD"].as_str(), "  ");
    assert_eq!(entries["RAW"].as_str(), " a=b ");
    assert_eq!(entries["QUOTED"].as_str(), " padded ");
}

#[test]
fn test_parse_dotenv() {
    let content = r#"
# Comment
KEY1=value1
KEY2="quoted value"
KEY3='single quoted'
export KEY4=exported
KEY5="line\\nbreak"

"#;

    let map = parse_dotenv(content).unwrap();

    assert_eq!(map.get("KEY1").map(|value| value.as_str()), Some("value1"));
    assert_eq!(
        map.get("KEY2").map(|value| value.as_str()),
        Some("quoted value")
    );
    assert_eq!(
        map.get("KEY3").map(|value| value.as_str()),
        Some("single quoted")
    );
    assert_eq!(
        map.get("KEY4").map(|value| value.as_str()),
        Some("exported")
    );
    assert_eq!(
        map.get("KEY5").map(|value| value.as_str()),
        Some("line\\nbreak")
    );
}

#[test]
fn test_parse_dotenv_keeps_last_duplicate_value() {
    let entries = parse_dotenv("A=first\nexport A=last\n").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries["A"].as_str(), "last");
}

/// A line missing '=' may be a secret value mistyped without a separator, so
/// the error must name the line number without echoing the line body.
#[test]
fn test_parse_dotenv_missing_equals_error_omits_line_content() {
    let error = parse_dotenv("VALID_KEY=value\nDATABASE_PASSWORD hunter2\n").unwrap_err();

    assert_error_names_only_line(&error, 2, &["hunter2", "DATABASE_PASSWORD"]);
}

/// A rejected key name may be the first part of a secret that ran onto its own
/// line, so the error must not echo it either.
#[test]
fn test_parse_dotenv_invalid_key_name_error_omits_line_content() {
    let error = parse_dotenv("VALID_KEY=value\npostgres://app:hunter2@db/prod?sslmode=require\n")
        .unwrap_err();

    assert_error_names_only_line(&error, 2, &["hunter2", "postgres", "sslmode", "require"]);
}

/// A quoted value is refused at the line that opens it, before a continuation
/// line that happens to look like an assignment can become a plaintext key name.
#[test]
fn test_parse_dotenv_multiline_quoted_value_error_names_opening_line() {
    for continuation in [
        "postgres://app:hunter2@db/prod?sslmode=require\"",
        "hunter2==\"",
    ] {
        let content = format!("VALID_KEY=value\nDATABASE_URL=\"\n{continuation}\n");
        let error = parse_dotenv(&content).unwrap_err();
        assert_error_names_only_line(&error, 2, &["hunter2", "DATABASE_URL"]);
    }
}
