// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for dotenv format parsing

use crate::format::kv::dotenv::{is_valid_key_name, parse_dotenv, parse_dotenv_value};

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
    // Unquoted
    assert_eq!(parse_dotenv_value("value").as_str(), "value");

    // Single-quoted (no escaping)
    assert_eq!(parse_dotenv_value("'value'").as_str(), "value");
    assert_eq!(parse_dotenv_value("'val\\nue'").as_str(), "val\\nue");

    // Double-quoted (with escaping)
    assert_eq!(parse_dotenv_value("\"value\"").as_str(), "value");
    assert_eq!(parse_dotenv_value("\"val\\nue\"").as_str(), "val\nue");
    assert_eq!(parse_dotenv_value("\"val\\\"ue\"").as_str(), "val\"ue");
    assert_eq!(parse_dotenv_value("\"val\\\\nue\"").as_str(), "val\\nue"); // \\ -> \
    assert_eq!(
        parse_dotenv_value("\"a\0b\\rc\\td\"").as_str(),
        "a\0b\rc\td"
    );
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
/// the error must name the line number without echoing the line body in any
/// representation an operator or a log could surface.
#[test]
fn test_parse_dotenv_missing_equals_error_omits_line_content() {
    let content = "VALID_KEY=value\nDATABASE_PASSWORD hunter2\n";
    let error = parse_dotenv(content).unwrap_err();

    let display = error.to_string();
    let debug = format!("{:?}", error);

    assert!(display.contains("Line 2"));
    assert!(!display.contains("hunter2"));
    assert!(!display.contains("DATABASE_PASSWORD"));
    assert!(!debug.contains("hunter2"));
    assert!(!debug.contains("DATABASE_PASSWORD"));
    assert!(std::error::Error::source(&error).is_none());
}
