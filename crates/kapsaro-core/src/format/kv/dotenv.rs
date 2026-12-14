// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Dotenv format parser
//!
//! Provides functions to parse dotenv-style KEY=VALUE pairs with support for
//! quoted values and escape sequences.

use crate::support::secret::SecretString;
use crate::{Error, Result};
use std::collections::HashMap;

// ============================================================================
// Dotenv Parsing
// ============================================================================

/// Check if a key name is valid: `[A-Za-z_][A-Za-z0-9_]*`
pub fn is_valid_key_name(key: &str) -> bool {
    let mut chars = key.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whitespace outside quotes is padding. An unquoted value owns the entire right side.
fn parse_dotenv_value(value: &str) -> SecretString {
    let trimmed = value.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        decode_double_quoted_value(inner)
    } else if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        SecretString::new(inner.to_owned())
    } else {
        SecretString::new(value.to_owned())
    }
}

/// Decode each escape once, preserving unknown escapes and literal backslashes.
fn decode_double_quoted_value(value: &str) -> SecretString {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => decoded.push('\n'),
            Some('r') => decoded.push('\r'),
            Some('t') => decoded.push('\t'),
            Some(c @ ('\\' | '"')) => decoded.push(c),
            Some(other) => {
                decoded.push('\\');
                decoded.push(other);
            }
            None => decoded.push('\\'),
        }
    }
    SecretString::new(decoded)
}

/// Validate each assignment as it is parsed. The last value for a key wins.
pub fn parse_dotenv(content: &str) -> Result<HashMap<String, SecretString>> {
    let mut map = HashMap::new();
    for (index, line) in content.lines().enumerate() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = parse_dotenv_line(line, index + 1)?;
        map.insert(key.to_owned(), parse_dotenv_value(value));
    }
    Ok(map)
}

fn parse_dotenv_line(line: &str, line_number: usize) -> Result<(&str, &str)> {
    let entry = line.strip_prefix("export ").unwrap_or(line);
    // A line missing '=' may contain a secret, so only report its position.
    let (key, value) = entry.split_once('=').ok_or_else(|| {
        Error::build_parse_error(format!("Line {}: missing '=' separator", line_number))
    })?;

    let key = key.trim();
    if !is_valid_key_name(key) {
        return Err(Error::build_parse_error(format!(
            "Line {}: invalid key name: '{}'",
            line_number, key
        )));
    }

    Ok((key, value))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[path = "../../../tests/unit/internal/format_kv_dotenv_test.rs"]
mod format_kv_dotenv_test;
