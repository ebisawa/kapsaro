// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Dotenv format parser
//!
//! Parses dotenv-style KEY=VALUE lines with quoted values and escape sequences.
//! Every line may hold a secret, so errors report its number and never its text.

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
///
/// A value that opens with a quote must end with the same quote on its line.
/// Otherwise the secret may continue on the next line, where a piece of it would
/// be read as a key name, which is stored in plaintext.
fn parse_dotenv_value(value: &str, line_number: usize) -> Result<SecretString> {
    let trimmed = value.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        return rest
            .strip_suffix('"')
            .filter(|inner| !has_trailing_open_escape(inner))
            .map(decode_double_quoted_value)
            .ok_or_else(|| build_unclosed_quote_error(line_number));
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return rest
            .strip_suffix('\'')
            .map(|inner| SecretString::new(inner.to_owned()))
            .ok_or_else(|| build_unclosed_quote_error(line_number));
    }
    Ok(SecretString::new(value.to_owned()))
}

/// Whether the text ends in a backslash that escapes the character after it.
fn has_trailing_open_escape(text: &str) -> bool {
    let backslashes = text.chars().rev().take_while(|c| *c == '\\').count();
    backslashes % 2 == 1
}

fn build_unclosed_quote_error(line_number: usize) -> Error {
    Error::build_parse_error(format!(
        "Line {line_number}: a quoted value must end with its closing quote on the same line"
    ))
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
        let line_number = index + 1;
        let (key, value) = parse_dotenv_line(line, line_number)?;
        map.insert(key.to_owned(), parse_dotenv_value(value, line_number)?);
    }
    Ok(map)
}

fn parse_dotenv_line(line: &str, line_number: usize) -> Result<(&str, &str)> {
    let entry = line.strip_prefix("export ").unwrap_or(line);
    let (key, value) = entry.split_once('=').ok_or_else(|| {
        Error::build_parse_error(format!("Line {line_number}: missing '=' separator"))
    })?;

    let key = key.trim();
    if !is_valid_key_name(key) {
        return Err(Error::build_parse_error(format!(
            "Line {line_number}: invalid key name (use letters, digits, and underscores, \
             and do not start with a digit)"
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
