// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Turns dotenv text into the KV entries a write takes.
//! Rejects the whole document when any line is malformed, rather than skipping it.

use crate::feature::kv::types::KvInputEntry;
use crate::format::kv::dotenv::parse_dotenv;
use crate::{Error, Result};

/// Parse a dotenv document into the entries a KV write takes.
///
/// Imports require at least one entry and apply entries in key order.
pub fn parse_dotenv_entries(content: &str) -> Result<Vec<KvInputEntry>> {
    let mut entries: Vec<_> = parse_dotenv(content)?
        .into_iter()
        .map(|(key, value)| KvInputEntry::new_secret(key, value))
        .collect();
    if entries.is_empty() {
        return Err(Error::build_parse_error(
            "No valid entries found in dotenv file".to_string(),
        ));
    }
    entries.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    Ok(entries)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_kv_import_test.rs"]
mod feature_kv_import_test;
