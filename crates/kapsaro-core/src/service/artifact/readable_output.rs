// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Checks that an artifact a write produces fits the size limit and format readers enforce.
//! A write past them would leave a document that no later read accepts.

use crate::format::content::{FileEncContent, KvEncContent};
use crate::service::artifact::verified::EncArtifactKind;
use crate::{Error, Result};

/// Confirm a document produced by a write is one a reader accepts.
///
/// The size is bounded by the limit the reader applies to its format, and the
/// document is parsed the way a reader parses it, which bounds the `:WRAP`
/// token and every other element a write can grow.
pub(crate) fn ensure_readable_output(kind: EncArtifactKind, text: &str) -> Result<()> {
    let policy = kind.load_policy();
    ensure_size_within(text.len(), policy.max_bytes(), policy.read_subject())?;
    match kind {
        EncArtifactKind::File => FileEncContent::detect(text.to_string())?.parse().map(drop),
        EncArtifactKind::Kv => KvEncContent::detect(text.to_string())?.parse().map(drop),
    }
}

/// Refuse a document longer than `limit` bytes.
fn ensure_size_within(len: usize, limit: usize, subject: &str) -> Result<()> {
    if len <= limit {
        return Ok(());
    }
    Err(Error::build_parse_error(format!(
        "The {subject} this write would produce exceeds maximum size limit ({len} bytes > {limit} bytes); nothing was written."
    )))
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_artifact_readable_output_test.rs"]
mod service_artifact_readable_output_test;
