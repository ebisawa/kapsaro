// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Shared local state document loading and atomic saving.
//! Warns about any document whose ancestry or file is reachable by group or other.

use crate::support::fs::permission::{collect_open_permission_violations, report_violations};
use crate::support::fs::relative::{self, DirectoryFd};
use crate::support::path::format_finding_path;
use crate::{Error, Result};
use serde::Serialize;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Debug)]
pub(crate) struct DocumentWithRaw<T> {
    pub(crate) document: T,
    pub(crate) raw_content: String,
}

/// Discard the source buffer even if parsing fails.
pub(crate) fn load_optional_at<D: DirectoryFd, T>(
    dir: &D,
    path: &Path,
    permission_chain: &[&dyn DirectoryFd],
    max_size: usize,
    subject: &str,
    parse: impl FnOnce(&str) -> Result<T>,
) -> Result<Option<T>> {
    load_optional_text_at(dir, path, permission_chain, max_size, subject)?
        .map(|text| parse(&Zeroizing::new(text)))
        .transpose()
}

/// Keep the exact serialized content for subsequent review comparisons.
pub(crate) fn load_optional_with_raw_at<D: DirectoryFd, T>(
    dir: &D,
    path: &Path,
    permission_chain: &[&dyn DirectoryFd],
    max_size: usize,
    subject: &str,
    parse: impl FnOnce(&str) -> Result<T>,
) -> Result<Option<DocumentWithRaw<T>>> {
    let Some(raw_content) = load_optional_text_at(dir, path, permission_chain, max_size, subject)?
    else {
        return Ok(None);
    };
    Ok(Some(DocumentWithRaw {
        document: parse(&raw_content)?,
        raw_content,
    }))
}

/// Inspect the ancestry even when the document is absent.
fn load_optional_text_at<D: DirectoryFd>(
    dir: &D,
    path: &Path,
    permission_chain: &[&dyn DirectoryFd],
    max_size: usize,
    subject: &str,
) -> Result<Option<String>> {
    report_violations(collect_open_permission_violations(permission_chain));
    let name = file_name(path)?;
    if !relative::file_exists_at(dir, name)? {
        return Ok(None);
    }
    relative::load_text_with_limit_at(dir, name, max_size, subject).map(Some)
}

/// Serialize a document and publish it under `name`, owner-only.
pub(crate) fn save_json_restricted_at<D, T>(dir: &D, name: &str, document: &T) -> Result<()>
where
    D: DirectoryFd,
    T: Serialize,
{
    relative::save_text_restricted_at(dir, name, &serialize_document(document)?)
}

/// Render the text a document is stored as.
///
/// The text is wiped before it is dropped, matching the wipe the loading path
/// performs. Like that one it is best effort: serde grows its buffer as it
/// writes, and a copy left in a freed allocation is out of reach.
pub(crate) fn serialize_document<T: Serialize>(document: &T) -> Result<Zeroizing<String>> {
    serde_json::to_string_pretty(document)
        .map(Zeroizing::new)
        .map_err(Error::build_json_serialization_error)
}

/// The entry name a document path resolves to.
///
/// Every write is relative to an opened directory, so only the last component
/// reaches the filesystem; the rest of the path is what a caller reports.
///
/// The path is named through the finding formatter, because whoever can write a
/// directory chooses the names in it and a control character in one would
/// otherwise reach the operator's terminal as the message is printed.
pub(super) fn file_name(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            Error::build_config_error(format!(
                "Invalid document path '{}'",
                format_finding_path(path)
            ))
        })
}

#[cfg(test)]
#[path = "../../tests/unit/internal/io_document_store_test.rs"]
mod io_document_store_test;
