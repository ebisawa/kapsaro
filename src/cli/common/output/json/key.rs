// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! JSON renderers for key commands.

use crate::cli::common::output::json::print_json_output;
use crate::cli::common::output::key::view::{CompleteKeyInfoView, KeyInfoView, KeyListView};
use kapsaro_core::Result;
use serde::Serialize;

#[derive(Serialize)]
struct KeyListOutput {
    keys: Vec<KeyInfoJsonView>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum KeyInfoJsonView {
    Complete(CompleteKeyInfoJsonView),
    Incomplete(IncompleteKeyInfoJsonView),
}

#[derive(Serialize)]
struct CompleteKeyInfoJsonView {
    kid: String,
    member_handle: String,
    /// Omitted rather than emitted as null when the stored key predates the
    /// field, so a consumer reading it always gets a timestamp or nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    expires_at: String,
    active: bool,
    format: String,
    kem_algorithm: &'static str,
    sig_algorithm: &'static str,
    /// True only when both the KEM and the signing key are hybrid.
    hybrid: bool,
}

#[derive(Serialize)]
struct IncompleteKeyInfoJsonView {
    kid: String,
    member_handle: String,
    created_at: Option<String>,
    expires_at: Option<String>,
    active: bool,
    format: Option<String>,
    kem_algorithm: Option<&'static str>,
    sig_algorithm: Option<&'static str>,
    hybrid: Option<bool>,
    status: &'static str,
    missing_document: &'static str,
}

pub(crate) fn print_empty_key_list() -> Result<()> {
    print_json_output(&KeyListOutput { keys: Vec::new() })
}

pub(crate) fn print_key_list(result: &KeyListView<'_>) -> Result<()> {
    let keys = result
        .entries
        .iter()
        .flat_map(|entry| entry.keys.iter().map(build_key_info_json_view))
        .collect::<Vec<_>>();
    print_json_output(&KeyListOutput { keys })
}

fn build_key_info_json_view(key: &KeyInfoView<'_>) -> KeyInfoJsonView {
    match key {
        KeyInfoView::Complete(key) => KeyInfoJsonView::Complete(build_complete_key_json_view(key)),
        KeyInfoView::Incomplete {
            kid,
            member_handle,
            active,
            missing_document,
        } => KeyInfoJsonView::Incomplete(IncompleteKeyInfoJsonView {
            kid: (*kid).to_string(),
            member_handle: (*member_handle).to_string(),
            created_at: None,
            expires_at: None,
            active: *active,
            format: None,
            kem_algorithm: None,
            sig_algorithm: None,
            hybrid: None,
            status: "incomplete",
            missing_document,
        }),
    }
}

fn build_complete_key_json_view(key: &CompleteKeyInfoView<'_>) -> CompleteKeyInfoJsonView {
    CompleteKeyInfoJsonView {
        kid: key.kid.to_string(),
        member_handle: key.member_handle.to_string(),
        created_at: key.created_at.map(str::to_string),
        expires_at: key.expires_at.to_string(),
        active: key.active,
        format: key.format.to_string(),
        kem_algorithm: key.algorithms.kem.name(),
        sig_algorithm: key.algorithms.sig.name(),
        hybrid: key.algorithms.is_post_quantum(),
    }
}
