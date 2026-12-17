// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! View builders for key command output.

use kapsaro_core::api::key::types::{KeyAlgorithms, KeyInfo, KeyListResult};

pub(crate) enum KeyInfoView<'a> {
    Complete(CompleteKeyInfoView<'a>),
    Incomplete {
        kid: &'a str,
        member_handle: &'a str,
        active: bool,
        missing_document: &'static str,
    },
}

pub(crate) struct CompleteKeyInfoView<'a> {
    pub(crate) kid: &'a str,
    pub(crate) member_handle: &'a str,
    pub(crate) created_at: Option<&'a str>,
    pub(crate) expires_at: &'a str,
    pub(crate) active: bool,
    pub(crate) format: &'a str,
    pub(crate) algorithms: KeyAlgorithms,
}

pub(crate) struct KeyMemberView<'a> {
    pub(crate) member_handle: &'a str,
    pub(crate) keys: Vec<KeyInfoView<'a>>,
}

pub(crate) struct KeyListView<'a> {
    pub(crate) entries: Vec<KeyMemberView<'a>>,
    pub(crate) total_keys: usize,
}

pub(super) fn build_key_list_view(result: &KeyListResult) -> KeyListView<'_> {
    KeyListView {
        entries: result
            .entries
            .iter()
            .map(|(member_handle, keys)| KeyMemberView {
                member_handle,
                keys: keys.iter().map(build_key_info_view).collect(),
            })
            .collect(),
        total_keys: result.total_keys,
    }
}

fn build_key_info_view(key: &KeyInfo) -> KeyInfoView<'_> {
    match key {
        KeyInfo::Complete {
            kid,
            member_handle,
            created_at,
            expires_at,
            active,
            format,
            algorithms,
        } => KeyInfoView::Complete(CompleteKeyInfoView {
            kid,
            member_handle,
            created_at: created_at.as_deref(),
            expires_at,
            active: *active,
            format,
            algorithms: *algorithms,
        }),
        KeyInfo::Incomplete {
            kid,
            member_handle,
            active,
            missing_document,
        } => KeyInfoView::Incomplete {
            kid,
            member_handle,
            active: *active,
            missing_document: missing_document.as_str(),
        },
    }
}
