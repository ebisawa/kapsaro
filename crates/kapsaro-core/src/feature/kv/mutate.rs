// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Mutating operations for kv-enc documents.

use crate::feature::context::crypto::CryptoContext;
use crate::feature::kv::encrypt::{EntryDisclosure, KvDocumentIdentity};
use crate::feature::kv::error::build_key_not_found_error;
use crate::format::content::KvEncContent;
use crate::format::kv::document::KvDocumentDraft;
use crate::format::token::TokenCodec;
use crate::model::kv_enc::line::KvEncLine;
use crate::model::public_key::VerifiedRecipientKey;
use crate::Result;
use std::collections::HashMap;

use super::entry_codec::build_entry_tokens;
use super::header::build_updated_header;
use super::types::KvInputEntry;

/// Context for kv write operations (set/unset).
pub struct KvWriteContext<'a> {
    pub member_handle: &'a str,
    pub key_ctx: &'a CryptoContext,
    pub token_codec: Option<TokenCodec>,
}

impl<'a> KvWriteContext<'a> {
    /// Build a new KvWriteContext.
    pub fn new(member_handle: &'a str, key_ctx: &'a CryptoContext) -> Self {
        Self {
            member_handle,
            key_ctx,
            token_codec: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KvRecipientSnapshot {
    pub member_handles: Vec<String>,
    pub verified_members: Vec<VerifiedRecipientKey>,
}

/// Encrypt entries into a new kv-enc document for the given recipients.
pub fn set_new_kv_entries(
    entries: &[KvInputEntry],
    recipients: &KvRecipientSnapshot,
    ctx: &KvWriteContext<'_>,
) -> Result<KvEncContent> {
    let codec = ctx.token_codec.unwrap_or(TokenCodec::JsonJcs);
    let kv_map: HashMap<String, &crate::support::secret::SecretString> = entries
        .iter()
        .map(|entry| (entry.key.clone(), &entry.value))
        .collect();
    let encrypted = super::rewrite_session::encrypt_kv_map_with_key_context(
        &kv_map,
        &recipients.verified_members,
        ctx.key_ctx,
        codec,
        KvDocumentIdentity::New,
        EntryDisclosure::Uniform(false),
        |_| Ok(()),
    )?;
    Ok(KvEncContent::new_unchecked(encrypted))
}

/// Add or replace entries of an existing document, keeping its WRAP line as is.
pub fn set_existing_kv_entries(
    content: &KvEncContent,
    entries: &[KvInputEntry],
    ctx: &KvWriteContext<'_>,
) -> Result<KvEncContent> {
    let encrypted = rewrite_existing_kv_content(content, ctx, |unsigned, session, master_key| {
        let entry_tokens = build_entry_tokens(
            entries,
            master_key,
            &session.document().head.sid,
            session.token_codec(),
        )?;
        let new_entries: HashMap<&str, &str> = entry_tokens
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        unsigned.set_entries(&new_entries);
        Ok(())
    })?;
    Ok(KvEncContent::new_unchecked(encrypted))
}

/// Remove an entry from an existing document, keeping its WRAP line as is.
pub fn unset_kv_entry(
    content: &KvEncContent,
    key: &str,
    ctx: &KvWriteContext<'_>,
) -> Result<String> {
    rewrite_existing_kv_content(content, ctx, |unsigned, session, _| {
        if !contains_key(session.document().lines(), key) {
            return Err(build_key_not_found_error(key));
        }
        unsigned.unset_entry(key);
        Ok(())
    })
}

/// Re-sign an existing document with the mutation applied.
///
/// The draft built from the verified document carries its WRAP token over
/// verbatim, so recipients and removal history never change on a value write.
fn rewrite_existing_kv_content<F>(
    content: &KvEncContent,
    ctx: &KvWriteContext<'_>,
    mutate_unsigned: F,
) -> Result<String>
where
    F: FnOnce(
        &mut KvDocumentDraft,
        &super::rewrite_session::VerifiedKvRewriteSession<'_>,
        &crate::crypto::types::keys::MasterKey,
    ) -> Result<()>,
{
    let session = super::rewrite_session::VerifiedKvRewriteSession::load(
        content,
        ctx.member_handle,
        ctx.key_ctx,
        ctx.token_codec,
    )?;
    let head = build_updated_header(session.document())?;
    let master_key = session.unwrap_master_key()?;
    let mut unsigned = session.build_unsigned(head)?;
    mutate_unsigned(&mut unsigned, &session, &master_key)?;
    session.sign(unsigned, &master_key)
}

fn contains_key(lines: &[KvEncLine], key: &str) -> bool {
    lines
        .iter()
        .any(|line| matches!(line, KvEncLine::KV { key: existing, .. } if existing == key))
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_kv_mutate_test.rs"]
mod feature_kv_mutate_test;
