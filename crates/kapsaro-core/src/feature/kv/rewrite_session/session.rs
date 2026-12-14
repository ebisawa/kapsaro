// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Session type carrying a verified kv-enc document through a rewrite.
//! Exposes decrypt, re-sign, and recipient rewrap steps over the same loaded document so callers can share the unwrapped master key across them.

use crate::crypto::types::keys::MasterKey;
use crate::feature::context::crypto::CryptoContext;
use crate::feature::kv::decrypt::decrypt_kv_document_with_context;
use crate::feature::kv::encrypt::{encrypt_kv_draft, EntryDisclosure, KvDocumentIdentity};
use crate::feature::kv::query::decode_decrypted_kv_values;
use crate::feature::recipient::resolve_verified_recipients;
use crate::feature::verify::kv::signature::{verify_kv_content, verify_kv_document};
use crate::format::content::KvEncContent;
use crate::format::kv::document::{parse_kv_document, KvDocumentDraft};
use crate::format::token::TokenCodec;
use crate::model::kv_enc::header::KvHeader;
use crate::model::kv_enc::verified::VerifiedKvEncDocument;
use crate::model::public_key::VerifiedRecipientKey;
use crate::support::secret::SecretString;
use crate::Result;
use std::collections::HashMap;

use super::super::entry_codec::detect_token_codec;
use super::history::{collect_entry_disclosure, merge_removed_history_from_old};
use super::unsigned::{
    build_unsigned_from_verified, sign_unsigned_with_key_context, unwrap_master_key_from_verified,
};

pub(crate) struct VerifiedKvRewriteSession<'a> {
    verified: VerifiedKvEncDocument,
    member_handle: &'a str,
    key_ctx: &'a CryptoContext,
    token_codec: Option<TokenCodec>,
}

pub(crate) struct KvRecipientRewriteRequest<'a> {
    pub new_recipients: &'a [String],
    pub removed_recipients: &'a [String],
    pub disclosure: RewriteDisclosure,
}

/// How a rewrite sets the disclosed flag of the entries it encrypts again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RewriteDisclosure {
    /// Every entry becomes disclosed.
    MarkAll,
    /// Every entry keeps its own flag.
    KeepPerEntry,
}

impl<'a> VerifiedKvRewriteSession<'a> {
    pub(crate) fn load(
        content: &KvEncContent,
        member_handle: &'a str,
        key_ctx: &'a CryptoContext,
        token_codec: Option<TokenCodec>,
    ) -> Result<Self> {
        let verified = verify_kv_content(content)?;
        Ok(Self::from_verified(
            verified,
            member_handle,
            key_ctx,
            token_codec,
        ))
    }

    pub(crate) fn from_verified(
        verified: VerifiedKvEncDocument,
        member_handle: &'a str,
        key_ctx: &'a CryptoContext,
        token_codec: Option<TokenCodec>,
    ) -> Self {
        Self {
            verified,
            member_handle,
            key_ctx,
            token_codec,
        }
    }

    pub(crate) fn document(&self) -> &crate::model::kv_enc::document::KvEncDocument {
        self.verified.document()
    }

    pub(crate) fn token_codec(&self) -> TokenCodec {
        let doc = self.document();
        detect_token_codec(doc.wrap_token(), self.token_codec)
    }

    pub(crate) fn build_unsigned(&self, head: KvHeader) -> Result<KvDocumentDraft> {
        build_unsigned_from_verified(&self.verified, head, self.token_codec)
    }

    pub(crate) fn sign(&self, unsigned: KvDocumentDraft, master_key: &MasterKey) -> Result<String> {
        sign_unsigned_with_key_context(unsigned, master_key, self.key_ctx)
    }

    /// Verify the final signature and prove the operator can recover the fresh key
    /// from the serialized wrap before returning the document.
    pub(crate) fn sign_rotated(
        &self,
        unsigned: KvDocumentDraft,
        master_key: &MasterKey,
    ) -> Result<String> {
        let content = self.sign(unsigned, master_key)?;
        let verified = verify_kv_document(&parse_kv_document(&content)?)?;
        unwrap_master_key_from_verified(&verified, self.member_handle, self.key_ctx)?;
        Ok(content)
    }

    pub(crate) fn unwrap_master_key(&self) -> Result<MasterKey> {
        unwrap_master_key_from_verified(&self.verified, self.member_handle, self.key_ctx)
    }

    pub(crate) fn decrypt_all_values(&self) -> Result<HashMap<String, SecretString>> {
        let kv_map =
            decrypt_kv_document_with_context(&self.verified, self.member_handle, self.key_ctx)?
                .value;
        Ok(decode_decrypted_kv_values(kv_map)?.into_iter().collect())
    }

    pub(crate) fn rewrap_kv_with_recipients(
        &self,
        target_members: Option<&[VerifiedRecipientKey]>,
        request: KvRecipientRewriteRequest<'_>,
    ) -> Result<(KvDocumentDraft, MasterKey)> {
        let verified_members =
            resolve_verified_recipients(target_members, self.key_ctx, request.new_recipients)?;
        let decrypted_content = self.decrypt_all_values()?;
        let old_wrap = self.document().wrap();
        let kept_flags = collect_entry_disclosure(self.document());
        let disclosure = match request.disclosure {
            RewriteDisclosure::MarkAll => EntryDisclosure::Uniform(true),
            RewriteDisclosure::KeepPerEntry => EntryDisclosure::PerEntry(&kept_flags),
        };

        encrypt_kv_draft(
            &decrypted_content,
            &verified_members,
            self.token_codec(),
            KvDocumentIdentity::Inherit(&self.document().head),
            disclosure,
            |new_wrap| {
                merge_removed_history_from_old(new_wrap, old_wrap, request.removed_recipients)
            },
        )
    }
}
