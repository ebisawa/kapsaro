// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! KV encryption operations

use crate::crypto::rng::generate_secret_array;
use crate::crypto::types::keys::MasterKey;
use crate::feature::context::crypto::SigningContext;
use crate::feature::envelope::entry::encrypt_entry;
use crate::feature::envelope::key_schedule::KvKeySchedule;
use crate::feature::envelope::wrap::{build_wraps_for_recipients, WrapFormat};
use crate::format::kv::document::{KvDocumentBuilder, KvDocumentDraft};
use crate::format::token::TokenCodec;
use crate::model::kv_enc::entry::KvEntryValue;
use crate::model::kv_enc::header::{KvFileAlgorithm, KvHeader, KvWrap};
use crate::model::public_key::VerifiedRecipientKey;
use crate::model::wire::algorithm;
use crate::Result;
use std::collections::HashMap;
use uuid::Uuid;

use super::entry_codec::encode_kv_entries_to_tokens;

/// Where the identity of an encrypted document comes from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum KvDocumentIdentity<'a> {
    /// A new document: a fresh sid and the current time as creation time.
    New,
    /// A re-encryption of an existing document: its sid and creation time stay.
    Inherit(&'a KvHeader),
}

impl KvDocumentIdentity<'_> {
    /// Decide the sid and creation time once, so a new sid is generated only one time.
    fn build_sid_and_created_at(&self, now: &str) -> (Uuid, String) {
        match self {
            Self::New => (Uuid::new_v4(), now.to_string()),
            Self::Inherit(head) => (head.sid, head.created_at.clone()),
        }
    }
}

/// Build KV encryption context: generate master key, create HEAD/WRAP structures
pub(crate) fn build_kv_encryption(
    members: &[VerifiedRecipientKey],
    identity: KvDocumentIdentity<'_>,
    timestamp: &str,
) -> Result<(MasterKey, KvHeader, KvWrap)> {
    let (sid, created_at) = identity.build_sid_and_created_at(timestamp);
    // Generate master key
    let master_key_bytes = generate_secret_array::<32>()?;
    let master_key = MasterKey::from_zeroizing(master_key_bytes);

    // Create HEAD token
    let head_data = KvHeader {
        sid,
        alg: KvFileAlgorithm {
            aead: algorithm::AEAD_XCHACHA20_POLY1305.to_string(),
        },
        created_at,
        updated_at: timestamp.to_string(),
    };

    // Create WRAP items for all recipients
    let wrap_items = build_wraps_for_recipients(members, &sid, &master_key, WrapFormat::Kv)?;

    let wrap_data = KvWrap {
        wrap: wrap_items,
        removed_recipients: None,
    };

    Ok((master_key, head_data, wrap_data))
}

/// How the disclosed flag of each encrypted entry is decided.
#[derive(Debug, Clone, Copy)]
pub(crate) enum EntryDisclosure<'a> {
    /// Every entry gets the same value.
    Uniform(bool),
    /// Each entry keeps the value it had, looked up by entry key.
    PerEntry(&'a HashMap<String, bool>),
}

impl EntryDisclosure<'_> {
    /// An entry with no recorded value is treated as disclosed, the safe side.
    fn of(&self, key: &str) -> bool {
        match self {
            Self::Uniform(disclosed) => *disclosed,
            Self::PerEntry(flags) => flags.get(key).copied().unwrap_or(true),
        }
    }
}

/// Encrypt all KV entries
pub(crate) fn encrypt_kv_entries<V>(
    kv_map: &HashMap<String, V>,
    master_key: &MasterKey,
    sid: &Uuid,
    disclosure: EntryDisclosure<'_>,
) -> Result<Vec<(String, KvEntryValue)>>
where
    V: AsRef<str>,
{
    let key_schedule = KvKeySchedule::extract(master_key, sid)?;
    let mut entries: Vec<_> = kv_map
        .iter()
        .map(|(key, value)| {
            encrypt_entry(
                key,
                value.as_ref(),
                &key_schedule,
                sid,
                "encrypt_kv_entries",
                disclosure.of(key),
            )
            .map(|entry| (key.clone(), entry))
        })
        .collect::<Result<Vec<_>>>()?;

    // Sort for deterministic output
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    Ok(entries)
}

/// Encrypt a KV map as a new kv-enc v1 document, letting the caller adjust the WRAP.
///
/// Tests build their fixtures through this entry; production code states the
/// document identity itself.
///
/// # Arguments
/// * `kv_map` - Key-value map to encrypt
/// * `members` - Verified public keys with attested identity for recipients
/// * `signing` - Signing context (signing_key, signer_kid, signer_pub)
/// * `token_codec` - Token codec to use (JSON/JCS or CBOR)
/// * `disclosed` - Whether every entry value is stored disclosed
/// * `mutate_wrap` - Applied to the freshly built WRAP before entries are encrypted
///
/// # Returns
/// kv-enc v1 format string with SIG line
#[cfg(test)]
pub(crate) fn encrypt_kv_map_with_wrap_mutation<V, F>(
    kv_map: &HashMap<String, V>,
    members: &[VerifiedRecipientKey],
    signing: &SigningContext<'_>,
    token_codec: TokenCodec,
    disclosed: bool,
    mutate_wrap: F,
) -> Result<String>
where
    V: AsRef<str>,
    F: FnOnce(&mut KvWrap) -> Result<()>,
{
    encrypt_kv_map_with_identity(
        kv_map,
        members,
        signing,
        token_codec,
        KvDocumentIdentity::New,
        EntryDisclosure::Uniform(disclosed),
        mutate_wrap,
    )
}

/// Encrypt a KV map under a fresh master key and the given document identity.
pub(crate) fn encrypt_kv_map_with_identity<V, F>(
    kv_map: &HashMap<String, V>,
    members: &[VerifiedRecipientKey],
    signing: &SigningContext<'_>,
    token_codec: TokenCodec,
    identity: KvDocumentIdentity<'_>,
    disclosure: EntryDisclosure<'_>,
    mutate_wrap: F,
) -> Result<String>
where
    V: AsRef<str>,
    F: FnOnce(&mut KvWrap) -> Result<()>,
{
    let (unsigned, master_key) = encrypt_kv_draft(
        kv_map,
        members,
        token_codec,
        identity,
        disclosure,
        mutate_wrap,
    )?;
    super::sign::sign_unsigned_kv_document(unsigned, &master_key, signing)
}

/// Keep the draft and its fresh key together until all wrap changes are complete.
pub(crate) fn encrypt_kv_draft<V, F>(
    kv_map: &HashMap<String, V>,
    members: &[VerifiedRecipientKey],
    token_codec: TokenCodec,
    identity: KvDocumentIdentity<'_>,
    disclosure: EntryDisclosure<'_>,
    mutate_wrap: F,
) -> Result<(KvDocumentDraft, MasterKey)>
where
    V: AsRef<str>,
    F: FnOnce(&mut KvWrap) -> Result<()>,
{
    let timestamp = crate::support::time::generate_current_timestamp()?;
    let (master_key, head_data, mut wrap_data) =
        build_kv_encryption(members, identity, &timestamp)?;
    mutate_wrap(&mut wrap_data)?;

    let entries = encrypt_kv_entries(kv_map, &master_key, &head_data.sid, disclosure)?;
    let encoded = encode_kv_entries_to_tokens(&entries, token_codec)?;

    let unsigned = KvDocumentBuilder::new(head_data, wrap_data, token_codec)
        .with_entries(encoded)
        .build();
    Ok((unsigned, master_key))
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_kv_encrypt_entry_test.rs"]
mod feature_kv_encrypt_entry_test;

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_kv_encrypt_test.rs"]
mod feature_kv_encrypt_test;
