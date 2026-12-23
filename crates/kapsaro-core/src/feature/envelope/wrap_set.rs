// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Parsed recipient wrap set for envelope decryption.
//! Converts wire wrap items into typed crypto inputs after format validation.

use crate::crypto::types::data::{Ciphertext, Enc};
use crate::format::codec::base64_public::decode_base64url_nopad_array;
use crate::format::wrap::{validate_wrap_items, WrapAlg};
use crate::model::common::WrapItem;
use crate::model::identity::{Kid, MemberHandle};
use crate::support::kid::format_kid_display_lossy;
use crate::{Error, Result};

/// Parsed recipient wrap with validated domain fields.
#[derive(Debug, Clone)]
pub struct RecipientWrap {
    recipient_handle: MemberHandle,
    kid: Kid,
    alg: WrapAlg,
    enc: Enc,
    ct: Ciphertext,
}

impl RecipientWrap {
    /// Convert one wire wrap item into its typed form.
    ///
    /// The structural checks run once in `validate_wrap_items` before the set
    /// is converted. The algorithm is parsed again here to keep it as a typed
    /// value, and `enc` is decoded with the fixed length of that algorithm.
    fn parse(item: &WrapItem) -> Result<Self> {
        let recipient_handle = MemberHandle::try_from(item.recipient_handle.clone())?;
        let kid = Kid::try_from(item.kid.clone())?;
        let alg = WrapAlg::parse(&item.alg)?;
        let enc = alg.decode_enc(&item.enc)?;
        let ct = Ciphertext::from(decode_base64url_nopad_array::<48>(&item.ct, "ct")?.to_vec());
        Ok(Self {
            recipient_handle,
            kid,
            alg,
            enc,
            ct,
        })
    }

    pub fn kid(&self) -> &Kid {
        &self.kid
    }

    pub fn alg(&self) -> WrapAlg {
        self.alg
    }

    pub fn enc(&self) -> &Enc {
        &self.enc
    }

    pub fn ciphertext(&self) -> &Ciphertext {
        &self.ct
    }
}

/// Parsed set of recipient wraps.
#[derive(Debug, Clone)]
pub struct WrapSet {
    items: Vec<RecipientWrap>,
}

impl WrapSet {
    pub fn parse(wrap_items: &[WrapItem], context: &str) -> Result<Self> {
        validate_wrap_items(wrap_items, context)?;

        let items = wrap_items
            .iter()
            .map(RecipientWrap::parse)
            .collect::<Result<Vec<_>>>()?;

        Ok(Self { items })
    }

    /// Find the entry addressed to this member under this key id.
    ///
    /// The key id is what the caller selected, and the recipient handle is the
    /// check made on the selection. Only the handle is unique across a wrap set,
    /// so a key id can appear on more than one entry, and the one that names this
    /// member is taken. A key id whose entries all name somebody else is
    /// reported rather than opened.
    pub fn find_by_kid_for_member(
        &self,
        kid: &Kid,
        member_handle: &MemberHandle,
    ) -> Result<&RecipientWrap> {
        if let Some(wrap_item) = self
            .items
            .iter()
            .find(|item| &item.kid == kid && &item.recipient_handle == member_handle)
        {
            return Ok(wrap_item);
        }

        match self.items.iter().find(|item| &item.kid == kid) {
            Some(wrap_item) => Err(Error::build_crypto_error(format!(
                "wrap_item.rh '{}' does not match member_handle '{}' for kid '{}'",
                wrap_item.recipient_handle,
                member_handle,
                format_kid_display_lossy(kid.as_str())
            ))),
            None => Err(Error::build_crypto_error(format!(
                "No wrap found for kid '{}' (member: {})",
                format_kid_display_lossy(kid.as_str()),
                member_handle
            ))),
        }
    }

    /// The first of the key ids a member holds that an entry is wrapped to.
    pub fn find_held_kid<'a>(&self, held: impl IntoIterator<Item = &'a Kid>) -> Option<&'a Kid> {
        held.into_iter()
            .find(|kid| self.items.iter().any(|item| &item.kid == *kid))
    }

    /// The key id of the entry labelled with this member, if the set holds one.
    ///
    /// The label explains a search that found no key: it names the key the
    /// member was expected to hold. It never decides which entry is opened.
    /// `parse` accepted the set only after its recipient handles were checked
    /// for uniqueness, so at most one entry carries any given label.
    pub fn labelled_kid(&self, member_handle: &MemberHandle) -> Option<&Kid> {
        self.items
            .iter()
            .find(|item| &item.recipient_handle == member_handle)
            .map(|item| &item.kid)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/feature_envelope_wrap_set_test.rs"]
mod feature_envelope_wrap_set_test;
