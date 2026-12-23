// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Local decryption key selection.

use super::loader::load_verified_private_key_from_keystore;
use super::{CryptoContext, DecryptionKeyInfo, DecryptionKeyResolution, PrivateKeyLoadResult};
use crate::feature::envelope::wrap_set::WrapSet;
use crate::model::identity::{Kid, MemberHandle};
use crate::support::kid::{format_kid_display_lossy, format_kid_half_display_lossy};
use crate::{Error, ErrorKind, Result};
use tracing::debug;

impl CryptoContext {
    /// Select the local key that opens one of the set's entries, by key id.
    ///
    /// Without an explicit selection, the search starts from the key ids this
    /// member holds. The caller confirms the recipient handle of the entry that
    /// carries the selected key id before opening it.
    pub(crate) fn select_local_decryption_key<'a>(
        &'a self,
        wrap_set: &WrapSet,
        member_handle: &str,
    ) -> Result<DecryptionKeyResolution<'a>> {
        let keystore_member_handle = MemberHandle::try_from(member_handle)?;
        let candidate = match &self.selected_kid_override {
            Some(kid) => Some(kid.clone()),
            None => self.find_held_wrap_kid(wrap_set, &keystore_member_handle)?,
        };
        debug!(
            "[CRYPTO] local decryption key: select member_handle={}, explicit_kid={}, candidate_count={}",
            member_handle,
            self.selected_kid_override.is_some(),
            usize::from(candidate.is_some())
        );

        if let Some(kid) = &candidate {
            if kid == &self.kid {
                return Ok(self.active_decryption_key(kid));
            }

            if let Some(resolution) = self.load_fallback_key(&keystore_member_handle, kid)? {
                return Ok(resolution);
            }
        }

        let labelled_kid = wrap_set.labelled_kid(&keystore_member_handle);
        let searched_kid = candidate.as_ref().or(labelled_kid);
        Err(build_missing_decryption_key_error(
            member_handle,
            self.selected_kid_override.as_ref(),
            searched_kid,
            judge_missing_decryption_key(labelled_kid, searched_kid),
        ))
    }

    /// The key id this member holds that an entry is wrapped to, the active
    /// key's before any other. The keystore is listed only when the active key
    /// has no entry, and no key is unlocked here.
    fn find_held_wrap_kid(
        &self,
        wrap_set: &WrapSet,
        keystore_member_handle: &MemberHandle,
    ) -> Result<Option<Kid>> {
        if let Some(kid) = wrap_set.find_held_kid([&self.kid]) {
            return Ok(Some(kid.clone()));
        }
        let Some(local_key_access) = self.local_key_access.as_ref() else {
            return Ok(None);
        };
        let held = local_key_access
            .keystore_access
            .list_kids(keystore_member_handle)?;
        Ok(wrap_set.find_held_kid(&held).cloned())
    }

    /// The key this context already holds, when the search settled on its id.
    fn active_decryption_key(&self, kid: &Kid) -> DecryptionKeyResolution<'_> {
        debug!(
            "[CRYPTO] local decryption key: selected active key (kid: {})",
            format_kid_half_display_lossy(kid.as_str())
        );
        DecryptionKeyResolution::Active {
            private_key: &self.private_key,
            info: DecryptionKeyInfo {
                kid: kid.clone(),
                expires_at: self.local_key_expiry.primary_expires_at().to_string(),
                used_fallback: false,
                key_identity: self.local_key_identity.clone(),
                key_expiry: self.local_key_expiry.clone(),
            },
        }
    }

    /// Open the keystore copy of a key that is not the active one.
    ///
    /// `None` means the caller has to report the key as unavailable: either no
    /// keystore is reachable, or the keystore holds nothing under this key id.
    fn load_fallback_key(
        &self,
        keystore_member_handle: &MemberHandle,
        kid: &Kid,
    ) -> Result<Option<DecryptionKeyResolution<'_>>> {
        let shown_kid = format_kid_half_display_lossy(kid.as_str());
        let Some(local_key_access) = self.local_key_access.as_ref() else {
            debug!("[CRYPTO] local decryption key: fallback unavailable (kid: {shown_kid})");
            return Ok(None);
        };
        debug!("[CRYPTO] local decryption key: try fallback key (kid: {shown_kid})");

        match load_verified_private_key_from_keystore(
            &local_key_access.keystore_access,
            keystore_member_handle,
            kid,
            local_key_access.ssh_backend.as_ref(),
            &local_key_access.ssh_pubkey,
        ) {
            Ok(loaded) => {
                debug!("[CRYPTO] local decryption key: selected fallback key (kid: {shown_kid})");
                Ok(Some(build_fallback_resolution(loaded, kid)))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                debug!("[CRYPTO] local decryption key: fallback key not found (kid: {shown_kid})");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

/// Wrap a key opened from the keystore as the fallback the search settled on.
fn build_fallback_resolution<'a>(
    loaded: PrivateKeyLoadResult,
    kid: &Kid,
) -> DecryptionKeyResolution<'a> {
    DecryptionKeyResolution::Fallback {
        private_key: Box::new(loaded.private_key),
        info: DecryptionKeyInfo {
            kid: kid.clone(),
            expires_at: loaded.key_expiry.primary_expires_at().to_string(),
            used_fallback: true,
            key_identity: loaded.key_identity,
            key_expiry: loaded.key_expiry,
        },
    }
}

/// Which half of the pair a decryption needs was the one that was missing.
///
/// The two are repaired in different places, so a report that does not tell
/// them apart sends the operator to the wrong one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MissingDecryptionKey {
    /// Nothing in the artifact is wrapped to the key id that was searched for.
    Wrap,
    /// The artifact holds a wrap for that key id, and the keystore holds no key
    /// under it.
    LocalKey,
}

/// Say which of the two was missing, from what the search had to work with.
///
/// A wrap for the searched key id is known to exist when the entry labelled with
/// this member carries it. An explicit selection naming another key, or an
/// artifact with no entry for this member, has no wrap behind it whatever the
/// keystore holds.
fn judge_missing_decryption_key(
    labelled_kid: Option<&Kid>,
    searched_kid: Option<&Kid>,
) -> MissingDecryptionKey {
    match (labelled_kid, searched_kid) {
        (Some(labelled_kid), Some(searched_kid)) if labelled_kid == searched_kid => {
            MissingDecryptionKey::LocalKey
        }
        _ => MissingDecryptionKey::Wrap,
    }
}

/// Report the key that could not be selected as what was actually missing.
///
/// A key id the artifact wraps to but the keystore no longer holds is the shape
/// a rotation leaves behind once the old key is removed. Reporting it as a
/// missing wrap would send the operator to the artifact's recipients, which are
/// intact, instead of to the key.
fn build_missing_decryption_key_error(
    member_handle: &str,
    explicit_kid: Option<&Kid>,
    searched_kid: Option<&Kid>,
    missing: MissingDecryptionKey,
) -> Error {
    let searched = searched_kid
        .map(|kid| format_kid_display_lossy(kid.as_str()))
        .unwrap_or_default();
    let message = match (missing, explicit_kid) {
        (MissingDecryptionKey::LocalKey, _) => format!(
            "Wrap found for kid '{}', but no local key with that kid is in the keystore \
             (member: {})",
            searched, member_handle
        ),
        (MissingDecryptionKey::Wrap, Some(_)) => format!(
            "No wrap found for kid '{}' (member: {})",
            searched, member_handle
        ),
        (MissingDecryptionKey::Wrap, None) => format!(
            "No wrap found for any local kid (member: {})",
            member_handle
        ),
    };
    Error::build_crypto_error(message)
}

#[cfg(test)]
#[path = "../../../../tests/unit/internal/feature_context_crypto_decryption_key_test.rs"]
mod feature_context_crypto_decryption_key_test;
