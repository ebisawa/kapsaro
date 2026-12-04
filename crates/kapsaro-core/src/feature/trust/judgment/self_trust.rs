// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Self-trust identification.
//! Recognises the operator's own keys so they are never queued for review.

use subtle::Choice;

use crate::crypto::sign::SigPublicKey;
use crate::feature::context::crypto::{LocalKeyIdentity, PublicKeyMatch};
use crate::io::keystore::access::KeystoreAccess;
use crate::model::identity::{Kid, MemberHandle};
use crate::{ErrorKind, Result};

use super::identity::{IntoMemberHandle, TrustIdentity};

#[derive(Debug, Clone, Default)]
pub struct SelfTrustSet {
    member_handle: Option<MemberHandle>,
    sig_public_keys: Vec<SigPublicKey>,
    keystore: Option<KeystoreAccess>,
}

impl SelfTrustSet {
    /// Build a self-trust set from inputs known to be valid.
    ///
    /// Production always goes through `try_new` or the keystore-backed form
    /// because its inputs come off the wire; the panicking form keeps the
    /// tests that spell a literal handle readable.
    #[cfg(test)]
    pub fn new<M, I>(member_handle: M, sig_public_keys: I) -> Self
    where
        M: IntoMemberHandle,
        I: IntoIterator<Item = SigPublicKey>,
    {
        Self::try_new(member_handle, sig_public_keys).expect("self trust inputs must be valid")
    }

    pub fn try_new<M, I>(member_handle: M, sig_public_keys: I) -> Result<Self>
    where
        M: IntoMemberHandle,
        I: IntoIterator<Item = SigPublicKey>,
    {
        let mut set = Self {
            member_handle: Some(member_handle.into_member_handle()?),
            sig_public_keys: Vec::new(),
            keystore: None,
        };
        set.extend_sig_public_keys(sig_public_keys);
        Ok(set)
    }

    pub(crate) fn try_new_with_keystore<M, I>(
        member_handle: M,
        sig_public_keys: I,
        keystore: KeystoreAccess,
    ) -> Result<Self>
    where
        M: IntoMemberHandle,
        I: IntoIterator<Item = SigPublicKey>,
    {
        let mut set = Self::try_new(member_handle, sig_public_keys)?;
        set.keystore = Some(keystore);
        Ok(set)
    }

    pub fn insert_sig_public_key(&mut self, sig_public_key: SigPublicKey) {
        if !self.contains_sig_public_key(&sig_public_key) {
            self.sig_public_keys.push(sig_public_key);
        }
    }

    /// Report whether one of the held keys is this signing public key.
    ///
    /// Every candidate is folded in before the answer is read, so neither the
    /// match itself nor the position it was found at is timed.
    fn contains_sig_public_key(&self, sig_public_key: &SigPublicKey) -> bool {
        self.sig_public_keys
            .iter()
            .fold(Choice::from(0u8), |found, known| {
                found | Choice::from(u8::from(known.ct_matches(sig_public_key)))
            })
            .into()
    }

    pub fn extend_sig_public_keys<I>(&mut self, sig_public_keys: I)
    where
        I: IntoIterator<Item = SigPublicKey>,
    {
        for sig_public_key in sig_public_keys {
            self.insert_sig_public_key(sig_public_key);
        }
    }

    pub fn contains_identity(&self, identity: &TrustIdentity) -> Result<bool> {
        let Some(member_handle) = self.member_handle.as_ref() else {
            return Ok(false);
        };
        if identity.member_handle_value() != member_handle {
            return Ok(false);
        }
        if self.contains_sig_public_key(identity.sig_public_key()) {
            return Ok(true);
        }

        self.load_keystore_identity(identity)
    }

    pub fn member_handle(&self) -> Option<&str> {
        self.member_handle.as_ref().map(MemberHandle::as_str)
    }

    fn load_keystore_identity(&self, identity: &TrustIdentity) -> Result<bool> {
        let Some(member_handle) = self.member_handle.as_ref() else {
            return Ok(false);
        };
        let Some(keystore) = self.keystore.as_ref() else {
            return Ok(false);
        };
        let kid = Kid::try_from(identity.kid())?;
        let public_key = match keystore.load_public_key(member_handle, &kid) {
            Ok(public_key) => public_key,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };

        // The stored key is read out of the directory the handle and kid name,
        // so a document disagreeing with either is local state that contradicts
        // itself, not a key belonging to someone else.
        let expected = LocalKeyIdentity::new(
            member_handle.clone(),
            kid,
            identity.sig_public_key().clone(),
        );
        match expected.check_public_key(&public_key)? {
            PublicKeyMatch::Matches => Ok(true),
            PublicKeyMatch::SignaturePublicKeyMismatch => Ok(false),
            PublicKeyMatch::MemberHandleMismatch => Err(crate::Error::build_config_error(format!(
                "Local self key member_handle mismatch for kid '{}': expected '{}', got '{}'",
                identity.kid(),
                member_handle,
                public_key.protected.subject_handle
            ))),
            PublicKeyMatch::KidMismatch => Err(crate::Error::build_config_error(format!(
                "Local self key kid mismatch for member '{}': expected '{}', got '{}'",
                member_handle,
                identity.kid(),
                public_key.protected.kid
            ))),
        }
    }
}
