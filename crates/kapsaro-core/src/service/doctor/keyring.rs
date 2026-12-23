// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The reader's keys as a read takes them: which signatures are the reader's own, and which wraps they open.
//! A keystore reader's former keys count as a read counts them; a key from the environment stands only for itself.

use crate::crypto::sign::SigPublicKey;
use crate::feature::trust::judgment::{SelfTrustSet, TrustIdentity};
use crate::io::keystore::access::KeystoreAccess;
use crate::model::identity::{Kid, MemberHandle};
use crate::service::key::EnvironmentKeyIdentity;
use crate::Result;

use super::store::StoreReading;

/// The key the reader reads with, and the keys a read takes as theirs.
pub(super) struct ReaderKeyring {
    handle: MemberHandle,
    kid: Kid,
    /// The keystore a read opens the reader's other keys from; none for a
    /// key from the environment.
    keystore: Option<KeystoreAccess>,
    self_trust: SelfTrustSet,
}

impl ReaderKeyring {
    /// A reader with their own key, which `signing` is the public signing
    /// key of once it loaded; the keystore holds every key a read takes as
    /// theirs.
    pub(super) fn from_keystore(
        handle: MemberHandle,
        kid: Kid,
        signing: Option<SigPublicKey>,
        keystore: KeystoreAccess,
    ) -> Result<Self> {
        let self_trust =
            SelfTrustSet::try_new_with_keystore(handle.clone(), signing, keystore.clone())?;
        Ok(Self {
            handle,
            kid,
            keystore: Some(keystore),
            self_trust,
        })
    }

    /// A runner reading with a key from the environment, the only key a read
    /// takes as its own.
    pub(super) fn from_environment(identity: &EnvironmentKeyIdentity) -> Result<Self> {
        let handle = MemberHandle::try_from(identity.member_handle.as_str())?;
        let signing = [identity.signing_public_key.clone()];
        Ok(Self {
            self_trust: SelfTrustSet::try_new(handle.clone(), signing)?,
            handle,
            kid: Kid::try_from(identity.kid.clone())?,
            keystore: None,
        })
    }

    /// The kid of the key the reader reads with.
    pub(super) fn kid(&self) -> &str {
        self.kid.as_str()
    }

    /// Whether a read takes the store's signer for the reader's own key. A
    /// store without a signer key, or whose signer has no identity, has no
    /// key of the reader's. Fails where the read fails on the signer.
    pub(super) fn signs(&self, store: &StoreReading) -> Result<bool> {
        let Some(public_key) = store.proof.signer_public_key.as_ref() else {
            return Ok(false);
        };
        match TrustIdentity::from_public_key(public_key) {
            Ok(identity) => self.owns(&identity),
            Err(_) => Ok(false),
        }
    }

    /// Whether a read takes the key `identity` names for the reader's own,
    /// which it never asks to approve. Fails where the keystore holds the key
    /// under the reader's handle but cannot read it or finds it contradicting
    /// itself, which fails the read.
    pub(super) fn owns(&self, identity: &TrustIdentity) -> Result<bool> {
        self.self_trust.contains_identity(identity)
    }

    /// The kid of the wrap the store labels with the reader's handle.
    pub(super) fn labelled_kid<'a>(&self, store: &'a StoreReading) -> Option<&'a Kid> {
        store.wraps.labelled_kid(&self.handle)
    }

    /// Whether a read opens one of the store's wraps with a key of the
    /// reader's: the key they read with, or another key their keystore holds,
    /// on a wrap that names them. The key is not unlocked here; its file is
    /// only read.
    pub(super) fn opens(&self, store: &StoreReading) -> bool {
        if let Some(kid) = store.wraps.find_held_kid([&self.kid]) {
            return self.is_named_on_wrap(store, kid);
        }
        let Some(keystore) = self.keystore.as_ref() else {
            return false;
        };
        let held = keystore.list_kids(&self.handle).unwrap_or_default();
        store.wraps.find_held_kid(&held).is_some_and(|kid| {
            self.is_named_on_wrap(store, kid)
                && keystore.load_private_key(&self.handle, kid).is_ok()
        })
    }

    fn is_named_on_wrap(&self, store: &StoreReading, kid: &Kid) -> bool {
        (store.wraps)
            .find_by_kid_for_member(kid, &self.handle)
            .is_ok()
    }
}
