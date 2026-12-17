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
    kid: String,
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
        kid: String,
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
            kid: identity.kid.clone(),
            keystore: None,
        })
    }

    /// The kid of the key the reader reads with.
    pub(super) fn kid(&self) -> &str {
        &self.kid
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

    /// The kid of the wrap the store addresses to the reader's handle.
    pub(super) fn wrap_kid<'a>(&self, store: &'a StoreReading) -> Option<&'a Kid> {
        store.wraps.self_wrap_kid(&self.handle)
    }

    /// Whether a read finds a key of the reader's for the wrap the store
    /// addresses to them: the key they read with, or another key their
    /// keystore holds. The key is not unlocked here; its file is only read.
    pub(super) fn opens(&self, store: &StoreReading) -> bool {
        let Some(kid) = self.wrap_kid(store) else {
            return false;
        };
        if kid.as_str() == self.kid {
            return true;
        }
        (self.keystore.as_ref())
            .is_some_and(|keystore| keystore.load_private_key(&self.handle, kid).is_ok())
    }
}
