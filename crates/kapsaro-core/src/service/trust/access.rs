// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Trust store access shared by workspace read and rewrap sessions.
//! Pins the directory while reloading verified approvals for each evaluation.

use std::sync::{Arc, OnceLock};

use super::{
    ApprovalConflictHandling, LocalTrustStore, TrustApproval, TrustApprovalOutcome,
    TrustCommandSession, VerifiedLocalTrustStore,
};
use crate::io::trust::paths::TRUST_DIR_NAME;
use crate::service::key::KeyContext;
use crate::support::fs::anchor::AnchoredDir;
use crate::support::fs::relative::{
    ensure_child_dir_restricted_at, open_optional_child_dir, OpenDir,
};
use crate::{Error, Result};

pub(crate) enum TrustAccess<'a> {
    /// A command that found no directory keeps that observation until it writes.
    Command(&'a TrustCommandSession),
    /// An independent session retries missing directories until its first open.
    Lazy {
        home: Option<AnchoredDir>,
        directory: OnceLock<Arc<OpenDir>>,
    },
}

impl TrustAccess<'_> {
    pub(crate) fn lazy(home: Option<AnchoredDir>) -> Self {
        Self::Lazy {
            home,
            directory: OnceLock::new(),
        }
    }

    pub(crate) fn home(&self) -> Option<&AnchoredDir> {
        match self {
            Self::Command(session) => Some(session.home()),
            Self::Lazy { home, .. } => home.as_ref(),
        }
    }

    pub(crate) fn open_directory(&self) -> Result<Option<&Arc<OpenDir>>> {
        match self {
            Self::Command(session) => Ok(session.trust_dir()),
            Self::Lazy { home: None, .. } => Ok(None),
            Self::Lazy {
                home: Some(home),
                directory,
            } => {
                if let Some(dir) = directory.get() {
                    return Ok(Some(dir));
                }
                let Some(opened) = open_optional_child_dir(home, TRUST_DIR_NAME)? else {
                    return Ok(None);
                };
                Ok(Some(directory.get_or_init(|| Arc::new(opened))))
            }
        }
    }

    pub(crate) fn load_store(
        &self,
        key_ctx: &KeyContext,
    ) -> Result<Option<VerifiedLocalTrustStore>> {
        let (Some(home), Some(dir)) = (self.home(), self.open_directory()?) else {
            return Ok(None);
        };
        let store = LocalTrustStore::open_from_anchored_base(home, key_ctx.member_handle().clone());
        Ok(store
            .load_verified_at(dir.as_ref(), key_ctx.inner().local_keystore_access())?
            .map(|loaded| loaded.into_store()))
    }

    pub(crate) fn apply_approvals(
        &self,
        key_ctx: &KeyContext,
        approvals: Vec<TrustApproval>,
    ) -> Result<TrustApprovalOutcome> {
        let home = self.home().ok_or_else(|| {
            Error::build_invalid_operation_error(
                "Local state is required to save trust approvals".to_string(),
            )
        })?;
        let dir = match self {
            Self::Command(session) => session.ensured_trust_directory()?,
            Self::Lazy { directory, .. } => ensure_trust_directory(home, directory)?,
        };
        LocalTrustStore::open_from_anchored_base(home, key_ctx.member_handle().clone())
            .apply_approvals_with_conflict_handling_at(
                dir,
                approvals,
                key_ctx,
                ApprovalConflictHandling::merge(),
            )
    }
}

pub(super) fn ensure_trust_directory<'a>(
    home: &AnchoredDir,
    directory: &'a OnceLock<Arc<OpenDir>>,
) -> Result<&'a Arc<OpenDir>> {
    if let Some(dir) = directory.get() {
        return Ok(dir);
    }
    let opened = ensure_child_dir_restricted_at(home, TRUST_DIR_NAME)?;
    Ok(directory.get_or_init(|| Arc::new(opened)))
}
