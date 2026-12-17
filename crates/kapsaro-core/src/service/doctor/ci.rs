// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! What the caller read from the environment before diagnosis: the environment key and strict key checking.
//! device.strict, device.runner and key.env judge these values; nothing here reads the environment.

use super::reader::DoctorKeySource;
use crate::service::key::EnvironmentKeyIdentity;

/// The key KAPSARO_PRIVATE_KEY holds, or why it could not be loaded.
pub type DoctorEnvironmentKey = std::result::Result<EnvironmentKeyIdentity, String>;

/// Strict key checking as the caller read it before diagnostics began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorStrictKeyChecking {
    Enabled,
    Disabled,
    /// The configured value could not be read, carrying the reason to report.
    Invalid(String),
}

impl DoctorStrictKeyChecking {
    /// Whether a read skips the review of keys the reader has not approved.
    /// A value that cannot be read leaves the review on.
    pub(crate) fn skips_review(&self) -> bool {
        *self == Self::Disabled
    }
}

/// Whether the key comes from the environment, captured by the CLI before
/// service execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorCiReadiness {
    Inactive,
    Active { env_key: DoctorEnvironmentKey },
}

impl DoctorCiReadiness {
    /// Where the reader's key comes from: a key from the environment replaces
    /// the keystore for the whole diagnosis.
    pub(crate) fn key_source(&self) -> DoctorKeySource {
        match self {
            Self::Inactive => DoctorKeySource::Keystore,
            Self::Active { .. } => DoctorKeySource::Environment,
        }
    }

    /// Environment-variable key mode with the key the environment holds.
    pub fn active(env_key: DoctorEnvironmentKey) -> Self {
        Self::Active { env_key }
    }
}
