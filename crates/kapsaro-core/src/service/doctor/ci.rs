// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Doctor checks for CI readiness when the environment-variable key mode is active.
//! Covers strict key checking, command scope, private key loading, and CI trust caveats.

use super::finding::{DeviceIssue, DoctorArea, DoctorNoteKind, KeyIssue};
use super::reader::DoctorKeySource;
use super::types::{DoctorCheck, DoctorSubject};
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

/// Environment observations captured by the CLI before service execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorCiReadiness {
    Inactive,
    Active {
        strict_key_checking: DoctorStrictKeyChecking,
        env_key: DoctorEnvironmentKey,
    },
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

    /// Environment-variable key mode with a strict key checking value that parsed.
    pub fn active(strict_key_checking_enabled: bool, env_key: DoctorEnvironmentKey) -> Self {
        let strict_key_checking = if strict_key_checking_enabled {
            DoctorStrictKeyChecking::Enabled
        } else {
            DoctorStrictKeyChecking::Disabled
        };
        Self::Active {
            strict_key_checking,
            env_key,
        }
    }

    /// Environment-variable key mode where the strict key checking value did not parse.
    pub fn active_with_invalid_strict_key_checking(
        reason: String,
        env_key: DoctorEnvironmentKey,
    ) -> Self {
        Self::Active {
            strict_key_checking: DoctorStrictKeyChecking::Invalid(reason),
            env_key,
        }
    }
}

pub fn check_ci_readiness(input: DoctorCiReadiness) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let DoctorCiReadiness::Active {
        strict_key_checking,
        env_key,
    } = input
    else {
        return vec![check_inactive_env_key_mode()];
    };

    checks.push(check_active_env_key_mode());
    checks.extend(check_strict_key_checking(&strict_key_checking));
    checks.push(check_ci_command_scope());
    checks.push(check_env_private_key_load(&env_key));
    checks.push(check_trusted_ci_context());
    checks
}

fn check_inactive_env_key_mode() -> DoctorCheck {
    DoctorCheck::not_applicable(
        "ci.env_key.present",
        DoctorArea::Key,
        DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".to_string()),
        "Environment-variable key mode is not active",
    )
}

fn check_active_env_key_mode() -> DoctorCheck {
    DoctorCheck::ok(
        "ci.env_key.present",
        DoctorArea::Key,
        DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".to_string()),
        "Environment-variable key mode is active",
    )
}

fn check_strict_key_checking(strict_key_checking: &DoctorStrictKeyChecking) -> Vec<DoctorCheck> {
    let subject = DoctorSubject::Environment("KAPSARO_STRICT_KEY_CHECKING".to_string());
    match strict_key_checking {
        DoctorStrictKeyChecking::Enabled => Vec::new(),
        DoctorStrictKeyChecking::Disabled => vec![DoctorCheck::note(
            "ci.strict_key_checking",
            DoctorNoteKind::StrictKeyCheckingOff,
            subject,
            "Strict key checking is disabled for read-path approval cache checks",
        )],
        DoctorStrictKeyChecking::Invalid(reason) => vec![DoctorCheck::issue(
            "ci.strict_key_checking",
            DeviceIssue::StrictKeyCheckingInvalid,
            subject,
            "Strict key checking is configured with a value that cannot be read",
        )
        .with_reason(reason.as_str())],
    }
}

/// The scope env-key mode is held to; it sits with the key whose use it limits.
fn check_ci_command_scope() -> DoctorCheck {
    DoctorCheck::ok(
        "ci.command_scope",
        DoctorArea::Key,
        DoctorSubject::General("env-key mode".to_string()),
        "Env-key mode is restricted to read-only commands plus doctor",
    )
}

fn check_env_private_key_load(env_key: &DoctorEnvironmentKey) -> DoctorCheck {
    let subject = DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".to_string());
    match env_key {
        Ok(_) => DoctorCheck::ok(
            "ci.env_key.load",
            DoctorArea::Key,
            subject,
            "Environment private key can be loaded",
        ),
        Err(error) => DoctorCheck::issue(
            "ci.env_key.load",
            KeyIssue::EnvKeyUnloadable,
            subject,
            "Environment private key could not be loaded",
        )
        .with_reason(error.as_str()),
    }
}

fn check_trusted_ci_context() -> DoctorCheck {
    DoctorCheck::note(
        "ci.trusted_context",
        DoctorNoteKind::CiTrustUnproven,
        DoctorSubject::General("CI platform".to_string()),
        "doctor cannot prove the CI runner, ref, or workflow is trusted",
    )
}
