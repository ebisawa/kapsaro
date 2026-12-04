// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Identifier check shared by the KEM and signing key JWK conversions.
//! Reports a mismatching key type, curve or algorithm name in one message shape.

use crate::{Error, Result};

/// Require a JWK identifier to equal the one the scheme is written with.
pub(super) fn expect_identifier(label: &str, expected: &str, actual: &str) -> Result<()> {
    if actual == expected {
        return Ok(());
    }
    Err(Error::build_crypto_error(format!(
        "Invalid {}: expected '{}', got '{}'",
        label, expected, actual
    )))
}
