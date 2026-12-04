// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Service-layer error helpers.

#[cfg(test)]
#[path = "../../tests/unit/internal/service_errors_test.rs"]
mod service_errors_test;

/// Serialize a value to `serde_json::Value`, mapping the error to `Error::Parse`.
pub fn serialize_to_json_value<T: serde::Serialize>(value: &T) -> crate::Result<serde_json::Value> {
    serde_json::to_value(value).map_err(|e| {
        crate::Error::build_parse_error_with_source(
            format!("Failed to serialize member document: {}", e),
            e,
        )
    })
}
