// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for service/errors.rs helpers.

use crate::service::errors::serialize_to_json_value;
use crate::ErrorKind;
use serde::{Serialize, Serializer};

#[test]
fn test_serialize_to_json_value_serializes_value() {
    let value = serde_json::json!({"name": "alice", "n": 42});
    let converted = serialize_to_json_value(&value).unwrap();
    assert_eq!(converted, value);
}

#[test]
fn test_serialize_to_json_value_failure_maps_to_parse_error() {
    struct AlwaysFailSerialize;
    impl Serialize for AlwaysFailSerialize {
        fn serialize<S: Serializer>(&self, _s: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("forced failure"))
        }
    }

    let err = serialize_to_json_value(&AlwaysFailSerialize).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Parse);
    assert!(err
        .format_user_message()
        .contains("Failed to serialize member document"));
    assert!(err.format_user_message().contains("forced failure"));
    assert!(std::error::Error::source(&err).is_some());
}
