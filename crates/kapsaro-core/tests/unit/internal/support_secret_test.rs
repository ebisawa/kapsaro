// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;

use crate::support::secret::{SecretArray, SecretBytes, SecretString};
use zeroize::Zeroizing;

#[test]
fn test_secret_bytes_to_secret_string() {
    let bytes = SecretBytes::from_zeroizing(Zeroizing::new(b"super-secret".to_vec()));

    let secret = SecretString::try_from(bytes).expect("valid utf-8 should succeed");

    assert_eq!(secret.as_str(), "super-secret");
}

#[test]
fn test_secret_string_debug_is_redacted() {
    let secret = SecretString::new("super-secret".to_string());

    let debug = format!("{secret:?}");

    assert!(debug.contains("REDACTED"), "got: {debug}");
    assert!(!debug.contains("super-secret"), "got: {debug}");
}

#[test]
fn test_secret_string_into_os_string() {
    let secret = SecretString::new("super-secret".to_string());

    let os_string = secret.into_os_string();

    assert_eq!(os_string, OsString::from("super-secret"));
}

#[test]
fn test_secret_array_debug_is_redacted() {
    let secret = SecretArray::from_zeroizing(Zeroizing::new([7u8; 32]));

    let debug = format!("{secret:?}");

    assert!(debug.contains("REDACTED"), "got: {debug}");
    assert!(!debug.contains("7"), "got: {debug}");
}

#[test]
fn test_secret_bytes_to_secret_string_invalid_utf8_omits_plaintext() {
    let mut invalid = b"top-secret-value".to_vec();
    invalid.push(0xff);
    let bytes = SecretBytes::from_zeroizing(Zeroizing::new(invalid));

    let error = SecretString::try_from(bytes).expect_err("invalid utf-8 must be rejected");

    let debug = format!("{error:?}");
    let display = format!("{error}");
    assert!(!debug.contains("top-secret-value"), "got: {debug}");
    assert!(!display.contains("top-secret-value"), "got: {display}");
}

#[test]
fn test_zeroizing_vec_to_secret_string_invalid_utf8_omits_plaintext() {
    let mut invalid = b"another-secret".to_vec();
    invalid.push(0xff);

    let error = SecretString::try_from(Zeroizing::new(invalid))
        .expect_err("invalid utf-8 must be rejected");

    let debug = format!("{error:?}");
    assert!(!debug.contains("another-secret"), "got: {debug}");
}
