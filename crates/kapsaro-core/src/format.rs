// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Format parsers and writers
//!
//! This module contains:
//! - codec: base64/base64url wire-format codecs
//! - detection: Automatic input type detection
//! - file: file-enc canonicalization helpers
//! - jcs: JCS (JSON Canonicalization Scheme) normalization (RFC 8785) and token serialization
//! - jwk_identifier: identifier check shared by the key JWK conversions
//! - kem_key: KEM key JWK conversion to and from crypto keys
//! - kv: KV format modules (dotenv and kv-enc)
//! - public_key: PublicKey canonical binding input builders
//! - sig_key: signing key JWK conversion to and from crypto keys
//! - signature: Artifact signature input byte builders

pub(crate) mod codec;
pub(crate) mod content;
pub(crate) mod detection;
pub(crate) mod error;
pub(crate) mod file;
pub(crate) mod jcs;
pub(crate) mod jwk_identifier;
pub(crate) mod kem_key;
pub(crate) mod kid;
pub(crate) mod kv;
pub(crate) mod number;
pub(crate) mod public_key;
pub(crate) mod schema;
pub(crate) mod sig_key;
pub(crate) mod signature;
pub(crate) mod token;
pub(crate) mod trust_store;
pub(crate) mod wrap;

pub use error::FormatError;
