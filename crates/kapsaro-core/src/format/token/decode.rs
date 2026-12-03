// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Token decoding implementation.

use crate::format::codec::base64_public::decode_base64url_nopad_token;
use crate::format::token::TokenCodec;
use crate::format::FormatError;
use crate::Result;

/// Decode a token's raw bytes, refusing a token longer than `max_len` characters.
/// Returns (bytes, codec).
pub fn decode_token_bytes(token: &str, max_len: usize) -> Result<(Vec<u8>, TokenCodec)> {
    // CBOR tokens were supported in earlier versions and are no longer accepted.
    if token.starts_with("cb:") || token.starts_with("cz:") {
        return Err(FormatError::build_parse_error(
            "CBOR tokens are not supported (use JSON/JCS tokens)",
        )
        .into());
    }

    let data = decode_base64url_nopad_token(token, "token", max_len)?;
    Ok((data, TokenCodec::JsonJcs))
}
