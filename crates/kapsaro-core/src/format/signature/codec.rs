// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Artifact signature codec.
//!
//! Encodes signatures of either scheme for wire fields; decoding goes through
//! the signature algorithm because the length depends on it.

use crate::crypto::sign::SignatureBytes;
use crate::format::codec::base64_public::encode_base64url_nopad;

pub(crate) fn encode_signature(signature: &SignatureBytes) -> String {
    encode_base64url_nopad(signature.as_slice())
}
