// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Envelope encryption primitives - shared HPKE wrap/unwrap operations.

pub mod binding;
pub mod entry;
pub mod key_possession;
pub mod key_schedule;
pub mod payload;
pub mod signature;
pub mod suite;
pub mod unwrap;
pub mod wrap;
pub mod wrap_set;
