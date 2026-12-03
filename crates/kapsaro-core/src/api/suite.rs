// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Public suite notice returned by every operation that writes an artifact.
//! Re-exports the one type that reports which HPKE suites a write leaves its recipients on.

pub use crate::service::artifact::suite_notice::{MixedSuiteWarning, SuiteNotice};
