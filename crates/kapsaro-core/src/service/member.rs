// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Member operations shared by API callers.

use std::collections::HashSet;

pub mod approval;
pub mod mutation;
pub mod query;
pub mod types;
pub mod verification;
pub mod view;

/// Verify and review each requested handle once, in first occurrence order.
fn unique_member_handles(handles: &[String]) -> impl Iterator<Item = &str> {
    let mut seen = HashSet::new();
    handles
        .iter()
        .map(String::as_str)
        .filter(move |handle| seen.insert(*handle))
}
