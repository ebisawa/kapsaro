// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use crate::feature::context::expiry::{check_key_expiry, compute_days_remaining, KeyExpiryStatus};
use time::OffsetDateTime;

fn rfc3339(dt: OffsetDateTime) -> String {
    dt.format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn future_time(days: i64) -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now + time::Duration::days(days)
}

fn past_time(days: i64) -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now - time::Duration::days(days)
}

// --- compute_days_remaining ---

/// Whole days are counted down to the second and rounded down, so a key with
/// hours left has zero days left and a key past its expiry by hours has a
/// negative count.
#[test]
fn test_compute_days_remaining_rounds_down_to_whole_days() {
    let now = OffsetDateTime::now_utc();
    let in_hours = |hours: i64| rfc3339(now + time::Duration::hours(hours));

    let days = |hours| compute_days_remaining(&in_hours(hours), now).unwrap();

    assert_eq!(days(73), 3);
    assert_eq!(days(23), 0);
    assert_eq!(days(-1), -1);
    assert_eq!(days(-25), -2);
}

// --- check_key_expiry ---

#[test]
fn test_check_key_expiry_valid() {
    let expires_at = rfc3339(future_time(365));
    let now = OffsetDateTime::now_utc();
    let status = check_key_expiry(&expires_at, now).unwrap();
    assert!(matches!(status, KeyExpiryStatus::Valid));
}

#[test]
fn test_check_key_expiry_expiring_soon() {
    let expires_at = rfc3339(future_time(15));
    let now = OffsetDateTime::now_utc();
    let status = check_key_expiry(&expires_at, now).unwrap();
    match status {
        KeyExpiryStatus::ExpiringSoon { days_remaining, .. } => {
            assert!(days_remaining <= 30);
            assert!(days_remaining > 0);
        }
        other => panic!("Expected ExpiringSoon, got {:?}", other),
    }
}

#[test]
fn test_check_key_expiry_expired() {
    let expires_at = rfc3339(past_time(1));
    let now = OffsetDateTime::now_utc();
    let status = check_key_expiry(&expires_at, now).unwrap();
    assert!(matches!(status, KeyExpiryStatus::Expired { .. }));
}

#[test]
fn test_check_key_expiry_boundary_exactly_now() {
    // The expiry boundary is inclusive: a key is expired once the current time
    // reaches expires_at, not only after it passes.
    let now = OffsetDateTime::now_utc();
    let expires_at = rfc3339(now);
    let status = check_key_expiry(&expires_at, now).unwrap();
    assert!(matches!(status, KeyExpiryStatus::Expired { .. }));
}

#[test]
fn test_check_key_expiry_boundary_30_days() {
    let now = OffsetDateTime::now_utc();
    // Exactly 30 days from now should be "expiring soon"
    let expires_at = rfc3339(now + time::Duration::days(30));
    let status = check_key_expiry(&expires_at, now).unwrap();
    assert!(matches!(status, KeyExpiryStatus::ExpiringSoon { .. }));
}

#[test]
fn test_check_key_expiry_boundary_31_days() {
    let now = OffsetDateTime::now_utc();
    // 31 days from now should be "valid"
    let expires_at = rfc3339(now + time::Duration::days(31));
    let status = check_key_expiry(&expires_at, now).unwrap();
    assert!(matches!(status, KeyExpiryStatus::Valid));
}

#[test]
fn test_check_key_expiry_invalid_format_fails() {
    let now = OffsetDateTime::now_utc();
    let result = check_key_expiry("not-a-date", now);
    assert!(result.is_err());
}

// Note: write-operation helper functions require `VerifiedExpiresAt`, which is intentionally
// constructed only inside the crate. Their behavior is covered by crate unit tests in
// `src/feature/context/expiry.rs`.
