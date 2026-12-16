// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Wording of the issues with the reader's own key.
//! Each title says what is wrong with the key; the area row keeps the member handle in front.

use kapsaro_core::api::doctor::types::KeyIssue;

use super::{format_date, format_days, FixedWording, IssueWording, WordingContext};

const KEY_NEEDED: &str = "kapsaro needs your key to read or write secrets.";
const UNSAFE_KEYS: &str = "kapsaro won't load a key from it until it is repaired.";

const NO_KEY: FixedWording = FixedWording::new("You have no key on this device")
    .explain(KEY_NEEDED)
    .phrase("no key on this device");
const OWNER_UNKNOWN: FixedWording = FixedWording::new("kapsaro can't tell which member you are")
    .explain("Run doctor again with -m and your member handle.")
    .phrase("member unknown")
    .with_reason();
const KEYSTORE_UNSAFE: FixedWording = FixedWording::new("Your keystore can't be opened safely")
    .explain(UNSAFE_KEYS)
    .phrase("keystore can't be opened safely")
    .with_reason();
const KEY_DIRECTORY_UNSAFE: FixedWording =
    FixedWording::new("Your key directory can't be inspected safely")
        .explain(UNSAFE_KEYS)
        .phrase("key directory can't be inspected")
        .with_reason();
const UNKNOWN_ENTRIES: FixedWording =
    FixedWording::new("Your keystore holds entries kapsaro doesn't use")
        .explain("Check what they are and remove the ones you don't need.")
        .phrase("unknown entries in the keystore")
        .with_reason();
const PRIVATE_KEY_EXPOSED: FixedWording =
    FixedWording::new("Your private key can be read by other users")
        .explain("kapsaro refuses to use it until only you can read it.")
        .phrase("private key can be read by others");
const PRIVATE_KEY_UNLOADABLE: FixedWording = FixedWording::new("Your private key can't be loaded")
    .explain("Restore it from your backup, or create a new key.")
    .phrase("private key can't be loaded")
    .with_reason();
const EXPIRY_UNKNOWN: FixedWording = FixedWording::new("Your key's expiry can't be determined")
    .explain("Commands that sign fail until this is fixed.")
    .phrase("expiry unknown")
    .with_reason();
const ENV_KEY_UNLOADABLE: FixedWording =
    FixedWording::new("The key in KAPSARO_PRIVATE_KEY can't be loaded")
        .explain("Check the key and KAPSARO_KEY_PASSWORD.")
        .phrase("key can't be loaded")
        .with_reason();

/// The match names every kind, so a kind added to the report does not
/// compile until it is worded.
pub(super) fn build_key_wording(issue: &KeyIssue, context: &WordingContext<'_>) -> IssueWording {
    match issue {
        KeyIssue::NoKeystore { .. } | KeyIssue::EmptyKeystore { .. } => NO_KEY.build(),
        KeyIssue::NoMemberKey { member } => build_member_key_wording(context, member),
        KeyIssue::NoActiveKey { member } => build_active_key_wording(context, member),
        KeyIssue::OwnerUnresolvable => OWNER_UNKNOWN.build(),
        KeyIssue::KeystoreRootUnsafe { .. } => KEYSTORE_UNSAFE.build(),
        KeyIssue::KeystoreMemberUninspectable { .. } => KEY_DIRECTORY_UNSAFE.build(),
        KeyIssue::UnexpectedKeystoreEntries { .. } => UNKNOWN_ENTRIES.build(),
        KeyIssue::ActiveKeySettingUnreadable { member } => {
            build_active_setting_wording(context, member)
        }
        KeyIssue::PrivateKeyExposed { .. } => PRIVATE_KEY_EXPOSED.build(),
        KeyIssue::PrivateKeyUnloadable { .. } => PRIVATE_KEY_UNLOADABLE.build(),
        KeyIssue::ActiveKeyExpiring {
            expires_at,
            days_remaining,
        } => build_expiring_wording(expires_at, *days_remaining),
        KeyIssue::ActiveKeyExpired { expires_at } => build_expired_wording(expires_at),
        KeyIssue::ActiveKeyExpiryUnknown { .. } => EXPIRY_UNKNOWN.build(),
        KeyIssue::EnvKeyUnloadable => ENV_KEY_UNLOADABLE.build(),
    }
}

fn build_member_key_wording(context: &WordingContext<'_>, member: &str) -> IssueWording {
    let title = format!(
        "There is no key for {} on this device",
        context.name(member)
    );
    IssueWording::new(title)
        .explain(KEY_NEEDED)
        .phrase("no key on this device")
}

fn build_active_key_wording(context: &WordingContext<'_>, member: &str) -> IssueWording {
    IssueWording::new(format!("{} has no active key", context.name(member)))
        .explain("Activate one of your keys to read or write secrets.")
        .phrase("no active key")
}

fn build_active_setting_wording(context: &WordingContext<'_>, member: &str) -> IssueWording {
    let title = format!(
        "The active key setting of {} can't be read",
        context.name(member)
    );
    IssueWording::new(title)
        .explain("kapsaro can't tell which of your keys to use.")
        .phrase("active key unknown")
        .with_reason()
}

/// The key row already shows the expiry, so the issue adds no phrase to it.
fn build_expiring_wording(expires_at: &str, days_remaining: i64) -> IssueWording {
    IssueWording::new(format!(
        "Your key expires in {}",
        format_days(days_remaining)
    ))
    .explain(format!(
        "Create a new key before {}, when signing stops working.",
        format_date(expires_at)
    ))
}

fn build_expired_wording(expires_at: &str) -> IssueWording {
    IssueWording::new(format!("Your key expired on {}", format_date(expires_at)))
        .explain("Commands that sign fail until you create a new key.")
}
