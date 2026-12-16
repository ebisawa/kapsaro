// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Wording of the issues with the encrypted stores.
//! Titles name the store from secrets/; area rows name it without the kv extension.

use kapsaro_core::api::doctor::types::{DoctorMemberKey, EnvKeyRefusedStore, SecretIssue};

use super::{
    format_count, format_member_group, format_name_list, FixedWording, IssueWording, WordingContext,
};

const STORES_UNLISTED: FixedWording = FixedWording::new("secrets/ can't be listed")
    .explain("kapsaro can't check the stores in this workspace.")
    .phrase("stores can't be listed");
const MEMBERS_UNREADABLE: FixedWording = FixedWording::new("The active members can't be read")
    .explain("Who signed each store and who can read it went unchecked.")
    .phrase("members can't be read");
const ENTRY_UNINSPECTABLE: FixedWording =
    FixedWording::new("An entry in secrets/ can't be inspected")
        .phrase("an entry can't be inspected");

/// The match names every kind, so a kind added to the report does not
/// compile until it is worded.
pub(super) fn build_secret_wording(
    issue: &SecretIssue,
    context: &WordingContext<'_>,
) -> IssueWording {
    match issue {
        SecretIssue::ArtifactsUninspectable => STORES_UNLISTED.build(),
        SecretIssue::ActiveMembersUnreadable { .. } => MEMBERS_UNREADABLE.build(),
        SecretIssue::EntryUninspectable => ENTRY_UNINSPECTABLE.build(),
        SecretIssue::StoreDamaged { store, .. } => build_damaged_wording(context, store),
        SecretIssue::SignerNotActive { store, signer } => {
            build_non_member_signer_wording(context, store, signer)
        }
        SecretIssue::SignerHandleConflict {
            store,
            signer,
            active_member,
        } => build_signer_conflict_wording(context, store, signer, active_member),
        SecretIssue::RecipientsUninspectable { store } => {
            build_readers_unknown_wording(context, store)
        }
        SecretIssue::MissingRecipients { store, members } => {
            build_missing_recipients_wording(context, store, members)
        }
        SecretIssue::StaleRecipients { store, recipients } => {
            build_stale_recipients_wording(context, store, recipients)
        }
        SecretIssue::RecipientHandleConflict {
            store,
            artifact_handle,
            active_handle,
            ..
        } => build_label_conflict_wording(context, store, artifact_handle, active_handle),
        SecretIssue::DisclosureHistory { store, removed } => {
            build_disclosure_wording(context, store, *removed)
        }
        SecretIssue::DisclosureHistoryUninspectable { store } => {
            build_history_unreadable_wording(context, store)
        }
        SecretIssue::EnvKeyNotRecipient { stores } => build_env_key_wording(context, stores),
        SecretIssue::EnvKeyRefused { stores } => build_refused_wording(context, stores),
        SecretIssue::EnvKeyRejected { stores } => build_rejected_wording(context, stores),
    }
}

/// Unreadable and tampered stores read the same to the reader: neither can be
/// trusted, so the last trusted version has to come back.
fn build_damaged_wording(context: &WordingContext<'_>, store: &str) -> IssueWording {
    let title = format!(
        "{} is damaged or was changed outside kapsaro",
        context.store(store)
    );
    IssueWording::new(title)
        .explain("kapsaro refuses to read it until it is restored.")
        .phrase(format!("{} is damaged", context.store_stem(store)))
}

fn build_non_member_signer_wording(
    context: &WordingContext<'_>,
    store: &str,
    signer: &DoctorMemberKey,
) -> IssueWording {
    let signer = context.name(&signer.member_handle);
    let title = format!(
        "{} was signed by {signer}, who is not a member",
        context.store(store)
    );
    IssueWording::new(title)
        .explain(format!(
            "Confirm its contents with {signer} before you sign it again."
        ))
        .phrase(format!(
            "{} is signed by a non-member",
            context.store_stem(store)
        ))
}

fn build_signer_conflict_wording(
    context: &WordingContext<'_>,
    store: &str,
    signer: &str,
    active_member: &str,
) -> IssueWording {
    let (signer, owner) = (context.name(signer), context.name(active_member));
    let title = format!(
        "{} names {signer} as its signer, but the key is {owner}'s",
        context.store(store)
    );
    IssueWording::new(title)
        .explain("kapsaro won't trust it until the signer is confirmed.")
        .phrase(format!(
            "{} has a conflicting signer",
            context.store_stem(store)
        ))
}

fn build_readers_unknown_wording(context: &WordingContext<'_>, store: &str) -> IssueWording {
    IssueWording::new(format!(
        "Who can read {} can't be determined",
        context.store(store)
    ))
    .phrase(format!("{}'s readers unknown", context.store_stem(store)))
}

fn build_label_conflict_wording(
    context: &WordingContext<'_>,
    store: &str,
    artifact_handle: &str,
    active_handle: &str,
) -> IssueWording {
    let (label, owner) = (context.name(artifact_handle), context.name(active_handle));
    IssueWording::new(format!(
        "{} labels {owner}'s key as {label}",
        context.store(store)
    ))
    .explain("kapsaro can't tell who that recipient is.")
    .phrase(format!(
        "{} mislabels a recipient",
        context.store_stem(store)
    ))
}

fn build_disclosure_wording(
    context: &WordingContext<'_>,
    store: &str,
    removed: usize,
) -> IssueWording {
    let who = format_count(removed, "removed member", "removed members");
    IssueWording::new(format!(
        "{who} may know the values in {}",
        context.store(store)
    ))
    .explain("Change those values, then clear the history.")
    .phrase(format!(
        "{} has disclosure history",
        context.store_stem(store)
    ))
}

fn build_history_unreadable_wording(context: &WordingContext<'_>, store: &str) -> IssueWording {
    let title = format!(
        "The disclosure history of {} can't be read",
        context.store(store)
    );
    IssueWording::new(title)
        .explain("kapsaro can't tell who may know its values.")
        .phrase(format!(
            "{}'s history can't be read",
            context.store_stem(store)
        ))
}

/// Members a store leaves out, worded for the reader when they are one of them.
fn build_missing_recipients_wording(
    context: &WordingContext<'_>,
    store: &str,
    members: &[DoctorMemberKey],
) -> IssueWording {
    let (path, stem) = (context.store(store), context.store_stem(store));
    if let Some(reader) = members.iter().find(|member| context.is_reader(member)) {
        let (subject, became) = match context.reads_with_env_key() {
            true => ("This key", context.name(&reader.member_handle)),
            false => ("You", "you".to_string()),
        };
        return IssueWording::new(format!("{subject} can't read {path} yet"))
            .explain(format!("It was encrypted before {became} became a member."))
            .phrase(format!("{stem} is not shared with you yet"));
    }
    let names: Vec<String> = (members.iter())
        .map(|member| context.name(&member.member_handle))
        .collect();
    let (became, phrase) = match names.as_slice() {
        [only] => (format!("{only} became a member"), only.clone()),
        _ => (
            "they became members".to_string(),
            format_count(names.len(), "member", "members"),
        ),
    };
    let subject = format_member_group(&names);
    IssueWording::new(format!("{subject} can't read {path} yet"))
        .explain(format!("It was encrypted before {became}."))
        .phrase(format!("{phrase} can't read {stem}"))
}

/// Keys that are no longer active members' and can still decrypt a store.
fn build_stale_recipients_wording(
    context: &WordingContext<'_>,
    store: &str,
    recipients: &[DoctorMemberKey],
) -> IssueWording {
    let (path, stem) = (context.store(store), context.store_stem(store));
    let (title, explanation) = match recipients {
        [only] => {
            let name = context.name(&only.member_handle);
            (
                format!("{name}'s old key can still read {path}"),
                format!("{name}'s key is no longer active; re-encrypt to cut it off."),
            )
        }
        _ => (
            format!("{} old keys can still read {path}", recipients.len()),
            "Those keys are no longer active; re-encrypt to cut them off.".to_string(),
        ),
    };
    IssueWording::new(title)
        .explain(explanation)
        .phrase(format!("old keys can still read {stem}"))
}

fn build_env_key_wording(context: &WordingContext<'_>, stores: &[String]) -> IssueWording {
    let holder = (context.text.reader_handle())
        .map_or("This key".to_string(), |handle| context.name(handle));
    match stores {
        [only] => IssueWording::new(format!("This key can't read {}", context.store(only)))
            .explain(format!("{holder} is not one of its recipients.")),
        _ => {
            let names: Vec<String> = stores
                .iter()
                .map(|store| context.store_stem(store))
                .collect();
            IssueWording::new(format!("This key can't read {} stores", stores.len())).explain(
                format!(
                    "{holder} is not a recipient of {}.",
                    format_name_list(&names)
                ),
            )
        }
    }
}

/// Stores reading refuses for this key whatever the runner approves; the
/// detail names the rule.
fn build_rejected_wording(context: &WordingContext<'_>, stores: &[String]) -> IssueWording {
    let (title, explanation) = match stores {
        [only] => (
            format!("This key can't read {}", context.store(only)),
            "Its signer or recipients break a trust rule, so kapsaro refuses it.",
        ),
        _ => (
            format!("This key can't read {} stores", stores.len()),
            "Their signers or recipients break a trust rule, so kapsaro refuses them.",
        ),
    };
    IssueWording::new(title)
        .explain(explanation)
        .phrase("refused by a trust rule")
}

/// Stores the runner refuses to open with strict key checking, and the keys
/// in them it has not approved.
fn build_refused_wording(
    context: &WordingContext<'_>,
    stores: &[EnvKeyRefusedStore],
) -> IssueWording {
    let mut members: Vec<String> = Vec::new();
    for member in stores.iter().flat_map(|store| &store.members) {
        let name = context.name(&member.member_handle);
        if !members.contains(&name) {
            members.push(name);
        }
    }
    let (title, pronoun) = match stores {
        [only] => (
            format!(
                "Strict key checking keeps this key out of {}",
                context.store(&only.store)
            ),
            "It names",
        ),
        _ => (
            format!(
                "Strict key checking keeps this key out of {} stores",
                stores.len()
            ),
            "They name",
        ),
    };
    IssueWording::new(title).explain(format!(
        "{pronoun} keys this runner hasn't approved: {}.",
        format_name_list(&members)
    ))
}
