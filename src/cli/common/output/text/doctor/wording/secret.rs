// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Wording of the issues with the encrypted stores.
//! Titles name the store from secrets/; area rows name it without the kv extension.

use kapsaro_core::api::doctor::types::{DoctorMemberKey, SecretIssue};

use super::{
    format_count, format_member_group, format_name_list, FixedWording, IssueWording, WordingContext,
};

const STORES_UNLISTED: FixedWording = FixedWording::new("secrets/ can't be listed")
    .explain("kapsaro can't check the stores in this workspace.")
    .phrase("stores can't be listed");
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
        SecretIssue::ReaderNotRecipient { stores } => build_not_shared_wording(context, stores),
        SecretIssue::EnvKeyNotRecipient { stores } => build_env_key_wording(context, stores),
        SecretIssue::ReadRefused { stores } => build_refused_wording(context, stores),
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

/// Members other than the reader a store leaves out.
fn build_missing_recipients_wording(
    context: &WordingContext<'_>,
    store: &str,
    members: &[DoctorMemberKey],
) -> IssueWording {
    let (path, stem) = (context.store(store), context.store_stem(store));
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

/// Stores encrypted before the reader joined; only a member who can read
/// them can share them.
fn build_not_shared_wording(context: &WordingContext<'_>, stores: &[String]) -> IssueWording {
    match stores {
        [only] => IssueWording::new(format!("You can't read {} yet", context.store(only)))
            .explain("It was encrypted before you became a member.")
            .phrase(format!(
                "{} is not shared with you yet",
                context.store_stem(only)
            )),
        _ => IssueWording::new(format!("You can't read {} stores yet", stores.len()))
            .explain("They were encrypted before you became a member.")
            .phrase(format!("{} not shared with you yet", stores.len())),
    }
}

/// Stores a read refuses whatever the reader approves; the detail names the
/// rule.
fn build_refused_wording(context: &WordingContext<'_>, stores: &[String]) -> IssueWording {
    let (title, explanation) = match stores {
        [only] => (
            format!("kapsaro refuses to read {}", context.store(only)),
            "Its signer or recipients break a trust rule.",
        ),
        _ => (
            format!("kapsaro refuses to read {} stores", stores.len()),
            "Their signers or recipients break a trust rule.",
        ),
    };
    IssueWording::new(title)
        .explain(explanation)
        .phrase("refused by a trust rule")
}
