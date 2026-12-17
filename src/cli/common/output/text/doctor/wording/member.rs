// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Wording of the issues with the workspace members.
//! Members waiting to join are worded for whoever can accept them, and for the one waiting.

use std::path::Path;

use kapsaro_core::api::doctor::types::{DoctorMemberKey, MemberIssue};

use super::{
    format_count, format_date, format_days, format_member_group, FixedWording, IssueWording,
    WordingContext,
};
use crate::cli::common::output::text::layout::{format_kid_display_text, KidDisplayFallback};

const MEMBERS_UNREADABLE: FixedWording = FixedWording::new("The member list can't be read")
    .explain("kapsaro can't tell who belongs to this workspace.")
    .phrase("member list can't be read");
const NO_ACTIVE_MEMBER: FixedWording = FixedWording::new("The workspace has no active member")
    .explain("Nobody can read or write its secrets.")
    .phrase("no active member");
const NOT_A_MEMBER: FixedWording = FixedWording::new("You are not a member of this workspace")
    .explain("Join it to ask the members for access to its secrets.");

/// The match names every kind, so a kind added to the report does not
/// compile until it is worded.
pub(super) fn build_member_wording(
    issue: &MemberIssue,
    context: &WordingContext<'_>,
) -> IssueWording {
    match issue {
        MemberIssue::MembersUninspectable => MEMBERS_UNREADABLE.build(),
        MemberIssue::NoActiveMembers { .. } => NO_ACTIVE_MEMBER.build(),
        MemberIssue::ActiveMemberFileInvalid { member, path } => {
            build_invalid_file_wording(context, member, path, "member file")
        }
        MemberIssue::IncomingMemberFileInvalid { member, path } => {
            build_invalid_file_wording(context, member, path, "request to join")
        }
        MemberIssue::IncomingMembersPending { members } => build_pending_wording(context, members),
        MemberIssue::AwaitingApproval { member } => build_awaiting_wording(context, member),
        MemberIssue::NotAMember => NOT_A_MEMBER.build(),
        MemberIssue::DuplicateKid { kid, first, second } => {
            build_duplicate_kid_wording(context, kid, [first, second])
        }
        MemberIssue::KeyExpiring {
            member,
            expires_at,
            days_remaining,
        } => build_expiring_wording(context, member, expires_at, *days_remaining),
        MemberIssue::KeyExpired { member, expires_at } => {
            build_expired_wording(context, member, expires_at)
        }
        MemberIssue::KeyExpiryUnknown { member } => build_expiry_unknown_wording(context, member),
        MemberIssue::GithubVerificationFailed { member } => build_github_wording(context, member),
        MemberIssue::NotApproved { members } => build_not_approved_wording(context, members),
        MemberIssue::ApprovalRequired { members, .. } => {
            build_approval_required_wording(context, members)
        }
        MemberIssue::ApprovalConflict { member, recorded } => {
            build_approval_conflict_wording(context, member, recorded)
        }
        MemberIssue::ReaderKeyUnreadable { key } => build_unreadable_key_wording(context, key),
    }
}

fn build_invalid_file_wording(
    context: &WordingContext<'_>,
    member: &str,
    path: &str,
    what: &str,
) -> IssueWording {
    let member = context.name(member);
    IssueWording::new(format!("{member}'s {what} is invalid"))
        .explain(format!("{} doesn't parse or verify.", context.path(path)))
        .phrase(format!("{member}'s {what} is invalid"))
}

/// Members waiting to join, worded for a reader who accepts them by running
/// the command shown, or who has to ask someone who can.
fn build_pending_wording(context: &WordingContext<'_>, members: &[String]) -> IssueWording {
    let names: Vec<String> = members.iter().map(|member| context.name(member)).collect();
    let (verb, subject) = match names.as_slice() {
        [only] => ("is", only.clone()),
        _ => ("are", "They".to_string()),
    };
    let approver = match (context.offers_run(), context.asked_member()) {
        (true, _) => "you approve them".to_string(),
        (false, Some(asked)) => format!("{asked} approves them"),
        (false, None) => "an active member approves them".to_string(),
    };
    let title = format!("{} {verb} waiting to join", format_member_group(&names));
    IssueWording::new(title).explain(format!("{subject} can't read any secret until {approver}."))
}

/// The reader's own request to join; only an active member can accept it.
fn build_awaiting_wording(context: &WordingContext<'_>, member: &str) -> IssueWording {
    IssueWording::new("Ask an active member to approve you").explain(format!(
        "Push members/incoming/{}.json and open a pull request.",
        context.name(member)
    ))
}

/// Two member files carrying one key ID, named by the handles their file
/// names carry; the paths tell apart two files of one member.
fn build_duplicate_kid_wording(
    context: &WordingContext<'_>,
    kid: &str,
    files: [&String; 2],
) -> IssueWording {
    let [first, second] = files.map(|file| context.name(&extract_member_handle(file)));
    let title = match first == second {
        true => format!("{first}'s two member files share one key ID"),
        false => format!("{first} and {second} share one key ID"),
    };
    let [first_path, second_path] = files.map(|file| context.path(file));
    let kid = format_kid_display_text(kid, KidDisplayFallback::Sanitized);
    IssueWording::new(title)
        .explain(format!(
            "kapsaro can't tell their keys apart:\n{first_path}\n{second_path}\n{kid}"
        ))
        .phrase("two members share a key ID")
}

/// The handle a member file is named after.
fn extract_member_handle(file: &str) -> String {
    let stem = Path::new(file).file_stem().unwrap_or_default();
    stem.to_string_lossy().into_owned()
}

fn build_expiring_wording(
    context: &WordingContext<'_>,
    member: &str,
    expires_at: &str,
    days_remaining: i64,
) -> IssueWording {
    let member = context.name(member);
    let days = format_days(days_remaining);
    let date = format_date(expires_at);
    IssueWording::new(format!("{member}'s key expires in {days}"))
        .explain(format!("Ask {member} to create a new key before {date}."))
        .phrase(format!("{member}'s key expires soon"))
}

fn build_expired_wording(
    context: &WordingContext<'_>,
    member: &str,
    expires_at: &str,
) -> IssueWording {
    let member = context.name(member);
    let date = format_date(expires_at);
    IssueWording::new(format!("{member}'s key expired on {date}"))
        .explain(format!("Ask {member} to create a new key."))
        .phrase(format!("{member}'s key expired"))
}

fn build_expiry_unknown_wording(context: &WordingContext<'_>, member: &str) -> IssueWording {
    let member = context.name(member);
    IssueWording::new(format!("{member}'s key expiry can't be determined"))
        .phrase(format!("{member}'s key expiry unknown"))
}

fn build_github_wording(context: &WordingContext<'_>, member: &str) -> IssueWording {
    let member = context.name(member);
    IssueWording::new(format!("{member}'s key doesn't match their GitHub account"))
        .explain(format!("Confirm with {member} that the key is theirs."))
        .phrase(format!("{member} fails the GitHub check"))
}

fn build_not_approved_wording(
    context: &WordingContext<'_>,
    members: &[DoctorMemberKey],
) -> IssueWording {
    let names: Vec<String> = (members.iter())
        .map(|member| context.name(&member.member_handle))
        .collect();
    let title = match names.as_slice() {
        [only] => format!("{only}'s key is not approved on this device"),
        _ => format!(
            "Keys of {} are not approved on this device",
            format_member_group(&names)
        ),
    };
    IssueWording::new(title)
        .explain("Approving records that you checked their keys on this device.")
        .phrase(format!(
            "{} to approve",
            format_count(names.len(), "key", "keys")
        ))
}

/// A key the reader's approvals hold under another member's handle; reads
/// of every store that uses it stop until the two agree.
fn build_approval_conflict_wording(
    context: &WordingContext<'_>,
    member: &DoctorMemberKey,
    recorded: &str,
) -> IssueWording {
    let (member, recorded) = (context.name(&member.member_handle), context.name(recorded));
    IssueWording::new(format!("You approved {member}'s key as {recorded}'s"))
        .explain("kapsaro won't read stores that use this key until you confirm whose it is.")
        .phrase(format!("{member}'s key approved as {recorded}'s"))
}

/// A key of the reader's own that their keystore can't read; reads of every
/// store that names it fail until its files are repaired.
fn build_unreadable_key_wording(
    context: &WordingContext<'_>,
    key: &DoctorMemberKey,
) -> IssueWording {
    let member = context.name(&key.member_handle);
    let kid = format_kid_display_text(&key.kid, KidDisplayFallback::Sanitized);
    IssueWording::new("A key in your keystore can't be read")
        .explain(format!(
            "kapsaro can't read {member}'s key below, so reads of the stores\n\
             that use it fail until its files are repaired:\n{kid}"
        ))
        .phrase(format!("{member}'s key in the keystore unreadable"))
}

/// Keys a runner reading with strict key checking stops at; it has no prompt
/// to approve them at, so the detail names the stores it can't read.
fn build_approval_required_wording(
    context: &WordingContext<'_>,
    members: &[DoctorMemberKey],
) -> IssueWording {
    let names: Vec<String> = (members.iter())
        .map(|member| context.name(&member.member_handle))
        .collect();
    let (title, phrase) = match names.as_slice() {
        [only] => (
            format!("This runner hasn't approved {only}'s key"),
            format!("{only} not approved on this runner"),
        ),
        _ => (
            format!(
                "This runner hasn't approved the keys of {}",
                format_member_group(&names)
            ),
            format!(
                "{} not approved on this runner",
                format_count(names.len(), "key", "keys")
            ),
        ),
    };
    IssueWording::new(title)
        .explain("With strict key checking, reads stop at keys the runner hasn't approved.")
        .phrase(phrase)
}
