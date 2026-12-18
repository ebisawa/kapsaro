// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! TOFU confirmation and promotion output for rewrap.

use crate::cli::common::output::trust::review::{
    print_candidate_review, print_failed_promotion_reviews,
};
use crate::cli::common::prompt::prompt_yes_no;
#[cfg(test)]
use crate::cli::common::prompt::prompt_yes_no_with_reader;
use kapsaro_core::api::rewrap::promotion::{PromotionReviewPrompt, PromotionReviewView};
use kapsaro_core::Result;
#[cfg(test)]
use std::io::BufRead;

fn promotion_prompt_label() -> &'static str {
    "Accept?"
}

pub(crate) fn confirm_incoming_promotions(
    review_view: &PromotionReviewView,
) -> Result<Vec<String>> {
    collect_confirmed_promotions(review_view, prompt_tofu_confirmation)
}

/// Walk the promotion prompts, answering each from a reader.
///
/// The candidate ordering and the accept/skip bookkeeping stay in
/// `collect_confirmed_promotions`, which both paths call; only the per
/// candidate question is swapped, because the production one needs a terminal.
#[cfg(test)]
pub(crate) fn confirm_incoming_promotions_with_reader(
    review_view: &PromotionReviewView,
    input: &mut impl BufRead,
) -> Result<Vec<String>> {
    collect_confirmed_promotions(review_view, |prompt| {
        prompt_tofu_confirmation_with_reader(prompt, input)
    })
}

fn collect_confirmed_promotions<F>(
    review_view: &PromotionReviewView,
    mut confirm: F,
) -> Result<Vec<String>>
where
    F: FnMut(&PromotionReviewPrompt) -> Result<bool>,
{
    print_failed_promotion_reviews(&review_view.failed_candidates);
    let mut accepted = Vec::new();
    for prompt in &review_view.prompt_candidates {
        if confirm(prompt)? {
            accepted.push(prompt.candidate.member_handle().to_string());
        }
    }
    Ok(accepted)
}

pub(crate) fn print_promotion_summary(promoted_ids: &[String], quiet: bool) {
    if quiet {
        return;
    }
    for member_handle in promoted_ids {
        eprintln!("Promoted '{}' from incoming to active", member_handle);
    }
}

/// Tell the operator that members promoted by a failed rewrap stay active.
///
/// It reaches stderr whatever `--quiet` or `--json` say, as it is advice and
/// not progress.
pub(crate) fn print_unfinished_promotion_note(promoted_ids: &[String]) {
    for line in format_unfinished_promotion_lines(promoted_ids) {
        eprintln!("{line}");
    }
}

/// `member remove` takes one handle, so each promoted member gets its own
/// command. No promoted member means nothing to say.
fn format_unfinished_promotion_lines(promoted_ids: &[String]) -> Vec<String> {
    if promoted_ids.is_empty() {
        return Vec::new();
    }
    let members = promoted_ids
        .iter()
        .map(|member_handle| format!("'{member_handle}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let verb = if promoted_ids.len() == 1 { "is" } else { "are" };
    let removals = promoted_ids
        .iter()
        .map(|member_handle| format!("kapsaro member remove {member_handle}"))
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        format!(
            "Note: {members} {verb} now in members/active, but not every secret was rewrapped for them."
        ),
        format!(
            "Action: Run kapsaro rewrap again to finish. To drop them instead, run {removals} and then kapsaro rewrap."
        ),
    ]
}

fn prompt_tofu_confirmation(prompt: &PromotionReviewPrompt) -> Result<bool> {
    eprintln!("Incoming member '{}':", prompt.candidate.member_handle());
    print_candidate_review(&prompt.candidate);
    prompt_yes_no(promotion_prompt_label(), false)
}

/// Print one candidate review and read its answer from a reader.
#[cfg(test)]
fn prompt_tofu_confirmation_with_reader(
    prompt: &PromotionReviewPrompt,
    input: &mut impl BufRead,
) -> Result<bool> {
    eprintln!("Incoming member '{}':", prompt.candidate.member_handle());
    print_candidate_review(&prompt.candidate);
    prompt_yes_no_with_reader(promotion_prompt_label(), false, input)
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/cli_rewrap_promotion_test.rs"]
mod cli_rewrap_promotion_test;
