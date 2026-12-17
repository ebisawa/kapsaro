// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The first line of the doctor text output: whether the reader can use the secrets now.
//! A symbol and a state word, then one sentence that says where.

use kapsaro_core::api::doctor::types::{OverallState, Severity};

use super::context::TextContext;
use super::style::Mark;
use super::wording::format_count;

pub(super) fn format_status_line(context: &TextContext<'_>) -> String {
    let (mark, word) = format_state_word(context);
    let heading = context.palette.heading(mark, &word, true);
    format!("{heading}   {}", format_status_sentence(context))
}

/// A runner reading with KAPSARO_PRIVATE_KEY is told whether CI can go on.
fn format_state_word(context: &TextContext<'_>) -> (Mark, String) {
    let ci = if context.is_ci() { "CI ready" } else { "Ready" };
    match context.view.report.overall_state() {
        OverallState::Ready => (Mark::Ok, ci.to_string()),
        OverallState::ReadyWithActions(count) => (Mark::ToDo, format!("{ci} \u{b7} {count} to do")),
        OverallState::PartlyReady => (Mark::ToDo, "Partly ready".to_string()),
        OverallState::Waiting => (Mark::Waiting, "Waiting for approval".to_string()),
        OverallState::NotReady if context.is_ci() => (Mark::MustFix, "CI not ready".to_string()),
        OverallState::NotReady => (Mark::MustFix, "Not ready".to_string()),
        OverallState::NoWorkspace => (Mark::Waiting, "No workspace".to_string()),
    }
}

fn format_status_sentence(context: &TextContext<'_>) -> String {
    let location = context.format_location();
    let place = location
        .as_deref()
        .map_or(String::new(), |place| format!(" in {place}"));
    match context.view.report.overall_state() {
        OverallState::NoWorkspace => "There is no kapsaro workspace here".to_string(),
        OverallState::NotReady => {
            let must_fix = context.count_issues(Severity::MustFix);
            let problems = format_count(must_fix, "problem", "problems");
            format!("{problems} must be fixed{place}")
        }
        OverallState::Waiting => format_waiting_sentence(context, &place),
        OverallState::PartlyReady => format_partly_sentence(context, &place),
        OverallState::Ready | OverallState::ReadyWithActions(_) if context.is_ci() => {
            match count_readable_stores(context) {
                (_, 0) => format!("There are no stores to read{place}"),
                (readable, stores) => {
                    let stores = format_count(stores, "store", "stores");
                    format!("This key can read {readable} of {stores}{place}")
                }
            }
        }
        // Writing takes a member's key; a reader outside the members reads
        // what older stores still share with them.
        OverallState::Ready | OverallState::ReadyWithActions(_) if context.is_outside_members() => {
            format!("You can read secrets{place}")
        }
        OverallState::Ready | OverallState::ReadyWithActions(_) => {
            format!("You can read and write secrets{place}")
        }
    }
}

/// A reader waiting to join reads nothing yet, unless older stores still
/// list their key.
fn format_waiting_sentence(context: &TextContext<'_>, place: &str) -> String {
    match count_readable_stores(context) {
        (0, _) => format!("You can't read secrets{place} yet"),
        (readable, stores) if readable < stores => {
            let stores = format_count(stores, "store", "stores");
            format!("You can read {readable} of {stores}{place} while you wait")
        }
        _ => format!("You can read secrets{place} while you wait"),
    }
}

fn format_partly_sentence(context: &TextContext<'_>, place: &str) -> String {
    match count_readable_stores(context) {
        (readable, stores) if readable < stores => {
            let stores = format_count(stores, "store", "stores");
            format!("You can read {readable} of {stores}{place}")
        }
        _ => format!("You can't read every secret{place} yet"),
    }
}

/// How many of the shown stores the reader can read, and how many there are.
fn count_readable_stores(context: &TextContext<'_>) -> (usize, usize) {
    let summaries = context
        .shown
        .iter()
        .filter_map(|index| context.summary(*index));
    summaries.fold((0, 0), |(readable, total), summary| {
        let secrets = &summary.secrets;
        (readable + secrets.readable, total + secrets.stores)
    })
}
