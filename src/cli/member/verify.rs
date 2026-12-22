// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! `member verify` command.
//! Verifies active member public keys and offers to approve them.

use crate::cli::common::context::CliContext;
use crate::cli::common::key_context::load_trust_command_session;
use crate::cli::common::output::member::print_member_approval_results;
use crate::cli::common::output::member::print_member_verification_results;
use crate::cli::common::presentation::tty;
use crate::cli::common::trust::{
    confirm_member_key_approval, run_with_trust_command_session_reset_recovery,
};
use kapsaro_core::api::member::approval::{
    evaluate_members_for_approval, save_member_approvals, MemberApprovalResult,
    MemberApprovalSession,
};
use kapsaro_core::api::member::types::MemberVerificationResult;
use kapsaro_core::api::member::verification::evaluate_members_online;
use kapsaro_core::Error;

use super::VerifyArgs;

/// Return the process exit code: 1 when any member failed verification, 0 otherwise.
pub(crate) fn run(args: VerifyArgs) -> Result<i32, Error> {
    if args.approve {
        run_approve(args)
    } else {
        run_verify_only(args)
    }
}

fn run_verify_only(args: VerifyArgs) -> Result<i32, Error> {
    let context = CliContext::resolve(&args.common)?;
    let results = evaluate_members_online(context.workspace_access()?, &args.member_handles)?;
    print_member_verification_results(args.common.json.json, &results)?;
    Ok(i32::from(
        results.iter().any(MemberVerificationResult::is_failed),
    ))
}

fn run_approve(args: VerifyArgs) -> Result<i32, Error> {
    let context = CliContext::resolve(&args.common)?;
    let workspace = context.workspace_access()?;
    let trust = load_trust_command_session(&context, args.member.member_handle.clone())?;
    let session = MemberApprovalSession::open(workspace, trust)?;
    run_with_trust_command_session_reset_recovery(session.trust_command(), || {
        let mut evaluation = evaluate_members_for_approval(&session, &args.member_handles)?;
        review_approval_candidates(&mut evaluation.results)?;

        let has_new_approvals = evaluation.results.iter().any(|r| r.approved);
        if has_new_approvals {
            save_member_approvals(&session, &evaluation)?;
        }

        print_member_approval_results(args.common.json.json, &evaluation.results)?;
        Ok(i32::from(
            evaluation
                .results
                .iter()
                .any(MemberApprovalResult::is_failed),
        ))
    })
}

fn review_approval_candidates(results: &mut [MemberApprovalResult]) -> Result<(), Error> {
    let requires_review = results.iter().any(|r| r.review_required);
    if !requires_review {
        return Ok(());
    }
    if !tty::is_interactive() {
        return Err(Error::build_invalid_operation_error(
            "member verify --approve requires interactive confirmation".to_string(),
        ));
    }

    for result in results.iter_mut().filter(|r| r.review_required) {
        result.approved = confirm_member_key_approval(result)?;
    }

    Ok(())
}
