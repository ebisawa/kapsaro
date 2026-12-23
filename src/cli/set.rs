// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! set command - set or update a key-value pair in default kv-enc file

use std::io::{self, Read};

use clap::Args;
use zeroize::Zeroizing;

use crate::cli::common::command::{
    open_cli_write_session, run_kv_write_command_with_recovery, CliWriteSession, WriteCommandLabels,
};
use crate::cli::common::context::CliContext;
use crate::cli::common::hidden_input::{prompt_hidden_value, HiddenPrompts};
use crate::cli::common::output::text::print_status;
use crate::cli::common::presentation::tty;
use crate::cli::common::trust::confirm_recipient_set_approval;
use crate::cli::options::{
    AllowExpiredKeyOption, KvStoreNameOption, MemberHandleOption, SigningQuietOptions,
};
use kapsaro_core::api::kv::mutation::set_kv_command_with_recipient_set_confirmation;
use kapsaro_core::api::kv::KvInputEntry;
use kapsaro_core::api::secret::SecretString;
use kapsaro_core::{Error, Result};

#[derive(Args)]
pub(crate) struct SetArgs {
    /// Common options shared across commands
    #[command(flatten)]
    pub common: SigningQuietOptions,

    #[command(flatten)]
    pub allow_expired_key: AllowExpiredKeyOption,

    #[command(flatten)]
    pub member: MemberHandleOption,

    #[command(flatten)]
    pub store: KvStoreNameOption,

    /// Read VALUE from stdin (avoids shell history exposure)
    #[arg(long, conflicts_with = "value")]
    pub stdin: bool,

    /// Key name
    pub key: String,

    /// Value to set (omit to enter it hidden at a prompt, or use --stdin)
    pub value: Option<String>,
}

const SET_VALUE_PROMPTS: HiddenPrompts = HiddenPrompts {
    entry: "Value: ",
    confirmation: "Confirm value: ",
};

/// Where the value to set comes from, decided before any secret is read.
pub(crate) enum SetValueSource {
    Argument(SecretString),
    Stdin,
    Prompt,
}

impl SetValueSource {
    /// Pick the value source from the arguments and whether a terminal can answer a prompt.
    pub(crate) fn select(
        value: Option<String>,
        from_stdin: bool,
        interactive: bool,
    ) -> Result<Self> {
        match (value, from_stdin) {
            (Some(v), _) => Ok(Self::Argument(SecretString::new(v))),
            (None, true) => Ok(Self::Stdin),
            (None, false) if interactive => Ok(Self::Prompt),
            (None, false) => Err(Error::build_invalid_operation_error(
                "VALUE is required in non-interactive mode.\n\
                 Reason: stdin is not a terminal.\n\
                 Action: pass VALUE as an argument or use --stdin.",
            )),
        }
    }

    /// Obtain the value from its source.
    fn load_value(self) -> Result<SecretString> {
        match self {
            Self::Argument(value) => Ok(value),
            Self::Stdin => load_value_from_stdin(),
            Self::Prompt => prompt_hidden_value(&SET_VALUE_PROMPTS),
        }
    }
}

fn load_value_from_stdin() -> Result<SecretString> {
    let mut buf = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut buf)?;
    // Trim trailing newline that is typically appended by echo/pipe
    while matches!(buf.chars().last(), Some('\n' | '\r')) {
        buf.pop();
    }
    Ok(SecretString::from_zeroizing(buf))
}

pub(crate) fn run(args: SetArgs) -> Result<()> {
    let source = SetValueSource::select(args.value, args.stdin, tty::is_interactive())?;
    let context = CliContext::resolve(&args.common)?;
    let allow_expired_key = context.allow_expired_key(args.allow_expired_key.allow_expired_key)?;
    let session = open_cli_write_session(
        &context,
        args.member.member_handle.clone(),
        allow_expired_key,
    )?;
    let value = source.load_value()?;
    let store_name = args.store.name.as_deref();
    set_entry(&session, store_name, &args.key, value)?;
    print_status(
        &set_status_message(&args.key, store_name),
        args.common.quiet.quiet,
    );
    Ok(())
}

fn set_status_message(key: &str, store_name: Option<&str>) -> String {
    format!("Set key '{}' in '{}'", key, store_name.unwrap_or("default"))
}

fn set_entry(
    session: &CliWriteSession,
    store_name: Option<&str>,
    key: &str,
    value: SecretString,
) -> Result<()> {
    run_kv_write_command_with_recovery(
        session,
        store_name,
        true,
        WriteCommandLabels {
            signer_context: Some(("set input signer", "input signer")),
            recipient_context: "set recipients",
        },
        |trust_plan| {
            let entry = KvInputEntry::new(key.to_string(), copy_set_value(&value));
            set_kv_command_with_recipient_set_confirmation(trust_plan, vec![entry], |outcome, _| {
                confirm_recipient_set_approval(trust_plan.target_path(), outcome)
            })
        },
    )
}

/// Copy the value one write attempt sends.
///
/// A trust store reset runs the write once more, so each attempt takes its own
/// copy of the value the command still holds. Moving the value into the first
/// attempt would leave the retry with nothing to write.
fn copy_set_value(value: &SecretString) -> SecretString {
    SecretString::new(value.expose_secret().to_string())
}

#[cfg(test)]
#[path = "../../tests/unit/internal/cli_set_test.rs"]
mod cli_set_test;
