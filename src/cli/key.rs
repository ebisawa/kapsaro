// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! key command implementation
//!
//! Key management commands:
//! - key new: Generate new key pair
//! - key list: List keys
//! - key activate: Activate a key
//! - key remove: Remove a key
//! - key export: Export public key

use clap::{Args, Subcommand};
use std::path::PathBuf;

use crate::cli::options::{
    ForceOption, LocalOptions, LocalOutputOptions, LocalSigningOptions, MemberHandleOption,
    NoPqcOption, SigningOptions,
};
use kapsaro_core::Result;

mod list;
mod new;
mod operations;

#[derive(Args)]
#[command(disable_help_subcommand = true)]
pub(crate) struct KeyArgs {
    #[command(subcommand)]
    pub command: KeyCommand,
}

impl KeyArgs {
    pub(crate) fn debug_enabled(&self) -> bool {
        match &self.command {
            KeyCommand::Activate(_) | KeyCommand::Remove(_) => false,
            KeyCommand::Export(args) => args.common.debug.debug,
            KeyCommand::List(args) => args.common.debug.debug,
            KeyCommand::New(args) => args.common.debug.debug,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum KeyCommand {
    /// Activate a key
    Activate(ActivateArgs),
    /// Export a key
    Export(ExportArgs),
    /// List keys
    List(ListArgs),
    /// Generate new key pair
    New(NewArgs),
    /// Remove a key
    Remove(RemoveArgs),
}

#[derive(Args)]
pub(crate) struct NewArgs {
    /// Common options shared across commands
    #[command(flatten)]
    pub common: SigningOptions,

    /// Expiration date (RFC3339 format)
    #[arg(long, conflicts_with = "valid_for")]
    pub expires_at: Option<String>,

    /// GitHub username for identity binding
    #[arg(long)]
    pub github_user: Option<String>,

    #[command(flatten)]
    pub member: MemberHandleOption,

    /// Do not activate the generated key
    #[arg(long)]
    pub no_activate: bool,

    #[command(flatten)]
    pub no_pqc: NoPqcOption,

    /// Validity period (e.g., 1y, 365d, 6m)
    #[arg(long)]
    pub valid_for: Option<String>,
}

#[derive(Args)]
pub(crate) struct ListArgs {
    /// Common options shared across commands
    #[command(flatten)]
    pub common: LocalOutputOptions,

    #[command(flatten)]
    pub member: MemberHandleOption,
}

#[derive(Args)]
pub(crate) struct ActivateArgs {
    /// Common options shared across commands
    #[command(flatten)]
    pub common: LocalOptions,

    #[command(flatten)]
    pub member: MemberHandleOption,

    /// Key ID to activate [default: newest valid key]
    pub kid: Option<String>,
}

#[derive(Args)]
pub(crate) struct RemoveArgs {
    /// Common options shared across commands
    #[command(flatten)]
    pub common: LocalSigningOptions,

    #[command(flatten)]
    pub force: ForceOption,

    #[command(flatten)]
    pub member: MemberHandleOption,

    /// Key ID to remove
    pub kid: String,
}

#[derive(Args)]
#[command(override_usage = "\
kapsaro key export [OPTIONS] -o <OUT> [KID]
       kapsaro key export --private [OPTIONS] [--stdout] [KID]")]
pub(crate) struct ExportArgs {
    /// Common options shared across commands
    #[command(flatten)]
    pub common: SigningOptions,

    #[command(flatten)]
    pub member: MemberHandleOption,

    /// Key ID to export [default: active key]
    pub kid: Option<String>,

    /// Output file path
    #[arg(long, short = 'o', required_unless_present = "private")]
    pub out: Option<PathBuf>,

    /// Write exported private key to stdout
    #[arg(long, requires = "private", conflicts_with = "out")]
    pub stdout: bool,

    /// Allow export passwords below the recommended 20-byte minimum
    #[arg(long, requires = "private")]
    pub allow_weak_password: bool,

    /// Export password-protected portable private key
    #[arg(long)]
    pub private: bool,
}

pub(crate) fn run(args: KeyArgs) -> Result<()> {
    match args.command {
        KeyCommand::Activate(args) => operations::run_activate(args),
        KeyCommand::Export(args) => {
            if args.private {
                operations::run_export_private(args)
            } else {
                operations::run_export(args)
            }
        }
        KeyCommand::List(args) => list::run(args),
        KeyCommand::New(args) => new::run(args),
        KeyCommand::Remove(args) => operations::run_remove(args),
    }
}
