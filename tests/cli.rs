// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! CLI integration tests module
//!
//! Integration tests for CLI commands using assert_cmd

mod common;
mod config;
mod decrypt;
mod doctor;
#[cfg(unix)]
mod doctor_actions;
#[cfg(unix)]
mod doctor_json;
mod encrypt;
mod env_key_mode;
mod global_run_failure;
mod global_selection;
mod help;
mod identity_key_kinds;
mod init;
mod inspect;
mod join;
mod key;
mod kv;
mod member;
mod output_permissions;
mod pqc_notices;
mod rewrap;
mod run;
mod trust;
mod user_safe_operations;
mod verify;
