// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests how doctor takes KAPSARO_STRICT_KEY_CHECKING before diagnosis.
//! Each value a read accepts maps to its setting, and any other value is kept as its reason.

use std::env;
use std::path::Path;

use crate::cli::common::context::CliContext;
use crate::cli::options::CommonOptions;
use crate::test_utils::EnvGuard;
use kapsaro_core::api::doctor::DoctorStrictKeyChecking;
use kapsaro_test_support::fixture::local_state_temp_dir;
use serial_test::serial;

use super::capture_doctor_strict_key_checking;

const VARIABLE: &str = "KAPSARO_STRICT_KEY_CHECKING";

/// What doctor takes strict key checking to be with the variable set to `value`.
fn capture_with(home: &Path, value: &str) -> DoctorStrictKeyChecking {
    env::set_var(VARIABLE, value);
    let context = CliContext::resolve(&CommonOptions {
        home: Some(home.to_path_buf()),
        ..CommonOptions::default()
    })
    .expect("CLI context should resolve");
    capture_doctor_strict_key_checking(&context)
}

#[test]
#[serial]
fn test_doctor_takes_yes_as_strict_key_checking_on() {
    let _guard = EnvGuard::new(&[VARIABLE]);
    let home = local_state_temp_dir();

    let strict = capture_with(home.path(), "yes");

    assert_eq!(strict, DoctorStrictKeyChecking::Enabled);
}

#[test]
#[serial]
fn test_doctor_takes_no_as_strict_key_checking_off() {
    let _guard = EnvGuard::new(&[VARIABLE]);
    let home = local_state_temp_dir();

    let strict = capture_with(home.path(), "no");

    assert_eq!(strict, DoctorStrictKeyChecking::Disabled);
}

/// A value a read rejects is kept with the reason doctor reports.
#[test]
#[serial]
fn test_doctor_keeps_the_reason_a_value_other_than_yes_or_no_is_rejected() {
    let _guard = EnvGuard::new(&[VARIABLE]);
    let home = local_state_temp_dir();

    let strict = capture_with(home.path(), "maybe");

    let DoctorStrictKeyChecking::Invalid(reason) = strict else {
        panic!("{strict:?}");
    };
    assert!(reason.contains(VARIABLE), "{reason}");
}
