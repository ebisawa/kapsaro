// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use kapsaro_core::api::doctor::types::{
    CheckId, DeviceIssue, DoctorCheck, DoctorKeyExpiry, DoctorKeySource, DoctorKeySummary,
    DoctorReason, DoctorSubject, KeyIssue, MemberIssue, OverallState, ReaderRole,
    UnsafeEntryReason, WorkspaceIssue,
};

use super::{
    issue, keystore_key, lines, member_key, options, run, workspace, Parts, ALICE_KID, LOCAL,
    LOCAL_STATE, PROJECT, WORKSPACE,
};

/// What a blocked check says after the check's name.
const NOT_RUN: &str = "not checked: a check it depends on found a problem first";

fn filed(target: usize, check: DoctorCheck) -> DoctorCheck {
    DoctorCheck {
        target: Some(target),
        ..check
    }
}

/// The check `id`, named `name`, that the checks at `blockers` kept from
/// running; none when the check that kept it out did not run either.
fn blocked(target: usize, id: CheckId, name: &str, blockers: Vec<usize>) -> DoctorCheck {
    let subject = DoctorSubject::General(id.as_str().into());
    let message = format!("{name} {NOT_RUN}");
    let mut check = filed(target, DoctorCheck::not_checked(id, subject, message));
    check.blocked_by = Some(blockers);
    check
}

fn keyless() -> DoctorKeySummary {
    DoctorKeySummary {
        source: DoctorKeySource::Keystore,
        member_handle: None,
        kid: None,
        expiry: None,
        unloadable: false,
    }
}

/// A private key file others can read, which keeps key.pair from loading it.
fn exposed_private_key() -> Parts {
    let mut parts = Parts::alice();
    parts.key.unloadable = true;
    parts.workspaces = vec![workspace(
        PROJECT,
        ReaderRole::Active,
        &["alice", "bob"],
        &[],
        1,
    )];
    let path = format!("{LOCAL_STATE}/keys/alice/{ALICE_KID}/private.json");
    let exposed = DeviceIssue::PrivateKeyFileExposed {
        path: path.clone().into(),
    };
    let subject = DoctorSubject::Path(path.clone());
    let message = "Private key file can be read by other users";
    let files = DoctorCheck::issue(CheckId::DeviceFiles, exposed.clone(), subject, message);
    parts.checks.push(filed(LOCAL, files));
    parts
        .checks
        .push(blocked(LOCAL, CheckId::KeyPair, "Key pair", vec![1]));
    let mut first = issue(1, exposed, None);
    first.checks = vec![1];
    first.actions = vec![run(&["chmod", "--", "go-rwx", &path])];
    parts.issues = vec![first];
    parts.state = OverallState::NotReady;
    parts
}

/// One state, one issue: the device row names it, and the key row points at
/// it because the key can't be used until it is fixed.
#[test]
fn test_doctor_text_exposed_private_key_is_one_issue_two_rows_point_at() {
    assert_eq!(
        exposed_private_key().format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2717} Your key      alice \u{b7} private key can't be used       \u{2192} 1",
            "  \u{2713} Members       2 active",
            "  \u{2713} Secrets       1 store \u{b7} every member can read it",
            "  \u{2717} This device   a private key is open to others         \u{2192} 1",
            "",
            "  Must fix",
            "  1  Your private key is open to other users",
            "     kapsaro refuses to use a private key others can read or write.",
            "     Run     chmod -- go-rwx ~/.config/kapsaro/keys/alice/ALICEKID/private.json",
        ])
    );
}

/// -v lists a check a prerequisite kept out under the name of the check, with
/// nothing of its own to explain; the row points at the issue that kept it out.
#[test]
fn test_doctor_text_verbose_names_a_blocked_check() {
    let mut options = options();
    options.verbose = true;

    let output = exposed_private_key().format(&options);

    let line = format!("      \u{2013} Key pair {NOT_RUN}\n");
    assert!(output.contains(&line), "{output}");
}

#[test]
fn test_doctor_text_expired_key_is_refused() {
    let mut parts = Parts::alice();
    let expires_at = "2026-12-01T09:00:00Z";
    parts.key.expiry = Some(DoctorKeyExpiry {
        expires_at: expires_at.into(),
        days_remaining: -16,
    });
    let expired = KeyIssue::ActiveKeyExpired {
        expires_at: expires_at.into(),
    };
    let subject = DoctorSubject::General(ALICE_KID.into());
    let check = DoctorCheck::issue(CheckId::KeyExpiry, expired.clone(), subject, "Key expired");
    parts.checks.push(filed(LOCAL, check));
    let mut first = issue(1, expired, None);
    first.checks = vec![1];
    parts.issues = vec![first];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2717} Your key      alice \u{b7} expired on 2026-12-01           \u{2192} 1",
            "  \u{2713} Members       1 active",
            "  \u{2713} Secrets       1 store \u{b7} every member can read it",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  Must fix",
            "  1  Your key expired on 2026-12-01",
            "     kapsaro refuses to use an expired key unless you allow it explicitly.",
        ])
    );
}

/// A link in place of the keystore keeps every key check from running; the
/// key row can only say it could not be checked.
#[test]
fn test_doctor_text_unsafe_keystore_entry_leaves_the_key_unchecked() {
    let mut parts = Parts::alice();
    parts.key = keyless();
    parts.workspaces = vec![workspace(
        PROJECT,
        ReaderRole::NonMember,
        &["alice", "bob"],
        &[],
        1,
    )];
    let keys = format!("{LOCAL_STATE}/keys");
    let unsafe_entry = DeviceIssue::UnsafeEntry {
        path: keys.clone().into(),
        reason: UnsafeEntryReason::UnexpectedType,
    };
    let message = "Local state entry is not a file or directory";
    let files = DoctorCheck::issue(
        CheckId::DeviceFiles,
        unsafe_entry.clone(),
        DoctorSubject::Path(keys),
        message,
    );
    parts.checks.extend([
        filed(LOCAL, files),
        blocked(LOCAL, CheckId::KeyKeystore, "Keystore", vec![1]),
        blocked(LOCAL, CheckId::KeyMember, "Active key", vec![1]),
        blocked(LOCAL, CheckId::KeyPair, "Key pair", vec![1]),
    ]);
    let mut first = issue(1, unsafe_entry, None);
    first.checks = vec![1];
    parts.issues = vec![first];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2717} Your key      can't be checked                        \u{2192} 1",
            "  \u{2713} Members       2 active",
            "  \u{2713} Secrets       1 store",
            "  \u{2717} This device   keys/ is not safe to use                \u{2192} 1",
            "",
            "  Must fix",
            "  1  ~/.config/kapsaro/keys is not a file or directory kapsaro wrote",
            "     kapsaro refuses to follow links inside its local state.",
        ])
    );
}

/// A key that can't be loaded keeps the approvals it signed from being read:
/// the device row points at the key's issue and can only say it could not be
/// checked.
#[test]
fn test_doctor_text_unloadable_key_leaves_the_device_unchecked() {
    let mut parts = Parts::alice();
    parts.key.expiry = None;
    let path = format!("{LOCAL_STATE}/keys/alice/{ALICE_KID}/private.json");
    let unloadable = KeyIssue::KeyPairUnloadable { path: path.clone() };
    let reason = "private.json: invalid JSON";
    let pair = DoctorCheck::issue(
        CheckId::KeyPair,
        unloadable.clone(),
        DoctorSubject::Path(path),
        "Active key pair could not be loaded",
    )
    .with_reason(reason);
    parts.checks.extend([
        filed(LOCAL, pair),
        blocked(
            LOCAL,
            CheckId::DeviceTrustStore,
            "Local trust store",
            vec![1],
        ),
    ]);
    let mut first = issue(1, unloadable, None);
    first.checks = vec![1];
    first.detail = Some(DoctorReason::Message(reason.into()));
    parts.issues = vec![first];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2717} Your key      alice \u{b7} key can't be loaded             \u{2192} 1",
            "  \u{2713} Members       1 active",
            "  \u{2713} Secrets       1 store \u{b7} every member can read it",
            "  \u{2717} This device   can't be checked                        \u{2192} 1",
            "",
            "  Must fix",
            "  1  Your key can't be loaded",
            "     Restore it from your backup, or create a new key.",
            "     Detail  private.json: invalid JSON",
        ])
    );
}

/// A workspace missing members/active, members/incoming or secrets/ leaves no
/// member or store to read: those rows have no summary, and point at the
/// workspace's issue.
#[test]
fn test_doctor_text_incomplete_workspace_leaves_members_and_secrets_unchecked() {
    let mut parts = Parts::alice();
    parts.workspaces = Vec::new();
    let incomplete = WorkspaceIssue::Incomplete {
        path: WORKSPACE.into(),
    };
    let layout = DoctorCheck::issue(
        CheckId::WorkspaceLayout,
        incomplete.clone(),
        DoctorSubject::Path(WORKSPACE.into()),
        "Workspace is missing members/incoming or secrets",
    );
    parts.checks.extend([
        filed(PROJECT, layout),
        blocked(PROJECT, CheckId::MembersFiles, "Member files", vec![1]),
        blocked(
            PROJECT,
            CheckId::SecretsListing,
            "Secrets directory",
            vec![1],
        ),
    ]);
    let mut first = issue(1, incomplete, Some(PROJECT));
    first.checks = vec![1];
    parts.issues = vec![first];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "  \u{2717} Workspace     incomplete                              \u{2192} 1",
            "  \u{2717} Members       can't be checked                        \u{2192} 1",
            "  \u{2717} Secrets       can't be checked                        \u{2192} 1",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  Must fix",
            "  1  The workspace is incomplete",
            "     members/active, members/incoming or secrets/ is missing.",
        ])
    );
}

/// config.toml that can't be read keeps the keystore and the workspace from
/// being resolved; the workspace is not named, since nothing was read there.
#[test]
fn test_doctor_text_unreadable_config_leaves_key_and_workspace_unchecked() {
    let mut parts = Parts::alice();
    parts.key = keyless();
    parts.workspaces = Vec::new();
    let path = format!("{LOCAL_STATE}/config.toml");
    let invalid = DeviceIssue::ConfigInvalid { path: path.clone() };
    let reason = "expected `=` at line 3";
    let config = DoctorCheck::issue(
        CheckId::DeviceConfig,
        invalid.clone(),
        DoctorSubject::Path(path),
        "Configuration could not be read",
    )
    .with_reason(reason);
    parts.checks.extend([
        filed(LOCAL, config),
        blocked(LOCAL, CheckId::KeyKeystore, "Keystore", vec![1]),
        blocked(LOCAL, CheckId::KeyMember, "Active key", vec![1]),
        blocked(LOCAL, CheckId::KeyPair, "Key pair", vec![1]),
        blocked(
            PROJECT,
            CheckId::WorkspaceTarget,
            "Workspace selection",
            vec![1],
        ),
    ]);
    let mut first = issue(1, invalid, None);
    first.checks = vec![1];
    first.detail = Some(DoctorReason::Message(reason.into()));
    parts.issues = vec![first];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed",
            "",
            "  \u{2717} Your key      can't be checked                        \u{2192} 1",
            "  \u{2717} This device   config.toml can't be read               \u{2192} 1",
            "",
            "  Must fix",
            "  1  ~/.config/kapsaro/config.toml can't be read",
            "     kapsaro reads its settings from this file before anything else.",
            "     Detail  expected `=` at line 3",
        ])
    );
}

/// A runner reading with strict key checking can't approve bob's key at a
/// prompt, so both stores bob holds up are out of reach: the members row
/// names the issue, and the secrets row points at it.
#[test]
fn test_doctor_text_ci_unapproved_key_holds_up_the_stores_it_names() {
    let mut parts = Parts::alice();
    parts.key = DoctorKeySummary {
        source: DoctorKeySource::Environment,
        expiry: Some(DoctorKeyExpiry {
            expires_at: "2027-06-30T09:00:00Z".into(),
            days_remaining: 195,
        }),
        ..keystore_key("ci-bot", "CIBOTKID")
    };
    let mut summary = workspace(PROJECT, ReaderRole::Ci, &["ci-bot", "bob"], &[], 2);
    summary.secrets.readable = 0;
    parts.workspaces = vec![summary];
    let stores = vec!["default.kvenc".to_string(), "deploy.kvenc".to_string()];
    let required = MemberIssue::ApprovalRequired {
        members: vec![member_key("bob")],
        stores: stores.clone(),
    };
    let subject = DoctorSubject::General("members/active".into());
    let message = "Active member keys this runner has not approved stop its reads";
    let approval = DoctorCheck::issue(CheckId::MembersApproval, required.clone(), subject, message)
        .with_reason_names(stores.clone());
    parts.checks.extend([
        filed(PROJECT, approval),
        blocked(PROJECT, CheckId::StoreReader, "Store access", vec![1]),
        blocked(PROJECT, CheckId::StoreReader, "Store access", vec![1]),
    ]);
    let mut first = issue(1, required, Some(PROJECT));
    first.checks = vec![1];
    first.detail = Some(DoctorReason::Names(stores));
    parts.issues = vec![first];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} CI not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2713} CI key        ci-bot \u{b7} from KAPSARO_PRIVATE_KEY \u{b7} expires 2027-06-30",
            "  \u{2717} Members       2 active \u{b7} bob not approved on this runner   \u{2192} 1",
            "  \u{2717} Secrets       2 stores \u{b7} none readable with this key       \u{2192} 1",
            "",
            "  Must fix",
            "  1  This runner hasn't approved bob's key",
            "     With strict key checking, reads stop at keys the runner hasn't approved.",
            "     Detail  stores that need it: default, deploy",
        ])
    );
}
