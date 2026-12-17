// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use super::{format_doctor_report, DoctorReportView, DoctorTextOptions};
use crate::cli::common::context::LocalStateSource;
use kapsaro_core::api::doctor::types::{
    ActionWithheld, CheckId, DeviceIssue, DoctorAction, DoctorCheck, DoctorDeviceSummary,
    DoctorFingerprint, DoctorIssue, DoctorIssueKind, DoctorKeyExpiry, DoctorKeySource,
    DoctorKeySummary, DoctorMemberFile, DoctorMemberKey, DoctorNote, DoctorNoteKind, DoctorReason,
    DoctorReport, DoctorSecretsSummary, DoctorStoreReaders, DoctorSubject, DoctorTarget,
    DoctorTargetKind, DoctorWorkspaceSummary, MemberIssue, MemberRoster, OverallState, ReaderRole,
    RosterMember, SecretIssue,
};
use kapsaro_core::api::doctor::{DoctorSelection, DoctorWorkspaceSource};

#[path = "cli_common_output_text_doctor_test/blocked.rs"]
mod blocked;
#[path = "cli_common_output_text_doctor_test/kinds.rs"]
mod kinds;
#[path = "cli_common_output_text_doctor_test/shell.rs"]
mod shell;

const HOME: &str = "/home/alice";
const LOCAL_STATE: &str = "/home/alice/.config/kapsaro";
const CURRENT_DIR: &str = "/home/alice/src/app";
const WORKSPACE: &str = "/home/alice/src/app/.kapsaro";
const GLOBAL: &str = "/home/alice/.kapsaro";
const ALICE_KID: &str = "ALICEKID";
const BOB_KID: &str = "BOBKID";
const CAROL_KID: &str = "CAROLKID";
const BOB_FINGERPRINT: &str = "SHA256:oE/s8qizJS5MH7PtbBTg82+8qsiaHJN7s8Ya0x/8Rzk";

const PROJECT: usize = 0;
const GLOBAL_TARGET: usize = 1;
const LOCAL: usize = 2;

/// A report assembled from literal parts, the way a doctor run would leave it.
struct Parts {
    targets: Vec<DoctorTarget>,
    checks: Vec<DoctorCheck>,
    issues: Vec<DoctorIssue>,
    notes: Vec<DoctorNote>,
    key: DoctorKeySummary,
    device: DoctorDeviceSummary,
    workspaces: Vec<DoctorWorkspaceSummary>,
    state: OverallState,
}

impl Parts {
    /// alice alone in the workspace of the repository she works in, with the
    /// global workspace not set up.
    fn alice() -> Self {
        Self {
            targets: vec![
                target(
                    DoctorTargetKind::Workspace,
                    Some(WORKSPACE),
                    DoctorWorkspaceSource::AutoDetect,
                ),
                target(
                    DoctorTargetKind::GlobalWorkspace,
                    Some(GLOBAL),
                    DoctorWorkspaceSource::Global,
                ),
                DoctorTarget {
                    kind: DoctorTargetKind::LocalState,
                    sources: Vec::new(),
                    path: Some(LOCAL_STATE.into()),
                },
            ],
            checks: vec![not_in_use(GLOBAL_TARGET)],
            issues: Vec::new(),
            notes: Vec::new(),
            key: keystore_key("alice", ALICE_KID),
            device: DoctorDeviceSummary {
                home: Some(LOCAL_STATE.into()),
                owner_only: Some(true),
            },
            workspaces: vec![workspace(PROJECT, ReaderRole::Active, &["alice"], &[], 1)],
            state: OverallState::Ready,
        }
    }

    fn format(&self, options: &DoctorTextOptions) -> String {
        let report = DoctorReport::for_test(
            self.targets.clone(),
            self.checks.clone(),
            self.issues.clone(),
            self.state,
        );
        let view = DoctorReportView {
            report: &report,
            notes: &self.notes,
            key: &self.key,
            device: &self.device,
            workspaces: &self.workspaces,
        };
        format_doctor_report(&view, options)
    }

    fn format_plain(&self) -> String {
        self.format(&options())
    }
}

fn options() -> DoctorTextOptions {
    DoctorTextOptions {
        verbose: false,
        color: false,
        current_dir: Some(CURRENT_DIR.into()),
        home_dir: Some(HOME.into()),
        selection: DoctorSelection::default(),
        local_state_source: LocalStateSource::Default,
    }
}

fn target(
    kind: DoctorTargetKind,
    path: Option<&str>,
    source: DoctorWorkspaceSource,
) -> DoctorTarget {
    DoctorTarget {
        kind,
        sources: vec![source],
        path: path.map(Into::into),
    }
}

fn not_in_use(target: usize) -> DoctorCheck {
    let mut check = DoctorCheck::not_applicable(
        CheckId::WorkspaceTarget,
        DoctorSubject::Path(GLOBAL.into()),
        "Workspace is not in use",
    );
    check.target = Some(target);
    check
}

/// members.reader's finding on the reader's standing in the project.
fn standing(kind: MemberIssue) -> DoctorCheck {
    let subject = DoctorSubject::General("reader".into());
    let mut check = DoctorCheck::issue(CheckId::MembersReader, kind, subject, "standing");
    check.target = Some(PROJECT);
    check
}

/// store.reader on a project store not shared with a reader outside the
/// active members.
fn not_shared(store: &str) -> DoctorCheck {
    let mut check = DoctorCheck::not_applicable(
        CheckId::StoreReader,
        DoctorSubject::Artifact(store.into()),
        "The store is not shared with the reader, who is not an active member",
    );
    check.target = Some(PROJECT);
    check
}

fn keystore_key(handle: &str, kid: &str) -> DoctorKeySummary {
    DoctorKeySummary {
        source: DoctorKeySource::Keystore,
        member_handle: Some(handle.into()),
        kid: Some(kid.into()),
        expiry: Some(DoctorKeyExpiry {
            expires_at: "2027-12-16T09:00:00Z".into(),
            days_remaining: 365,
        }),
    }
}

fn kid_of(handle: &str) -> &'static str {
    match handle {
        "alice" => ALICE_KID,
        "bob" => BOB_KID,
        _ => CAROL_KID,
    }
}

fn member_key(handle: &str) -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: handle.into(),
        kid: kid_of(handle).into(),
    }
}

fn member_file(handle: &str, path: &str) -> DoctorMemberFile {
    DoctorMemberFile {
        member_handle: handle.into(),
        path: path.into(),
    }
}

fn roster_member(handle: &str) -> RosterMember {
    RosterMember {
        key: member_key(handle),
        fingerprint: Some(BOB_FINGERPRINT.into()),
    }
}

fn workspace(
    target: usize,
    role: ReaderRole,
    active: &[&str],
    incoming: &[&str],
    stores: usize,
) -> DoctorWorkspaceSummary {
    DoctorWorkspaceSummary {
        workspace: target,
        role,
        members: MemberRoster {
            active: active.iter().map(|handle| roster_member(handle)).collect(),
            incoming: incoming
                .iter()
                .map(|handle| roster_member(handle))
                .collect(),
        },
        secrets: DoctorSecretsSummary {
            stores,
            unreadable: Vec::new(),
            readable: if role == ReaderRole::Active {
                stores
            } else {
                0
            },
        },
    }
}

fn issue(number: usize, kind: impl Into<DoctorIssueKind>, workspace: Option<usize>) -> DoctorIssue {
    DoctorIssue {
        number,
        kind: kind.into(),
        workspace,
        actions: Vec::new(),
        withheld: None,
        detail: None,
        checks: Vec::new(),
    }
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(ToString::to_string).collect()
}

fn run(words: &[&str]) -> DoctorAction {
    DoctorAction::Run { argv: argv(words) }
}

fn ask(member: &str, words: &[&str]) -> DoctorAction {
    DoctorAction::Ask {
        member: member.into(),
        argv: argv(words),
    }
}

fn fingerprint(handle: &str) -> DoctorFingerprint {
    DoctorFingerprint {
        member_handle: handle.into(),
        fingerprint: BOB_FINGERPRINT.into(),
    }
}

fn github_unbound(members: &[&str], workspace: usize) -> DoctorNote {
    DoctorNote {
        kind: DoctorNoteKind::GithubUnbound {
            members: members.iter().map(ToString::to_string).collect(),
        },
        workspace: Some(workspace),
        checks: Vec::new(),
    }
}

fn lines(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// A key with less than a day left is still valid; only a negative count of
/// days means it has expired.
#[test]
fn test_doctor_text_calls_a_key_expired_only_once_its_days_run_negative() {
    let key_row = |days_remaining: i64| {
        let mut parts = Parts::alice();
        parts.key.expiry = Some(DoctorKeyExpiry {
            expires_at: "2027-12-16T09:00:00Z".into(),
            days_remaining,
        });
        let output = parts.format_plain();
        let row = output.lines().find(|line| line.contains("Your key"));
        row.map(ToString::to_string).unwrap_or_default()
    };

    assert_eq!(
        key_row(0),
        "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 0 days"
    );
    assert_eq!(
        key_row(-1),
        "  \u{2713} Your key      alice \u{b7} expired on 2027-12-16"
    );
}

#[test]
fn test_doctor_text_fresh_workspace_answers_ready_with_one_line_per_area() {
    let mut parts = Parts::alice();
    parts.notes = vec![github_unbound(&["alice"], PROJECT)];

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2713} Ready   You can read and write secrets in ./.kapsaro",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "  \u{2713} Members       1 active",
            "  \u{2713} Secrets       1 store \u{b7} every member can read it",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  \u{b7} GitHub  Keys are not bound to GitHub accounts. Compare SSH",
            "            fingerprints in person before you approve a new member.",
            "",
            "  kapsaro doctor -v lists every check",
        ])
    );
}

#[test]
fn test_doctor_text_damaged_store_and_exposed_keys_point_rows_at_numbered_issues() {
    let mut parts = Parts::alice();
    parts.workspaces = vec![workspace(
        PROJECT,
        ReaderRole::Active,
        &["alice", "bob"],
        &[],
        2,
    )];
    parts.device.owner_only = Some(false);
    let damaged = SecretIssue::StoreDamaged {
        store: "default.kvenc".into(),
        path: format!("{WORKSPACE}/secrets/default.kvenc").into(),
    };
    let mut signature = DoctorCheck::issue(
        CheckId::StoreIntegrity,
        damaged.clone(),
        DoctorSubject::Artifact("default.kvenc".into()),
        "Artifact signature verification failed",
    )
    .with_reason("entry DB_PASS: nonce is malformed");
    signature.target = Some(PROJECT);
    parts.checks.push(signature);
    let mut first = issue(1, damaged, Some(PROJECT));
    first.detail = Some(DoctorReason::Message(
        "entry DB_PASS: nonce is malformed".into(),
    ));
    first.actions = vec![DoctorAction::Find {
        argv: argv(&[
            "git",
            "log",
            "--oneline",
            "--",
            ".kapsaro/secrets/default.kvenc",
        ]),
    }];
    first.checks = vec![1];
    let keys = format!("{LOCAL_STATE}/keys");
    let mut second = issue(
        2,
        DeviceIssue::LocalStateExposed {
            path: keys.clone().into(),
        },
        None,
    );
    second.actions = vec![run(&["chmod", "--", "go-rwx", &keys])];
    parts.issues = vec![first, second];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "  \u{2713} Members       2 active",
            "  \u{2717} Secrets       2 stores \u{b7} default is damaged           \u{2192} 1",
            "  ! This device   keys/ can be read by other users        \u{2192} 2",
            "",
            "  Must fix",
            "  1  secrets/default.kvenc is damaged or was changed outside kapsaro",
            "     kapsaro refuses to read it until it is restored.",
            "     Detail  entry DB_PASS: nonce is malformed",
            "     Find    git log --oneline -- .kapsaro/secrets/default.kvenc",
            "             then restore the last version you trust",
            "",
            "  To do",
            "  2  Your key directory can be read by other users",
            "     Run     chmod -- go-rwx ~/.config/kapsaro/keys",
        ])
    );
}

/// bob asked to join: he waits on alice, and is told what to hand her.
#[test]
fn test_doctor_text_incoming_member_waits_for_an_active_member() {
    let mut parts = Parts::alice();
    parts.key = keystore_key("bob", BOB_KID);
    parts.workspaces = vec![workspace(
        PROJECT,
        ReaderRole::Incoming,
        &["alice"],
        &["bob"],
        1,
    )];
    let mut waiting = issue(
        1,
        MemberIssue::AwaitingApproval {
            member: "bob".into(),
        },
        Some(PROJECT),
    );
    waiting.actions = vec![
        ask("alice", &["kapsaro", "rewrap"]),
        DoctorAction::Share {
            value: fingerprint("bob"),
        },
    ];
    parts.checks.push(standing(MemberIssue::AwaitingApproval {
        member: "bob".into(),
    }));
    waiting.checks = vec![parts.checks.len() - 1];
    parts.checks.push(not_shared("default.kvenc"));
    parts.issues = vec![waiting];
    parts.state = OverallState::Waiting;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{25cb} Waiting for approval   You can't read secrets in ./.kapsaro yet",
            "",
            "  \u{2713} Your key      bob \u{b7} expires 2027-12-16, in 365 days",
            "  \u{25cb} Members       waiting to join \u{b7} 1 active (alice)",
            "  \u{25cb} Secrets       1 store \u{b7} not shared with you yet",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  Next",
            "  1  Ask an active member to approve you",
            "     Push members/incoming/bob.json and open a pull request.",
            "     Ask     alice to run kapsaro rewrap",
            "     Share   your SSH fingerprint so alice can verify it:",
            "             SHA256:oE/s8qizJS5MH7PtbBTg82+8qsiaHJN7s8Ya0x/8Rzk",
        ])
    );
}

/// alice sees bob waiting, compares his fingerprint and accepts him herself.
#[test]
fn test_doctor_text_active_member_is_shown_how_to_accept_a_newcomer() {
    let mut parts = Parts::alice();
    parts.workspaces = vec![workspace(
        PROJECT,
        ReaderRole::Active,
        &["alice"],
        &["bob"],
        1,
    )];
    let pending = MemberIssue::IncomingMembersPending {
        members: vec!["bob".into()],
    };
    let mut pending = issue(1, pending, Some(PROJECT));
    pending.actions = vec![
        DoctorAction::Verify {
            value: fingerprint("bob"),
        },
        run(&["kapsaro", "rewrap"]),
    ];
    parts.issues = vec![pending];
    parts.notes = vec![github_unbound(&["alice", "bob"], PROJECT)];
    parts.state = OverallState::ReadyWithActions(1);

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "! Ready \u{b7} 1 to do   You can read and write secrets in ./.kapsaro",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "  ! Members       1 active \u{b7} 1 waiting to join            \u{2192} 1",
            "  \u{2713} Secrets       1 store \u{b7} every member can read it",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  To do",
            "  1  bob is waiting to join",
            "     bob can't read any secret until you approve them.",
            "     Verify  bob's SSH fingerprint, in person or by call:",
            "             SHA256:oE/s8qizJS5MH7PtbBTg82+8qsiaHJN7s8Ya0x/8Rzk",
            "     Run     kapsaro rewrap",
            "",
            "  \u{b7} GitHub  Keys are not bound to GitHub accounts. Compare SSH",
            "            fingerprints in person before you approve a new member.",
        ])
    );
}

/// bob was moved to active by hand, so the store written before still leaves him out.
#[test]
fn test_doctor_text_partly_ready_counts_the_stores_the_reader_can_read() {
    let mut parts = Parts::alice();
    parts.key = keystore_key("bob", BOB_KID);
    let mut summary = workspace(PROJECT, ReaderRole::Active, &["alice", "bob"], &[], 2);
    summary.secrets.unreadable = vec![DoctorStoreReaders {
        store: "prod.kvenc".into(),
        members: vec![member_key("bob")],
    }];
    summary.secrets.readable = 1;
    parts.workspaces = vec![summary];
    let not_shared = SecretIssue::ReaderNotRecipient {
        stores: vec!["prod.kvenc".into()],
    };
    let mut not_shared = issue(1, not_shared, Some(PROJECT));
    not_shared.actions = vec![ask("alice", &["kapsaro", "rewrap"])];
    parts.issues = vec![not_shared];
    parts.state = OverallState::PartlyReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "! Partly ready   You can read 1 of 2 stores in ./.kapsaro",
            "",
            "  \u{2713} Your key      bob \u{b7} expires 2027-12-16, in 365 days",
            "  \u{2713} Members       2 active",
            "  ! Secrets       2 stores \u{b7} prod is not shared with you yet   \u{2192} 1",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  To do",
            "  1  You can't read secrets/prod.kvenc yet",
            "     It was encrypted before you became a member.",
            "     Ask     alice to run kapsaro rewrap",
        ])
    );
}

/// bob was removed from the members, yet the store written before still lists
/// his key: he is told he is not a member, and that he reads the store, which
/// is not the writing a member does.
#[test]
fn test_doctor_text_removed_member_reads_what_is_still_shared_with_them() {
    let mut parts = Parts::alice();
    parts.key = keystore_key("bob", BOB_KID);
    let mut summary = workspace(PROJECT, ReaderRole::NonMember, &["alice"], &[], 1);
    summary.secrets.readable = 1;
    parts.workspaces = vec![summary];
    let mut not_a_member = issue(1, MemberIssue::NotAMember, Some(PROJECT));
    not_a_member.actions = vec![run(&["kapsaro", "join"])];
    parts.issues = vec![not_a_member];
    parts.state = OverallState::ReadyWithActions(1);

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "! Ready \u{b7} 1 to do   You can read secrets in ./.kapsaro",
            "",
            "  \u{2713} Your key      bob \u{b7} expires 2027-12-16, in 365 days",
            "  ! Members       not a member \u{b7} 1 active                 \u{2192} 1",
            "  \u{2713} Secrets       1 store \u{b7} readable with your key",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  To do",
            "  1  You are not a member of this workspace",
            "     Join it to ask the members for access to its secrets.",
            "     Run     kapsaro join",
        ])
    );
}

/// bob asked to join again after his removal, while the store written before
/// still lists his key: he waits to be approved and reads the store meanwhile.
#[test]
fn test_doctor_text_incoming_member_still_listed_reads_while_waiting() {
    let mut parts = Parts::alice();
    parts.key = keystore_key("bob", BOB_KID);
    let one = workspace(PROJECT, ReaderRole::Incoming, &["alice"], &["bob"], 1);
    let mut two = workspace(PROJECT, ReaderRole::Incoming, &["alice"], &["bob"], 2);
    let waiting = MemberIssue::AwaitingApproval {
        member: "bob".into(),
    };
    parts.issues = vec![issue(1, waiting, Some(PROJECT))];
    parts.state = OverallState::Waiting;
    let first_line = |parts: &Parts| parts.format_plain().lines().next().unwrap().to_string();

    let mut all = one.clone();
    all.secrets.readable = 1;
    parts.workspaces = vec![all];
    let reads_all = first_line(&parts);
    two.secrets.readable = 1;
    parts.workspaces = vec![two];
    let reads_some = first_line(&parts);

    assert_eq!(
        reads_all,
        "\u{25cb} Waiting for approval   You can read secrets in ./.kapsaro while you wait"
    );
    assert_eq!(
        reads_some,
        "\u{25cb} Waiting for approval   You can read 1 of 2 stores in ./.kapsaro while you wait"
    );
}

/// A reader outside the members whom some stores still list reads those, and
/// waits on the others, pointing at the issue on their standing.
#[test]
fn test_doctor_text_non_member_counts_the_stores_still_shared_with_them() {
    let mut parts = Parts::alice();
    parts.key = keystore_key("bob", BOB_KID);
    let mut summary = workspace(PROJECT, ReaderRole::NonMember, &["alice"], &[], 2);
    summary.secrets.readable = 1;
    parts.workspaces = vec![summary];
    parts.checks.push(standing(MemberIssue::NotAMember));
    let mut not_a_member = issue(1, MemberIssue::NotAMember, Some(PROJECT));
    not_a_member.checks = vec![parts.checks.len() - 1];
    parts.checks.push(not_shared("later.kvenc"));
    parts.issues = vec![not_a_member];
    parts.state = OverallState::PartlyReady;

    let text = parts.format_plain();

    let secrets = text.lines().find(|line| line.contains("Secrets")).unwrap();
    assert_eq!(
        secrets,
        "  \u{25cb} Secrets       2 stores \u{b7} 1 readable with your key     \u{2192} 1"
    );
}

/// carol's member file is gone, yet the store still names her key.
#[test]
fn test_doctor_text_stale_recipient_must_be_cut_off() {
    let mut parts = Parts::alice();
    let stale = SecretIssue::StaleRecipients {
        store: "default.kvenc".into(),
        recipients: vec![member_key("carol")],
    };
    let mut stale = issue(1, stale, Some(PROJECT));
    stale.actions = vec![run(&[
        "kapsaro",
        "rewrap",
        "--home",
        LOCAL_STATE,
        "-m",
        "alice",
    ])];
    parts.issues = vec![stale];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} Not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "  \u{2713} Members       1 active",
            "  \u{2717} Secrets       1 store \u{b7} old keys can still read default   \u{2192} 1",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  Must fix",
            "  1  carol's old key can still read secrets/default.kvenc",
            "     carol's key is no longer active; re-encrypt to cut it off.",
            "     Run     kapsaro rewrap --home ~/.config/kapsaro -m alice",
        ])
    );
}

#[test]
fn test_doctor_text_without_a_workspace_lists_the_ways_to_start() {
    let mut parts = Parts::alice();
    parts.targets[PROJECT].path = None;
    parts.checks = vec![not_in_use(PROJECT), not_in_use(GLOBAL_TARGET)];
    parts.workspaces = Vec::new();
    parts.state = OverallState::NoWorkspace;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{25cb} No workspace   There is no kapsaro workspace here",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  Start",
            "  kapsaro init             create a workspace in this repository",
            "  kapsaro join             join a teammate's workspace",
            "  kapsaro init --global    keep personal secrets in ~/.kapsaro",
            "",
            "  kapsaro doctor -v lists every check",
        ])
    );
}

/// A command copied from the Start block acts on the local state doctor read;
/// when the commands grow too long to share a line with what they do, each
/// purpose moves under its command so the block stays within 80 columns.
#[test]
fn test_doctor_text_start_commands_repeat_the_selected_home_and_member() {
    let mut parts = Parts::alice();
    parts.targets[PROJECT].path = None;
    parts.workspaces = Vec::new();
    parts.state = OverallState::NoWorkspace;
    let mut options = options();
    options.selection = DoctorSelection {
        home: Some(PathBuf::from("/srv/kapsaro home")),
        member_handle: Some("alice".into()),
        workspace: None,
    };

    let output = parts.format(&options);

    assert!(
        output.contains(&lines(&[
            "  Start",
            "  kapsaro init --home '/srv/kapsaro home' -m alice",
            "      create a workspace in this repository",
            "  kapsaro join --home '/srv/kapsaro home' -m alice",
            "      join a teammate's workspace",
            "  kapsaro init --home '/srv/kapsaro home' -m alice --global",
            "      keep personal secrets in ~/.kapsaro",
        ])),
        "{output}"
    );
}

/// A check that could not run is said in the notes rather than passed over.
#[test]
fn test_doctor_text_notes_each_check_that_could_not_run() {
    let mut parts = Parts::alice();
    let mut owner = DoctorCheck::not_checked(
        CheckId::KeyMember,
        DoctorSubject::Path(format!("{LOCAL_STATE}/keys")),
        "Member handle could not be resolved",
    )
    .with_reason("there is no keystore to name the owner from");
    owner.target = Some(LOCAL);
    parts.checks.push(owner);

    let output = parts.format_plain();

    assert!(
        output.ends_with(&lines(&[
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  \u{b7} Check   Member handle could not be resolved",
            "            there is no keystore to name the owner from",
            "",
            "  kapsaro doctor -v lists every check",
        ])),
        "{output}"
    );
}

/// A runner shows no device row while its local state is fine, and shows it
/// as soon as something there fails the run.
#[test]
fn test_doctor_text_ci_shows_the_device_row_for_a_device_issue() {
    let mut parts = Parts::alice();
    parts.key.source = DoctorKeySource::Environment;
    let mut summary = workspace(PROJECT, ReaderRole::Ci, &["alice"], &[], 1);
    summary.secrets.readable = 1;
    parts.workspaces = vec![summary];
    parts.issues = vec![issue(1, DeviceIssue::StrictKeyCheckingInvalid, None)];
    parts.state = OverallState::NotReady;

    let output = parts.format_plain();

    assert!(
        output.contains(
            "  \u{2717} This device   KAPSARO_STRICT_KEY_CHECKING is invalid   \u{2192} 1\n"
        ),
        "{output}"
    );
}

/// A newcomer's Members row drops the names of the active members when an
/// issue adds to it, so long handles still fit in 80 columns.
#[test]
fn test_doctor_text_newcomer_row_with_an_issue_fits_80_columns() {
    let mut parts = Parts::alice();
    parts.key = keystore_key("bob@example.com", BOB_KID);
    let mut summary = workspace(PROJECT, ReaderRole::Incoming, &[], &[], 1);
    summary.members.active = vec![RosterMember {
        key: DoctorMemberKey {
            member_handle: "test@example.com".into(),
            kid: ALICE_KID.into(),
        },
        fingerprint: None,
    }];
    parts.workspaces = vec![summary];
    let duplicate = MemberIssue::DuplicateKid {
        kid: ALICE_KID.into(),
        first: member_file(
            "test@example.com",
            ".kapsaro/members/active/test@example.com.json",
        ),
        second: member_file(
            "bob@example.com",
            ".kapsaro/members/incoming/bob@example.com.json",
        ),
    };
    let waiting = MemberIssue::AwaitingApproval {
        member: "bob@example.com".into(),
    };
    parts.issues = vec![
        issue(1, duplicate, Some(PROJECT)),
        issue(2, waiting, Some(PROJECT)),
    ];
    parts.state = OverallState::NotReady;

    let output = parts.format_plain();

    let row = "  \u{2717} Members       waiting to join \u{b7} 1 active \u{b7} two members share a key ID   \u{2192} 1\n";
    assert!(output.contains(row), "{output}");
    assert!(
        output.lines().all(|line| line.chars().count() <= 80),
        "{output}"
    );
}

/// The title names the members the two files hold, whatever the files are
/// called, and says so once when both files are one member's.
#[test]
fn test_doctor_text_duplicate_kid_names_the_members_of_both_files() {
    let title = |first: DoctorMemberFile, second: DoctorMemberFile| {
        let mut parts = Parts::alice();
        let duplicate = MemberIssue::DuplicateKid {
            kid: ALICE_KID.into(),
            first,
            second,
        };
        parts.issues = vec![issue(1, duplicate, Some(PROJECT))];
        parts.state = OverallState::NotReady;
        parts.format_plain()
    };

    let same = title(
        member_file("bob", "members/active/renamed.json"),
        member_file("bob", "members/incoming/bob.json"),
    );
    let apart = title(
        member_file("alice", "members/active/alice.json"),
        member_file("bob", "members/incoming/bob.json"),
    );

    assert!(
        same.contains("bob's two member files share one key ID"),
        "{same}"
    );
    assert!(apart.contains("alice and bob share one key ID"), "{apart}");
}

/// With -v every check of local state and of each shown workspace is listed
/// once, also under an area whose summary could not be built.
#[test]
fn test_doctor_text_verbose_lists_each_check_once() {
    let mut parts = Parts::alice();
    parts.workspaces = Vec::new();
    let check = |target: usize, check: DoctorCheck| DoctorCheck {
        target: Some(target),
        ..check
    };
    let uninspectable = MemberIssue::MembersUninspectable;
    parts.checks = vec![
        check(
            LOCAL,
            DoctorCheck::ok(
                CheckId::KeyKeystore,
                DoctorSubject::General("keys".into()),
                "Keystore names the reader",
            ),
        ),
        check(
            LOCAL,
            DoctorCheck::ok(
                CheckId::DeviceConfig,
                DoctorSubject::General("config".into()),
                "Configuration can be read",
            ),
        ),
        check(
            PROJECT,
            DoctorCheck::ok(
                CheckId::WorkspaceTarget,
                DoctorSubject::Path(".kapsaro".into()),
                "Workspace resolved from auto-detection",
            ),
        ),
        check(
            PROJECT,
            DoctorCheck::issue(
                CheckId::MembersFiles,
                uninspectable.clone(),
                DoctorSubject::General("members".into()),
                "Member directories could not be listed",
            ),
        ),
        check(
            PROJECT,
            DoctorCheck::ok(
                CheckId::SecretsListing,
                DoctorSubject::Path(".kapsaro/secrets".into()),
                "1 store found",
            ),
        ),
    ];
    parts.issues = vec![issue(1, uninspectable, Some(PROJECT))];
    parts.state = OverallState::NotReady;
    let mut options = options();
    options.verbose = true;

    let output = parts.format(&options);

    for check in &parts.checks {
        let listed = output
            .lines()
            .filter(|line| line.ends_with(check.id.as_str()))
            .count();
        assert_eq!(listed, 1, "{} in:\n{output}", check.id);
    }
}

/// A workspace in the repository and the global one: the local state rows
/// come once, then each workspace under its own path.
#[test]
fn test_doctor_text_regular_and_global_workspaces_each_get_a_heading() {
    let mut parts = Parts::alice();
    parts.checks = Vec::new();
    let mut project = workspace(PROJECT, ReaderRole::Active, &["alice", "bob"], &[], 2);
    project.secrets.unreadable = vec![DoctorStoreReaders {
        store: "prod.kvenc".into(),
        members: vec![member_key("bob")],
    }];
    parts.workspaces = vec![
        project,
        workspace(GLOBAL_TARGET, ReaderRole::Active, &["alice"], &[], 3),
    ];
    let missing = SecretIssue::MissingRecipients {
        store: "prod.kvenc".into(),
        members: vec![member_key("bob")],
    };
    let mut missing = issue(1, missing, Some(PROJECT));
    missing.actions = vec![run(&["kapsaro", "rewrap"])];
    parts.issues = vec![missing];
    parts.notes = vec![
        github_unbound(&["alice", "bob"], PROJECT),
        github_unbound(&["alice"], GLOBAL_TARGET),
    ];
    parts.state = OverallState::ReadyWithActions(1);

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "! Ready \u{b7} 1 to do   You can read and write secrets in 2 workspaces",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "",
            "  ./.kapsaro   this repository",
            "  \u{2713} Members       2 active",
            "  ! Secrets       2 stores \u{b7} bob can't read prod          \u{2192} 1",
            "",
            "  ~/.kapsaro   global",
            "  \u{2713} Members       1 active",
            "  \u{2713} Secrets       3 stores \u{b7} every member can read them",
            "",
            "  To do",
            "  1  bob can't read secrets/prod.kvenc yet   ./.kapsaro",
            "     It was encrypted before bob became a member.",
            "     Run     kapsaro rewrap",
            "",
            "  \u{b7} GitHub  Keys are not bound to GitHub accounts. Compare SSH",
            "            fingerprints in person before you approve a new member.",
        ])
    );
}

#[test]
fn test_doctor_text_global_workspace_alone_is_marked_global() {
    let mut parts = Parts::alice();
    parts.checks = Vec::new();
    parts.targets[PROJECT].path = None;
    parts.workspaces = vec![workspace(
        GLOBAL_TARGET,
        ReaderRole::Active,
        &["alice"],
        &[],
        3,
    )];

    let output = parts.format_plain();

    assert!(
        output.starts_with(
            "\u{2713} Ready   You can read and write secrets in ~/.kapsaro (global)\n"
        ),
        "{output}"
    );
}

/// A runner whose key is not a recipient of one store asks a member who can
/// re-encrypt it.
#[test]
fn test_doctor_text_ci_names_the_store_the_key_cannot_read() {
    let mut parts = Parts::alice();
    parts.key = DoctorKeySummary {
        source: DoctorKeySource::Environment,
        ..keystore_key("bob", BOB_KID)
    };
    let mut summary = workspace(PROJECT, ReaderRole::Ci, &["alice", "bob"], &[], 2);
    summary.secrets.readable = 1;
    parts.workspaces = vec![summary];
    let not_recipient = SecretIssue::EnvKeyNotRecipient {
        stores: vec!["default.kvenc".into()],
    };
    let mut not_recipient = issue(1, not_recipient, Some(PROJECT));
    not_recipient.actions = vec![ask("alice", &["kapsaro", "rewrap"])];
    parts.issues = vec![not_recipient];
    parts.notes = vec![DoctorNote {
        kind: DoctorNoteKind::CiTrustUnproven,
        workspace: None,
        checks: Vec::new(),
    }];
    parts.state = OverallState::NotReady;

    assert_eq!(
        parts.format_plain(),
        lines(&[
            "\u{2717} CI not ready   1 problem must be fixed in ./.kapsaro",
            "",
            "  \u{2713} CI key        bob \u{b7} from KAPSARO_PRIVATE_KEY \u{b7} expires 2027-12-16",
            "  \u{2713} Members       2 active \u{b7} bob is one of them",
            "  \u{2717} Secrets       2 stores \u{b7} 1 readable with this key     \u{2192} 1",
            "",
            "  Must fix",
            "  1  This key can't read secrets/default.kvenc",
            "     bob is not one of its recipients.",
            "     Ask     alice to run kapsaro rewrap",
            "",
            "  \u{b7} Trust   doctor can't tell whether this runner is trusted.",
            "            Expose the key only to protected branches.",
        ])
    );
}

#[test]
fn test_doctor_text_ci_ready_counts_the_stores_the_key_can_read() {
    let mut parts = Parts::alice();
    parts.key = DoctorKeySummary {
        source: DoctorKeySource::Environment,
        ..keystore_key("bob", BOB_KID)
    };
    let mut summary = workspace(PROJECT, ReaderRole::Ci, &["alice", "bob"], &[], 2);
    summary.secrets.readable = 2;
    parts.workspaces = vec![summary];

    let output = parts.format_plain();

    assert!(
        output.starts_with("\u{2713} CI ready   This key can read 2 of 2 stores in ./.kapsaro\n"),
        "{output}"
    );
    assert!(
        output.contains("  \u{2713} Secrets       2 stores \u{b7} all readable with this key\n")
    );
}

/// -v keeps the default skeleton and lists every check under its area, then
/// where each path came from.
#[test]
fn test_doctor_text_verbose_lists_every_check_and_the_paths() {
    let mut parts = Parts::alice();
    let check = |target: usize, check: DoctorCheck| DoctorCheck {
        target: Some(target),
        ..check
    };
    parts.checks = vec![
        check(
            LOCAL,
            DoctorCheck::ok(
                CheckId::KeyPair,
                DoctorSubject::General("key pair".into()),
                "Active key pair can be loaded",
            ),
        ),
        check(
            LOCAL,
            DoctorCheck::ok(
                CheckId::DeviceFiles,
                DoctorSubject::Path(LOCAL_STATE.into()),
                "Local state entries are owner-only",
            ),
        ),
        check(
            PROJECT,
            DoctorCheck::ok(
                CheckId::WorkspaceTarget,
                DoctorSubject::Path(".kapsaro".into()),
                "Workspace resolved from auto-detection",
            ),
        ),
        check(
            PROJECT,
            DoctorCheck::ok(
                CheckId::MembersExpiry,
                DoctorSubject::Member("alice".into()),
                "Key has sufficient validity",
            ),
        ),
        check(
            PROJECT,
            DoctorCheck::ok(
                CheckId::StoreIntegrity,
                DoctorSubject::Artifact("default.kvenc".into()),
                "Store reads and its signature is valid",
            ),
        ),
        not_in_use(GLOBAL_TARGET),
        check(
            LOCAL,
            DoctorCheck::not_applicable(
                CheckId::KeyEnv,
                DoctorSubject::Environment("KAPSARO_PRIVATE_KEY".into()),
                "The key comes from the keystore",
            ),
        ),
    ];
    let mut options = options();
    options.verbose = true;

    assert_eq!(
        parts.format(&options),
        lines(&[
            "\u{2713} Ready   You can read and write secrets in ./.kapsaro",
            "",
            "  \u{2713} Your key      alice \u{b7} expires 2027-12-16, in 365 days",
            "      \u{2713} Active key pair can be loaded                             key.pair",
            "      \u{2013} The key comes from the keystore                           key.env",
            "  \u{2713} Workspace     ./.kapsaro",
            "      \u{2713} Workspace resolved from auto-detection \u{b7} .kapsaro         workspace.target",
            "  \u{2713} Members       1 active",
            "      \u{2713} Key has sufficient validity \u{b7} alice                       members.expiry",
            "  \u{2713} Secrets       1 store \u{b7} every member can read it",
            "      \u{2713} Store reads and its signature is valid \u{b7} secrets/default.kvenc  store.integrity",
            "  \u{2713} This device   ~/.config/kapsaro \u{b7} owner-only access",
            "      \u{2713} Local state entries are owner-only                        device.files",
            "",
            "  Paths",
            "  workspace     /home/alice/src/app/.kapsaro   found from current directory",
            "  local state   /home/alice/.config/kapsaro    default",
            "  global        /home/alice/.kapsaro           not set up",
        ])
    );
}

/// Store names and paths come from whoever can write them, so a word the
/// shell would split or expand is quoted, and a path under home is only
/// shortened to ~ when the rest needs no quoting.
#[test]
fn test_doctor_text_quotes_command_words_the_shell_would_split() {
    let mut parts = Parts::alice();
    let path = format!("{LOCAL_STATE}/keys/it's $HOME");
    let mut exposed = issue(
        1,
        DeviceIssue::LocalStateExposed {
            path: path.clone().into(),
        },
        None,
    );
    exposed.actions = vec![run(&["chmod", "--", "go-rwx", &path])];
    parts.issues = vec![exposed];
    parts.state = OverallState::ReadyWithActions(1);

    let output = parts.format_plain();

    assert!(
        output.contains(
            "     Run     chmod -- go-rwx '/home/alice/.config/kapsaro/keys/it'\\''s $HOME'\n"
        ),
        "{output}"
    );
}

/// A store name with a space, a quote and a dollar sign stays one word in the
/// command that finds its history.
#[test]
fn test_doctor_text_quotes_a_store_name_in_the_command_it_names() {
    let mut parts = Parts::alice();
    let store = "it's $HOME db.kvenc";
    let damaged = SecretIssue::StoreDamaged {
        store: store.into(),
        path: format!("{WORKSPACE}/secrets/{store}").into(),
    };
    let mut damaged = issue(1, damaged, Some(PROJECT));
    damaged.actions = vec![DoctorAction::Find {
        argv: argv(&[
            "git",
            "log",
            "--oneline",
            "--",
            &format!(".kapsaro/secrets/{store}"),
        ]),
    }];
    parts.issues = vec![damaged];
    parts.state = OverallState::NotReady;

    let output = parts.format_plain();

    assert!(
        output.contains(
            "     Find    git log --oneline -- '.kapsaro/secrets/it'\\''s $HOME db.kvenc'\n"
        ),
        "{output}"
    );
}

/// Characters a terminal acts on or hides: a control character, a
/// bidirectional override and isolate, and a zero-width space.
const UNDISPLAYABLE: [char; 4] = ['\u{1b}', '\u{202e}', '\u{2066}', '\u{200b}'];

/// A command whose name holds a character that can't be displayed is not
/// offered at all; the issue says why in its place, and the title shows the
/// name with the character replaced.
#[test]
fn test_doctor_text_withheld_command_is_replaced_by_a_detail_line() {
    for character in UNDISPLAYABLE {
        let mut parts = Parts::alice();
        let damaged = SecretIssue::StoreDamaged {
            store: format!("evil{character}x.kvenc"),
            path: format!("{WORKSPACE}/secrets/evil{character}x.kvenc").into(),
        };
        let mut damaged = issue(1, damaged, Some(PROJECT));
        damaged.withheld = Some(ActionWithheld::UndisplayableCharacters);
        parts.issues = vec![damaged];
        parts.state = OverallState::NotReady;

        let output = parts.format_plain();

        assert!(!output.contains(character), "{output:?}");
        assert!(
            output.contains(
                "  1  secrets/evil?x.kvenc is damaged or was changed outside kapsaro\n\
                 \u{20}    kapsaro refuses to read it until it is restored.\n\
                 \u{20}    Detail  Command not shown: a name holds characters that can't be \
                 displayed\n"
            ),
            "{output}"
        );
        assert_lines_fit_80_columns(&output);
    }
}

fn assert_lines_fit_80_columns(output: &str) {
    for line in output.lines() {
        assert!(line.chars().count() <= 80, "{line}");
    }
}

/// An action the report hands over with such a character in its argv is
/// refused the same way, so no path around the report's own check shows one.
#[test]
fn test_doctor_text_refuses_a_command_with_undisplayable_characters_itself() {
    for character in UNDISPLAYABLE {
        let mut parts = Parts::alice();
        let path = format!("{LOCAL_STATE}/keys/{character}bell");
        let mut exposed = issue(
            1,
            DeviceIssue::LocalStateExposed {
                path: path.clone().into(),
            },
            None,
        );
        exposed.actions = vec![run(&["chmod", "--", "go-rwx", &path])];
        parts.issues = vec![exposed];
        parts.state = OverallState::ReadyWithActions(1);

        let output = parts.format_plain();

        assert!(
            output.contains(
                "     Detail  Command not shown: a name holds characters that can't be displayed\n"
            ),
            "{output}"
        );
        assert!(!output.contains("Run "), "{output}");
        assert!(!output.contains(character), "{output:?}");
        assert_lines_fit_80_columns(&output);
    }
}

/// Color only repeats the symbols and words: with it on, the text under the
/// styles is the uncolored output.
#[test]
fn test_doctor_text_color_only_adds_styles_to_the_same_text() {
    let mut parts = Parts::alice();
    parts.state = OverallState::ReadyWithActions(1);
    let mut pending = issue(
        1,
        MemberIssue::IncomingMembersPending {
            members: vec!["bob".into()],
        },
        Some(PROJECT),
    );
    pending.actions = vec![run(&["kapsaro", "rewrap"])];
    parts.issues = vec![pending];
    let mut colored = options();
    colored.color = true;

    let output = parts.format(&colored);

    assert!(output.contains("\u{1b}["), "{output:?}");
    assert_eq!(console::strip_ansi_codes(&output), parts.format_plain());
}
