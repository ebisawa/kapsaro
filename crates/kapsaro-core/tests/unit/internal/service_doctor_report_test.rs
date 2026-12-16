// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Builds whole doctor reports for the workspace states a reader meets, and
//! checks the reader's role, the overall state, and the numbered issues with
//! the actions each one offers.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::api::key::KeyContext;
use crate::api::trust::{ApprovalConflictHandling, LocalTrustStore, TrustApproval};
use crate::feature::context::crypto::SigningContext;
use crate::feature::kv::encrypt::encrypt_kv_map_with_wrap_mutation;
use crate::format::token::TokenCodec;
use crate::io::keystore::paths::get_private_key_file_path_from_root;
use crate::io::ssh::protocol::build_sha256_fingerprint;
use crate::model::identity::{Kid, MemberHandle};
use crate::service::config::LocalStateSession;
use crate::service::doctor::action::{ActionWithheld, DoctorAction, DoctorFingerprint};
use crate::service::doctor::ci::DoctorCiReadiness;
use crate::service::doctor::finding::{
    DoctorFinding, DoctorIssueKind, DoctorMemberKey, DoctorNoteKind, EnvKeyRefusedStore, KeyIssue,
    MemberIssue, SecretIssue, Severity,
};
use crate::service::doctor::issues::DoctorIssue;
use crate::service::doctor::reader::ReaderRole;
use crate::service::doctor::types::{CheckOutcome, DoctorCheck, DoctorReport, OverallState};
use crate::service::doctor::{
    execute_doctor_command, DoctorRequest, DoctorSelection, DoctorWorkspaceResolution,
    DoctorWorkspaceSource,
};
use crate::service::key::EnvironmentKeyIdentity;
use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::test_support::storage::keystore::active::set_active_kid;
use crate::test_support::storage::keystore::storage::load_public_key;
use crate::test_utils::keygen_helpers::build_verified_recipient_keys;
use crate::test_utils::{
    load_fixture_public_key, restrict_local_state_file, setup_member_key_context_at,
    setup_test_workspace_from_fixtures, ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE,
    CAROL_MEMBER_HANDLE,
};
use tempfile::TempDir;

const ALICE: &str = ALICE_MEMBER_HANDLE;
const BOB: &str = BOB_MEMBER_HANDLE;
const CAROL: &str = CAROL_MEMBER_HANDLE;

/// One home holding every member's key and one workspace listing them.
///
/// The fixture builds the workspace inside the home; it is moved out so the
/// local state holds only what kapsaro writes there.
struct Scene {
    home: TempDir,
    _checkout: TempDir,
    workspace: PathBuf,
}

impl Scene {
    fn new(members: &[&str]) -> Self {
        let (home, fixture_workspace) = setup_test_workspace_from_fixtures(members);
        let checkout = TempDir::new().unwrap();
        let workspace = checkout.path().join("workspace");
        fs::rename(fixture_workspace, &workspace).unwrap();
        restrict_local_state_file(&home.path().join(".ssh/test_ed25519.pub"));
        for member in members {
            set_active_kid(member, &kid_of(member), &home.path().join("keys")).unwrap();
        }
        Self {
            home,
            _checkout: checkout,
            workspace,
        }
    }

    fn move_to_incoming(&self, member: &str) {
        let name = format!("{member}.json");
        fs::rename(
            self.workspace.join("members/active").join(&name),
            self.workspace.join("members/incoming").join(&name),
        )
        .unwrap();
    }

    fn remove_member(&self, member: &str) {
        fs::remove_file(self.workspace.join(format!("members/active/{member}.json"))).unwrap();
    }

    /// Record in `owner`'s local trust store that `owner` approved `member`'s key.
    fn approve(&self, owner: &str, member: &str) {
        let owner_kid = kid_of(owner);
        let key_ctx = setup_member_key_context_at(self.home.path(), owner, Some(&owner_kid));
        let store = LocalTrustStore::open(self.home.path(), MemberHandle::try_from(owner).unwrap());
        store
            .unwrap()
            .apply_approvals_with_conflict_handling(
                vec![TrustApproval::known_key_for_test(member, kid_of(member))],
                &KeyContext::from_inner(key_ctx),
                ApprovalConflictHandling::merge(),
            )
            .unwrap();
    }

    fn write_store(&self, name: &str, signer: &str, recipients: &[&str]) {
        let content = encrypt_store(self.home.path(), signer, recipients);
        fs::write(self.store_path(name), content).unwrap();
    }

    fn store_path(&self, name: &str) -> PathBuf {
        self.workspace.join("secrets").join(format!("{name}.kvenc"))
    }

    fn run(&self, reader: &str) -> DoctorReport {
        self.run_with(Ok(Some(reader.to_string())), DoctorCiReadiness::Inactive)
    }

    /// Run as `reader` with the scene's workspace selected as the global one.
    fn run_global(&self, reader: &str) -> DoctorReport {
        let member_handle = Ok(Some(reader.to_string()));
        let ci = DoctorCiReadiness::Inactive;
        let mut request = self.build_request(DoctorWorkspaceSource::Global, member_handle, ci);
        request.workspaces = vec![DoctorWorkspaceResolution::Selection {
            access: WorkspaceAccess::open(&self.workspace, WorkspaceKind::Global).unwrap(),
            source: DoctorWorkspaceSource::Global,
        }];
        execute_doctor_command(request).unwrap()
    }

    fn run_with_env_key(&self, member: &str, strict: bool) -> DoctorReport {
        let ci = DoctorCiReadiness::active(strict, Ok(env_identity(member)));
        self.run_with(Ok(None), ci)
    }

    fn run_with(
        &self,
        member_handle: crate::Result<Option<String>>,
        ci: DoctorCiReadiness,
    ) -> DoctorReport {
        let request = self.build_request(DoctorWorkspaceSource::AutoDetect, member_handle, ci);
        execute_doctor_command(request).unwrap()
    }

    /// Run as `reader` with `selection` named on the command line.
    fn run_selected(&self, reader: &str, selection: DoctorSelection) -> DoctorReport {
        let member_handle = Ok(Some(reader.to_string()));
        let mut request = self.build_request(
            DoctorWorkspaceSource::Cli,
            member_handle,
            DoctorCiReadiness::Inactive,
        );
        request.selection = selection;
        execute_doctor_command(request).unwrap()
    }

    /// This scene's home, `reader` and its workspace, all named on the command line.
    fn selection(&self, reader: &str) -> DoctorSelection {
        DoctorSelection {
            home: Some(self.home.path().to_path_buf()),
            member_handle: Some(reader.to_string()),
            workspace: Some(self.workspace.clone()),
        }
    }

    /// The options a command repeats from [`Self::selection`].
    fn selected_options(&self, reader: &str) -> Vec<String> {
        let home = self.home.path().to_str().unwrap();
        let workspace = self.workspace.to_str().unwrap();
        argv(&["--home", home, "-m", reader, "-w", workspace])
    }

    fn build_request(
        &self,
        source: DoctorWorkspaceSource,
        member_handle: crate::Result<Option<String>>,
        ci: DoctorCiReadiness,
    ) -> DoctorRequest {
        DoctorRequest {
            workspaces: vec![DoctorWorkspaceResolution::Selection {
                access: WorkspaceAccess::open(&self.workspace, WorkspaceKind::Regular).unwrap(),
                source,
            }],
            local_state: LocalStateSession::open(self.home.path().to_path_buf()),
            member_handle,
            ci,
            selection: DoctorSelection::default(),
            workspace_creatable: false,
            current_dir: None,
        }
    }
}

fn kid_of(member: &str) -> String {
    load_fixture_public_key(member).protected.kid
}

fn member_key(member: &str) -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: member.to_string(),
        kid: kid_of(member),
    }
}

fn fingerprint_of(member: &str) -> DoctorFingerprint {
    let document = load_fixture_public_key(member);
    DoctorFingerprint {
        member_handle: member.to_string(),
        fingerprint: build_sha256_fingerprint(&document.protected.attestation.pub_).unwrap(),
    }
}

fn env_identity(member: &str) -> EnvironmentKeyIdentity {
    let document = load_fixture_public_key(member);
    EnvironmentKeyIdentity {
        member_handle: member.to_string(),
        kid: document.protected.kid,
        expires_at: document.protected.expires_at,
    }
}

fn encrypt_store(home: &Path, signer: &str, recipients: &[&str]) -> String {
    let keystore_root = home.join("keys");
    let signer_kid = kid_of(signer);
    let key_ctx = setup_member_key_context_at(home, signer, Some(&signer_kid));
    let recipients = recipients
        .iter()
        .map(|member| load_public_key(&keystore_root, member, &kid_of(member)).unwrap())
        .collect::<Vec<_>>();
    let mut values = HashMap::new();
    values.insert("API_TOKEN".to_string(), "secret".to_string());
    let signing = SigningContext {
        signing_key: key_ctx.signing_key(),
        signer_kid: &signer_kid,
        signer_pub: load_public_key(&keystore_root, signer, &signer_kid).unwrap(),
    };
    encrypt_kv_map_with_wrap_mutation(
        &values,
        &build_verified_recipient_keys(&recipients),
        &signing,
        TokenCodec::JsonJcs,
        false,
        |_| Ok(()),
    )
    .unwrap()
}

fn run(argv: &[&str]) -> DoctorAction {
    DoctorAction::Run {
        argv: argv.iter().map(ToString::to_string).collect(),
    }
}

fn ask(member: &str, argv: &[&str]) -> DoctorAction {
    DoctorAction::Ask {
        member: member.to_string(),
        argv: argv.iter().map(ToString::to_string).collect(),
    }
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(ToString::to_string).collect()
}

/// Every kapsaro command the reader is offered to run.
fn kapsaro_commands(report: &DoctorReport) -> Vec<&Vec<String>> {
    let actions = report.issues().iter().flat_map(|issue| &issue.actions);
    actions
        .filter_map(|action| match action {
            DoctorAction::Run { argv } | DoctorAction::Find { argv } => Some(argv),
            _ => None,
        })
        .filter(|argv| argv[0] == "kapsaro")
        .collect()
}

fn role(report: &DoctorReport) -> ReaderRole {
    report.workspaces()[0].role
}

fn find_issue(report: &DoctorReport, matches: impl Fn(&DoctorIssueKind) -> bool) -> &DoctorIssue {
    report
        .issues()
        .iter()
        .find(|issue| matches(&issue.kind))
        .unwrap_or_else(|| panic!("issue not found: {:#?}", report.issues()))
}

fn github_unbound_notes(report: &DoctorReport) -> Vec<&DoctorNoteKind> {
    report
        .notes()
        .iter()
        .map(|note| &note.kind)
        .filter(|kind| matches!(kind, DoctorNoteKind::GithubUnbound { .. }))
        .collect()
}

#[test]
fn test_fresh_workspace_is_ready_with_one_github_note() {
    let scene = Scene::new(&[ALICE]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(ALICE);

    assert_eq!(role(&report), ReaderRole::Active);
    assert!(report.issues().is_empty(), "{:#?}", report.issues());
    assert_eq!(report.overall_state(), OverallState::Ready);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        github_unbound_notes(&report),
        vec![&DoctorNoteKind::GithubUnbound {
            members: vec![ALICE.to_string()]
        }]
    );
}

/// An active member who sees a member waiting to join verifies the newcomer's
/// fingerprint and re-encrypts, which accepts them.
#[test]
fn test_incoming_member_seen_by_an_active_member_is_a_to_do_with_verify_and_rewrap() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.move_to_incoming(BOB);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(ALICE);

    assert_eq!(role(&report), ReaderRole::Active);
    let issue = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::IncomingMembersPending { .. })
        )
    });
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::ToDo);
    assert_eq!(
        issue.actions,
        vec![
            DoctorAction::Verify {
                value: fingerprint_of(BOB)
            },
            run(&["kapsaro", "rewrap"]),
        ]
    );
    assert_eq!(report.overall_state(), OverallState::ReadyWithActions(1));
    assert_eq!(report.exit_code(), 0);
}

/// The member waiting to join cannot accept themself; they wait, asking an
/// active member to re-encrypt and handing over their own fingerprint. Their
/// approval of the active members is judged once they have joined, so the
/// wait is the one issue they are shown.
#[test]
fn test_incoming_member_seen_by_themself_is_waiting_on_an_active_member() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.move_to_incoming(BOB);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::Incoming);
    let kinds: Vec<&DoctorIssueKind> = report.issues().iter().map(|issue| &issue.kind).collect();
    let awaiting = DoctorIssueKind::Members(MemberIssue::AwaitingApproval {
        member: BOB.to_string(),
    });
    assert_eq!(kinds, vec![&awaiting]);
    let issue = &report.issues()[0];
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::Waiting);
    let approvals: Vec<&CheckOutcome> = (report.checks().iter())
        .filter(|check| check.id == "trust_store.active_approval")
        .map(|check| &check.outcome)
        .collect();
    assert_eq!(approvals, vec![&CheckOutcome::NotApplicable]);
    assert_eq!(
        issue.actions,
        vec![
            ask(ALICE, &["kapsaro", "rewrap"]),
            DoctorAction::Share {
                value: fingerprint_of(BOB)
            },
        ]
    );
    assert_eq!(report.overall_state(), OverallState::Waiting);
    assert_eq!(report.exit_code(), 0);
}

/// A member accepted by hand but never re-encrypted for cannot read the store
/// yet, so the reader asks the member who last signed it.
#[test]
fn test_active_member_missing_from_a_store_is_partly_ready_and_asks_the_last_signer() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::Active);
    let approval = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Members(MemberIssue::NotApproved { .. })
        )
    });
    let missing = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::MissingRecipients { .. })
        )
    });
    assert!(approval.number < missing.number);
    assert_eq!(missing.severity(), Severity::ToDo);
    assert_eq!(missing.actions, vec![ask(ALICE, &["kapsaro", "rewrap"])]);
    assert_eq!(report.overall_state(), OverallState::PartlyReady);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        github_unbound_notes(&report),
        vec![&DoctorNoteKind::GithubUnbound {
            members: vec![ALICE.to_string(), BOB.to_string()]
        }]
    );
}

/// A command the reader copies acts on the home, member and workspace the
/// diagnosis was run against.
#[test]
fn test_offered_commands_repeat_the_home_member_and_workspace_the_reader_selected() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run_selected(ALICE, scene.selection(ALICE));

    let selected = scene.selected_options(ALICE);
    let approve = argv(&["kapsaro", "member", "verify", "--approve"]);
    let rewrap = argv(&["kapsaro", "rewrap"]);
    assert_eq!(
        kapsaro_commands(&report),
        vec![
            &[approve, selected.clone()].concat(),
            &[rewrap, selected].concat()
        ]
    );
}

/// A selected home whose name holds a control character is not repeated in a
/// command to copy; the commands that would carry it are withheld instead.
#[test]
fn test_selected_home_with_a_control_character_withholds_the_commands_repeating_it() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    let mut selection = scene.selection(ALICE);
    selection.home = Some(PathBuf::from("home\u{1b}]0;title\u{7}"));

    let report = scene.run_selected(ALICE, selection);

    assert!(kapsaro_commands(&report).is_empty());
    let withheld: Vec<_> = report.issues().iter().map(|issue| issue.withheld).collect();
    assert_eq!(
        withheld,
        vec![Some(ActionWithheld::UndisplayableCharacters); 2]
    );
}

/// A command about the key alone takes the home and member but no workspace.
#[test]
fn test_key_command_repeats_the_selected_home_and_member() {
    let scene = Scene::new(&[ALICE]);
    fs::remove_file(scene.home.path().join("keys").join(ALICE).join("active")).unwrap();

    let report = scene.run_selected(ALICE, scene.selection(ALICE));

    let home = scene.home.path().to_str().unwrap();
    assert_eq!(
        kapsaro_commands(&report),
        vec![&argv(&[
            "kapsaro", "key", "activate", "--home", home, "-m", ALICE
        ])]
    );
}

/// A path an offered command repeats is spelled against the working directory
/// the caller started in, which the request names.
#[test]
fn test_offered_commands_spell_paths_against_the_callers_working_directory() {
    let scene = Scene::new(&[ALICE]);
    fs::remove_file(scene.home.path().join("keys").join(ALICE).join("active")).unwrap();
    let member_handle = Ok(Some(ALICE.to_string()));
    let ci = DoctorCiReadiness::Inactive;
    let mut request = scene.build_request(DoctorWorkspaceSource::Cli, member_handle, ci);
    request.selection = scene.selection(ALICE);
    request.current_dir = scene.home.path().parent().map(Path::to_path_buf);

    let report = execute_doctor_command(request).unwrap();

    let home = scene.home.path().file_name().unwrap().to_str().unwrap();
    assert_eq!(
        kapsaro_commands(&report),
        vec![&argv(&[
            "kapsaro", "key", "activate", "--home", home, "-m", ALICE
        ])]
    );
}

/// With neither a key nor a workspace, the reader is offered `kapsaro init`
/// only where it can create the workspace, which outside a Git repository it
/// cannot.
#[test]
fn test_reader_without_a_key_or_workspace_is_offered_init_where_it_can_create_one() {
    for (workspace_creatable, expected) in
        [(true, vec![run(&["kapsaro", "init"])]), (false, vec![])]
    {
        let home = TempDir::new().unwrap();
        let report = execute_doctor_command(DoctorRequest {
            local_state: LocalStateSession::open(home.path().to_path_buf()),
            workspaces: vec![DoctorWorkspaceResolution::Missing {
                path: None,
                source: DoctorWorkspaceSource::AutoDetect,
                kind: WorkspaceKind::Regular,
            }],
            member_handle: Ok(Some(ALICE.to_string())),
            ci: DoctorCiReadiness::Inactive,
            selection: DoctorSelection::default(),
            workspace_creatable,
            current_dir: None,
        })
        .unwrap();

        let issue = find_issue(&report, |kind| {
            matches!(kind, DoctorIssueKind::Key(KeyIssue::NoKeystore { .. }))
        });
        assert_eq!(issue.actions, expected, "creatable: {workspace_creatable}");
    }
}

/// A reader whose key neither member list holds is shown how to join the
/// selected workspace, and is partly ready while a store leaves them out.
#[test]
fn test_reader_outside_the_workspace_is_partly_ready_and_offered_to_join() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.remove_member(BOB);

    let report = scene.run_selected(BOB, scene.selection(BOB));

    assert_eq!(role(&report), ReaderRole::NonMember);
    let issue = find_issue(&report, |kind| {
        matches!(kind, DoctorIssueKind::Members(MemberIssue::NotAMember))
    });
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::ToDo);
    let join = [argv(&["kapsaro", "join"]), scene.selected_options(BOB)].concat();
    assert_eq!(issue.actions, vec![DoctorAction::Run { argv: join }]);
    assert_eq!(report.overall_state(), OverallState::PartlyReady);
    assert_eq!(report.exit_code(), 0);
}

/// The report counts the stores the reader can read, so a reader outside the
/// workspace who is still a recipient of one store reads that one.
#[test]
fn test_report_counts_the_stores_a_reader_outside_the_workspace_still_reads() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE, BOB]);
    scene.write_store("deploy", ALICE, &[ALICE]);
    scene.remove_member(BOB);

    let report = scene.run(BOB);

    assert_eq!(role(&report), ReaderRole::NonMember);
    let secrets = &report.workspaces()[0].secrets;
    assert_eq!((secrets.readable, secrets.stores), (1, 2));
}

/// A command about the global workspace names it by --global, which no
/// command takes with -w.
#[test]
fn test_commands_for_the_global_workspace_name_it_by_its_flag() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run_global(ALICE);

    let missing = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::MissingRecipients { .. })
        )
    });
    assert_eq!(
        missing.actions,
        vec![run(&["kapsaro", "rewrap", "--global"])]
    );
}

/// Unapproved members become one issue listing them all.
#[test]
fn test_unapproved_members_are_one_issue_with_the_approve_command() {
    let scene = Scene::new(&[ALICE, BOB, CAROL]);
    scene.write_store("default", ALICE, &[ALICE, BOB, CAROL]);

    let report = scene.run(ALICE);

    let approvals: Vec<_> = report
        .issues()
        .iter()
        .filter(|issue| {
            matches!(
                issue.kind,
                DoctorIssueKind::Members(MemberIssue::NotApproved { .. })
            )
        })
        .collect();
    assert_eq!(approvals.len(), 1, "{:#?}", report.issues());
    assert_eq!(
        approvals[0].kind,
        DoctorIssueKind::Members(MemberIssue::NotApproved {
            members: vec![member_key(BOB), member_key(CAROL)]
        })
    );
    assert_eq!(
        approvals[0].actions,
        vec![run(&["kapsaro", "member", "verify", "--approve"])]
    );
    assert_eq!(report.overall_state(), OverallState::ReadyWithActions(1));
}

/// A removed member who is still a recipient can read the store, which the
/// reader repairs by re-encrypting.
#[test]
fn test_stale_recipient_must_be_fixed_by_rewrapping() {
    let scene = Scene::new(&[ALICE, CAROL]);
    scene.write_store("default", ALICE, &[ALICE, CAROL]);
    scene.remove_member(CAROL);

    let report = scene.run(ALICE);

    let issue = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StaleRecipients { .. })
        )
    });
    assert_eq!(issue.number, 1);
    assert_eq!(issue.severity(), Severity::MustFix);
    assert_eq!(issue.actions, vec![run(&["kapsaro", "rewrap"])]);
    assert_eq!(report.overall_state(), OverallState::NotReady);
    assert_eq!(report.exit_code(), 1);
}

/// A store a removed member signed is rewrapped only with --allow-non-member,
/// so that command is the one offered, on the signer issue. A plain rewrap
/// would fail until it has run, so the stale recipient offers none.
#[test]
fn test_store_signed_by_a_removed_member_offers_only_the_rewrap_that_accepts_the_signer() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", BOB, &[ALICE, BOB]);
    scene.remove_member(BOB);

    let report = scene.run(ALICE);

    let signer = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::SignerNotActive { .. })
        )
    });
    let rewrap = run(&["kapsaro", "rewrap", "--allow-non-member"]);
    assert_eq!(signer.actions, vec![rewrap]);
    let stale = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StaleRecipients { .. })
        )
    });
    assert_eq!(stale.actions, vec![]);
}

/// An environment key must read every store; a store it is not a recipient of
/// is named once, as a must fix, while what only other members can do is a
/// note.
#[test]
fn test_env_key_names_the_store_it_cannot_read_and_notes_other_members_work() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("deploy", BOB, &[BOB]);
    scene.write_store("default", ALICE, &[ALICE]);

    let report = scene.run_with_env_key(BOB, true);

    assert_eq!(role(&report), ReaderRole::Ci);
    let kinds: Vec<&DoctorIssueKind> = report.issues().iter().map(|issue| &issue.kind).collect();
    let not_recipient = DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient {
        stores: vec!["default.kvenc".to_string()],
    });
    assert_eq!(kinds, vec![&not_recipient]);
    let issue = &report.issues()[0];
    assert_eq!(issue.severity(), Severity::MustFix);
    assert_eq!(issue.actions, vec![ask(ALICE, &["kapsaro", "rewrap"])]);
    let mut ids: Vec<&str> = (issue.checks.iter())
        .map(|index| report.checks()[*index].id)
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        ["artifact.env_key_readable", "artifact.recipients_active"]
    );
    let for_others: Vec<&DoctorNoteKind> = (report.notes().iter())
        .map(|note| &note.kind)
        .filter(|kind| matches!(kind, DoctorNoteKind::ForOtherMembers { .. }))
        .collect();
    let alice_missing = DoctorNoteKind::ForOtherMembers {
        issue: Box::new(DoctorIssueKind::Secrets(SecretIssue::MissingRecipients {
            store: "deploy.kvenc".to_string(),
            members: vec![member_key(ALICE)],
        })),
    };
    assert_eq!(for_others, vec![&alice_missing]);
    assert_eq!(report.overall_state(), OverallState::NotReady);
    assert_eq!(report.exit_code(), 1);
}

/// Under strict key checking a runner with no approvals reads only stores its
/// own key signed for itself, as the read path does.
#[test]
fn test_env_key_under_strict_checking_cannot_read_a_store_another_member_signed() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);

    let strict = scene.run_with_env_key(BOB, true);
    let relaxed = scene.run_with_env_key(BOB, false);

    let issue = find_issue(&strict, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::EnvKeyRefused { .. })
        )
    });
    assert_eq!(
        issue.kind,
        DoctorIssueKind::Secrets(SecretIssue::EnvKeyRefused {
            stores: vec![EnvKeyRefusedStore {
                store: "shared.kvenc".to_string(),
                members: vec![member_key(ALICE)],
            }]
        })
    );
    assert!(issue.actions.is_empty());
    assert_eq!(strict.exit_code(), 1);
    assert_eq!(relaxed.exit_code(), 0, "{:#?}", relaxed.issues());
}

/// A runner whose home holds the trust store of the environment key's member
/// reads with the approvals in it, as the read path does.
#[test]
fn test_env_key_reads_a_store_whose_signer_its_members_trust_store_approves() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);
    scene.approve(BOB, ALICE);

    let report = scene.run_with_env_key(BOB, true);

    assert!(report.issues().is_empty(), "{:#?}", report.issues());
    assert_eq!(report.workspaces()[0].secrets.readable, 1);
    assert_eq!(report.exit_code(), 0);
}

/// A store the key is not a recipient of and a store strict checking refuses
/// are fixed differently, so each is its own issue and only the first asks
/// for a re-encryption.
#[test]
fn test_env_key_keeps_missing_recipients_and_refused_stores_apart() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);

    let report = scene.run_with_env_key(BOB, true);

    let kinds: Vec<(&DoctorIssueKind, &[DoctorAction])> = report
        .issues()
        .iter()
        .map(|issue| (&issue.kind, issue.actions.as_slice()))
        .collect();
    let not_recipient = DoctorIssueKind::Secrets(SecretIssue::EnvKeyNotRecipient {
        stores: vec!["default.kvenc".to_string()],
    });
    let refused = DoctorIssueKind::Secrets(SecretIssue::EnvKeyRefused {
        stores: vec![EnvKeyRefusedStore {
            store: "shared.kvenc".to_string(),
            members: vec![member_key(ALICE)],
        }],
    });
    let rewrap = [ask(ALICE, &["kapsaro", "rewrap"])];
    assert_eq!(
        kinds,
        vec![(&refused, &[][..]), (&not_recipient, &rewrap[..])]
    );
}

/// The one environment-key check over the store the scene holds.
fn env_key_check(report: &DoctorReport) -> &DoctorCheck {
    let mut checks =
        (report.checks().iter()).filter(|check| check.id == "artifact.env_key_readable");
    let check = checks.next().expect("an environment key check");
    assert!(checks.next().is_none(), "{:#?}", report.checks());
    check
}

/// A store whose signer the read path refuses outright is one the environment
/// key cannot read, whether or not strict key checking is on: reading refuses
/// a signer who is no longer a member before any approval is consulted.
#[test]
fn test_env_key_cannot_read_a_store_the_read_path_refuses_with_or_without_strict_checking() {
    for strict in [true, false] {
        let scene = Scene::new(&[ALICE, BOB]);
        scene.write_store("shared", ALICE, &[ALICE, BOB]);
        scene.remove_member(ALICE);

        let report = scene.run_with_env_key(BOB, strict);

        let rejected = SecretIssue::EnvKeyRejected {
            stores: vec!["shared.kvenc".to_string()],
        };
        let expected = CheckOutcome::Finding(DoctorFinding::Issue(rejected.into()));
        assert_eq!(env_key_check(&report).outcome, expected, "strict: {strict}");
        let reason = env_key_check(&report).reason_line().unwrap_or_default();
        assert_eq!(
            reason,
            format!(
                "Signer is not in active members; signer: {ALICE}; kid: {}",
                kid_of(ALICE)
            ),
            "strict: {strict}"
        );
        assert_eq!(report.workspaces()[0].secrets.readable, 0);
        assert_eq!(report.exit_code(), 1);
    }
}

/// With members/active unreadable the read path's rules cannot be applied, so
/// whether the key reads a store it is a recipient of goes unjudged rather than
/// counted as readable.
#[test]
fn test_env_key_access_goes_unjudged_while_the_active_members_cannot_be_read() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);
    fs::write(
        scene.workspace.join("members/active/carol.json"),
        "not a member document",
    )
    .unwrap();

    let report = scene.run_with_env_key(BOB, true);

    assert_eq!(env_key_check(&report).outcome, CheckOutcome::NotChecked);
    assert_eq!(report.workspaces()[0].secrets.readable, 0);
}

/// A local trust store that cannot be verified leaves unknown what the read
/// path would accept, so the key's access goes unjudged rather than being
/// judged as if nothing were approved.
#[test]
fn test_env_key_access_goes_unjudged_while_the_trust_store_cannot_be_verified() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("shared", ALICE, &[ALICE, BOB]);
    scene.approve(BOB, ALICE);
    let store = scene.home.path().join("trust").join(format!("{BOB}.json"));
    fs::write(store, "not a trust store").unwrap();

    let report = scene.run_with_env_key(BOB, true);

    let integrity = (report.checks().iter()).find(|check| check.id == "trust_store.integrity");
    assert!(
        integrity.is_some_and(|check| matches!(check.outcome, CheckOutcome::Finding(_))),
        "{:#?}",
        report.checks()
    );
    assert_eq!(env_key_check(&report).outcome, CheckOutcome::NotChecked);
}

/// A store whose name holds a control character, or a format character that
/// reorders or hides text, gets no command to copy: what a terminal shows of
/// the command is not what it runs. The issue says why instead.
#[test]
fn test_damaged_store_with_an_undisplayable_character_in_its_name_offers_no_command() {
    for character in ['\u{1b}', '\u{202e}', '\u{2066}', '\u{200b}'] {
        let scene = Scene::new(&[ALICE]);
        let name = format!("bad{character}name.kvenc");
        fs::write(
            scene.workspace.join("secrets").join(name),
            "not an encrypted artifact",
        )
        .unwrap();

        let report = scene.run(ALICE);

        let issue = find_issue(&report, |kind| {
            matches!(
                kind,
                DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. })
            )
        });
        assert_eq!(issue.severity(), Severity::MustFix);
        assert_eq!(issue.actions, Vec::new(), "{character:?}");
        assert_eq!(
            issue.withheld,
            Some(ActionWithheld::UndisplayableCharacters),
            "{character:?}"
        );
    }
}

/// A damaged store is restored from history, which the reader finds with git.
#[test]
fn test_damaged_store_offers_the_history_to_restore_from() {
    let scene = Scene::new(&[ALICE]);
    fs::write(scene.store_path("default"), "not an encrypted artifact").unwrap();

    let report = scene.run(ALICE);

    let issue = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::StoreDamaged { .. })
        )
    });
    let path = scene.store_path("default");
    assert_eq!(
        issue.actions,
        vec![DoctorAction::Find {
            argv: vec![
                "git".to_string(),
                "log".to_string(),
                "--oneline".to_string(),
                "--".to_string(),
                path.to_str().unwrap().to_string(),
            ]
        }]
    );
    assert_eq!(issue.withheld, None);
}

/// Re-encrypting needs the reader's key, so while the key cannot be loaded the
/// rewrap is not offered.
#[test]
fn test_rewrap_is_not_offered_while_the_readers_key_cannot_be_loaded() {
    let scene = Scene::new(&[ALICE, BOB]);
    scene.write_store("default", ALICE, &[ALICE]);
    let kid = Kid::try_from(kid_of(ALICE)).unwrap();
    let handle = MemberHandle::try_from(ALICE).unwrap();
    fs::remove_file(get_private_key_file_path_from_root(
        &scene.home.path().join("keys"),
        &handle,
        &kid,
    ))
    .unwrap();

    let report = scene.run(ALICE);

    let key_issue = &report.issues()[0];
    assert_eq!(key_issue.severity(), Severity::MustFix);
    assert!(matches!(key_issue.kind, DoctorIssueKind::Key(_)));
    let missing = find_issue(&report, |kind| {
        matches!(
            kind,
            DoctorIssueKind::Secrets(SecretIssue::MissingRecipients { .. })
        )
    });
    assert!(missing.actions.is_empty(), "{:#?}", missing.actions);
    assert_eq!(report.exit_code(), 1);
}
