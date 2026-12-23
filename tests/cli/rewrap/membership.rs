// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::cli::common::{
    add_bob_to_incoming, assert_stderr_order, kapsaro_bin, run_command_with_pty,
    run_command_with_pty_script, save_trust_store_signed_by_active_key,
    setup_unapproved_file_read_fixture, Fixture, UnapprovedReadFixture,
};
use crate::test_utils::{member_handle, setup_trust_store_for_workspace};
use kapsaro_core::test_support::domain::ssh::SshDeterminismStatus;
use kapsaro_core::test_support::operations::key::public_key_document::{
    build_attestation, build_public_key, PublicKeyDocumentParams,
};
use kapsaro_core::test_support::operations::key::ssh_binding::SshBindingContext;
use kapsaro_core::test_support::storage::keystore::active::set_active_kid;
use kapsaro_core::test_support::storage::keystore::storage::list_kids;
use kapsaro_core::test_support::storage::ssh::backend::SignatureBackend;
use kapsaro_core::test_support::storage::ssh::protocol::fingerprint::build_sha256_fingerprint;
use kapsaro_core::test_support::storage::trust::paths::get_trust_store_file_path;
use kapsaro_core::test_support::storage::workspace::members::load_member_file_from_path;
use kapsaro_core::test_support::wire::public_key::AttestationBodyInput;
use kapsaro_test_support::crypto_context::setup_member_key_context;
use kapsaro_test_support::fixture::setup_test_workspace_from_fixtures;
use kapsaro_test_support::trust_store_state::build_known_key;
#[cfg(unix)]
use std::process::Command as StdCommand;

fn test_ssh_binding(temp_dir: &tempfile::TempDir) -> SshBindingContext {
    let ssh_private_key = temp_dir.path().join(".ssh").join("test_ed25519");
    let public_key = fs::read_to_string(temp_dir.path().join(".ssh").join("test_ed25519.pub"))
        .unwrap()
        .trim()
        .to_string();
    SshBindingContext {
        fingerprint: build_sha256_fingerprint(&public_key).unwrap(),
        public_key,
        backend: Box::new(
            kapsaro_test_support::ed25519_backend::Ed25519DirectBackend::new(&ssh_private_key)
                .unwrap(),
        ) as Box<dyn SignatureBackend>,
        determinism: SshDeterminismStatus::Verified,
    }
}

fn rewrite_member_with_foreign_identity(
    temp_dir: &tempfile::TempDir,
    source_member_file: &std::path::Path,
    target_member_file: &std::path::Path,
    target_member_handle: &str,
    signer_handle: &str,
) {
    let key_ctx = setup_member_key_context(temp_dir, signer_handle, None);
    let source = load_member_file_from_path(source_member_file).unwrap();
    let created_at = source.protected.created_at.clone().unwrap();
    let expires_at = source.protected.expires_at.clone();
    let keys = source.protected.keys;
    let binding_claims = None;
    let attestation = build_attestation(
        &test_ssh_binding(temp_dir),
        &AttestationBodyInput {
            subject_handle: target_member_handle,
            keys: &keys,
            binding_claims: binding_claims.as_ref(),
            created_at: Some(&created_at),
            expires_at: &expires_at,
        },
    )
    .unwrap();
    let public_key = build_public_key(&PublicKeyDocumentParams {
        member_handle: target_member_handle,
        keys,
        binding_claims,
        attestation,
        created_at: &created_at,
        expires_at: &expires_at,
        sig_sk: key_ctx.signing_key(),
    })
    .unwrap();
    fs::write(
        target_member_file,
        serde_json::to_string_pretty(&public_key).unwrap(),
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn test_rewrap_accept_prompt_accepts_carriage_return_in_pty() {
    let (temp_dir, workspace_dir) =
        setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);

    let mut common_opts = default_common_options();
    common_opts.home = Some(temp_dir.path().to_path_buf());
    common_opts.workspace = Some(workspace_dir.clone());
    set_ssh_key_from_temp_dir(&mut common_opts, &temp_dir);
    let alice_kid = list_kids(&temp_dir.path().join("keys"), ALICE_MEMBER_HANDLE)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    set_active_kid(
        ALICE_MEMBER_HANDLE,
        &alice_kid,
        &temp_dir.path().join("keys"),
    )
    .unwrap();
    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );

    let bob_active = workspace_dir
        .join("members")
        .join("active")
        .join(format!("{}.json", BOB_MEMBER_HANDLE));
    let bob_incoming = workspace_dir
        .join("members")
        .join("incoming")
        .join(format!("{}.json", BOB_MEMBER_HANDLE));
    fs::rename(&bob_active, &bob_incoming).unwrap();

    let _kv_path = save_kv_file(
        &workspace_dir,
        common_opts.clone(),
        ALICE_MEMBER_HANDLE,
        "pty_accept",
        &[("KEY", "value")],
    );

    let mut command = StdCommand::new(kapsaro_bin());
    command
        .arg("rewrap")
        .arg("--workspace")
        .arg(&workspace_dir)
        .arg("--member-handle")
        .arg(ALICE_MEMBER_HANDLE)
        .env("KAPSARO_HOME", temp_dir.path())
        .env(
            "KAPSARO_SSH_IDENTITY",
            temp_dir.path().join(".ssh").join("test_ed25519"),
        )
        .env("KAPSARO_SSH_SIGNING_METHOD", "ssh-keygen");

    let result = run_command_with_pty(&mut command, "Trust this member set", b"y\r");

    assert!(
        result.status.success(),
        "interactive rewrap should succeed after carriage return input\n{}",
        result.output
    );
    assert!(
        result.output.contains("Secret sharing review")
            && result.output.contains("Trust this member set"),
        "interactive output should include member set prompt\n{}",
        result.output
    );
    assert!(
        !result.output.contains("^M"),
        "interactive output should not echo literal carriage-return markers\n{}",
        result.output
    );
}

#[test]
fn test_rewrap_rejects_self_incoming_when_local_identity_mismatches() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );

    let mut common_opts = default_common_options();
    common_opts.home = Some(temp_dir.path().to_path_buf());
    common_opts.workspace = Some(workspace_dir.clone());
    common_opts.quiet = true;
    set_ssh_key_from_temp_dir(&mut common_opts, &temp_dir);

    let _kv_path = save_kv_file(
        &workspace_dir,
        common_opts.clone(),
        ALICE_MEMBER_HANDLE,
        "self_mismatch",
        &[("KEY", "value")],
    );

    let bob_active = workspace_dir
        .join("members")
        .join("active")
        .join(format!("{}.json", BOB_MEMBER_HANDLE));
    let alice_incoming = workspace_dir
        .join("members")
        .join("incoming")
        .join(format!("{}.json", ALICE_MEMBER_HANDLE));
    rewrite_member_with_foreign_identity(
        &temp_dir,
        &bob_active,
        &alice_incoming,
        ALICE_MEMBER_HANDLE,
        BOB_MEMBER_HANDLE,
    );

    let output = run_rewrap_command(&common_opts, ALICE_MEMBER_HANDLE, &[]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("did not match local keystore identity"),
        "unexpected stderr: {stderr}"
    );
}

fn assert_rewrap_recipient_set_rejected_without_side_effects(
    common_opts: &CommonOptions,
    artifact_path: &Path,
    trust_store_path: &Path,
    expected_message: &str,
    forbidden_prompt: &str,
) {
    let artifact_before = fs::read(artifact_path).unwrap();
    let trust_store_before = fs::read(trust_store_path).unwrap();

    let output = run_rewrap_command(common_opts, ALICE_MEMBER_HANDLE, &[]);
    assert!(!output.status.success());
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        rendered.contains(expected_message),
        "unexpected output: {rendered}"
    );
    assert!(!rendered.contains("Secret sharing review required:"));
    assert!(!rendered.contains(forbidden_prompt));
    assert_eq!(fs::read(artifact_path).unwrap(), artifact_before);
    assert_eq!(fs::read(trust_store_path).unwrap(), trust_store_before);
}

#[test]
fn test_rewrap_non_interactive_rejects_unreviewed_recipient_set_without_side_effects() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );

    let mut common_opts = default_common_options();
    common_opts.home = Some(temp_dir.path().to_path_buf());
    common_opts.workspace = Some(workspace_dir.clone());
    common_opts.quiet = true;
    set_ssh_key_from_temp_dir(&mut common_opts, &temp_dir);

    let kv_path = save_kv_file(
        &workspace_dir,
        common_opts.clone(),
        ALICE_MEMBER_HANDLE,
        "trust_gate",
        &[("KEY", "value")],
    );

    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );
    let trust_store_path =
        get_trust_store_file_path(temp_dir.path(), &member_handle(ALICE_MEMBER_HANDLE));

    assert_rewrap_recipient_set_rejected_without_side_effects(
        &common_opts,
        &kv_path,
        &trust_store_path,
        "This secret's member set has not been reviewed locally",
        "Trust this member set for this secret?",
    );
}

#[test]
fn test_rewrap_non_interactive_rejects_changed_recipient_set_without_side_effects() {
    let (temp_dir, workspace_dir) =
        setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE, CAROL_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );

    let mut common_opts = default_common_options();
    common_opts.home = Some(temp_dir.path().to_path_buf());
    common_opts.workspace = Some(workspace_dir.clone());
    common_opts.quiet = true;
    set_ssh_key_from_temp_dir(&mut common_opts, &temp_dir);

    let kv_path = save_kv_file(
        &workspace_dir,
        common_opts.clone(),
        ALICE_MEMBER_HANDLE,
        "changed_trust_gate",
        &[("KEY", "value")],
    );
    let trust_store_path =
        get_trust_store_file_path(temp_dir.path(), &member_handle(ALICE_MEMBER_HANDLE));
    fs::rename(
        workspace_dir
            .join("members")
            .join("active")
            .join(format!("{}.json", CAROL_MEMBER_HANDLE)),
        temp_dir.path().join("removed-carol.json"),
    )
    .unwrap();

    assert_rewrap_recipient_set_rejected_without_side_effects(
        &common_opts,
        &kv_path,
        &trust_store_path,
        "This secret's member set changed since local review",
        "Update the trusted member set for this secret?",
    );
}

#[test]
fn test_rewrap_rejects_duplicate_kid_workspace_before_processing() {
    let (temp_dir, workspace_dir) = setup_test_workspace(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let key_ctx = setup_member_key_context(&temp_dir, ALICE_MEMBER_HANDLE, None);
    setup_trust_store_for_workspace(
        temp_dir.path(),
        &workspace_dir,
        ALICE_MEMBER_HANDLE,
        &key_ctx,
    );

    let mut common_opts = default_common_options();
    common_opts.home = Some(temp_dir.path().to_path_buf());
    common_opts.workspace = Some(workspace_dir.clone());
    common_opts.quiet = true;
    set_ssh_key_from_temp_dir(&mut common_opts, &temp_dir);

    let _kv_path = save_kv_file(
        &workspace_dir,
        common_opts,
        ALICE_MEMBER_HANDLE,
        "duplicate_workspace",
        &[("KEY", "value")],
    );
    fs::copy(
        workspace_dir
            .join("members")
            .join("active")
            .join(format!("{}.json", BOB_MEMBER_HANDLE)),
        workspace_dir
            .join("members")
            .join("incoming")
            .join(format!("{}.json", BOB_MEMBER_HANDLE)),
    )
    .unwrap();

    cmd()
        .arg("rewrap")
        .arg("--workspace")
        .arg(&workspace_dir)
        .arg("--member-handle")
        .arg(ALICE_MEMBER_HANDLE)
        .env("KAPSARO_HOME", temp_dir.path())
        .env(
            "KAPSARO_SSH_IDENTITY",
            temp_dir.path().join(".ssh").join("test_ed25519"),
        )
        .assert()
        .failure()
        .stderr(predicate::str::contains("Duplicate kid"));
}

/// Without a terminal, an incoming member cannot be reviewed; the error names who is waiting
/// and asks for an interactive terminal, and the member stays in incoming.
#[cfg(unix)]
#[test]
fn test_rewrap_without_terminal_explains_pending_trust_review() {
    let fixture = Fixture::with_hybrid_kv_file();
    let bob_public_key = fixture.home.path().join("bob-public.json");
    add_bob_to_incoming(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        &bob_public_key,
        &[],
    );

    let output = fixture
        .rewrap_command(&[])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("incoming members: '{BOB_MEMBER_HANDLE}'.")),
        "{stderr}"
    );
    assert!(
        stderr.contains("Action: Run kapsaro rewrap again from an interactive terminal."),
        "{stderr}"
    );
    let bob_incoming = fixture
        .workspace
        .path()
        .join("members")
        .join("incoming")
        .join(format!("{BOB_MEMBER_HANDLE}.json"));
    assert!(bob_incoming.exists());
}

/// bob joins through `member add`, so his key is unknown and rewrap asks to
/// accept him. Rejecting the member set leaves him promoted but not a
/// recipient; the operator is told so, and a second rewrap finishes the job.
#[cfg(unix)]
#[test]
fn test_rewrap_rejected_member_set_reports_promotion_and_rerun_finishes() {
    let fixture = Fixture::with_hybrid_kv_file();
    let bob_public_key = fixture.home.path().join("bob-public.json");
    add_bob_to_incoming(
        &fixture.workspace,
        &fixture.home,
        &fixture.ssh_priv,
        &bob_public_key,
        &[],
    );
    let promoted = format!("Promoted '{BOB_MEMBER_HANDLE}' from incoming to active");
    let note = format!(
        "Note: '{BOB_MEMBER_HANDLE}' is now in members/active, but not every secret was rewrapped for them."
    );
    let action = format!(
        "Action: Run kapsaro rewrap again to finish. To drop them instead, run kapsaro member remove {BOB_MEMBER_HANDLE} and then kapsaro rewrap."
    );

    let rejected = run_command_with_pty_script(
        &mut fixture.rewrap_command(&[]),
        &[("Accept?", b"y"), ("member set for this secret?", b"n")],
    );

    assert!(!rejected.status.success(), "{}", rejected.output);
    assert_stderr_order(
        rejected.output.as_bytes(),
        &promoted,
        "member set for this secret?",
    );
    assert_stderr_order(
        rejected.output.as_bytes(),
        "secrets/default.kvenc",
        "member set for this secret?",
    );
    assert!(rejected.output.contains(&note), "{}", rejected.output);
    assert!(rejected.output.contains(&action), "{}", rejected.output);
    let bob_active = fixture
        .workspace
        .path()
        .join("members")
        .join("active")
        .join(format!("{BOB_MEMBER_HANDLE}.json"));
    assert!(bob_active.exists());

    let finished = run_command_with_pty_script(
        &mut fixture.rewrap_command(&[]),
        &[("member set for this secret?", b"y")],
    );

    assert!(finished.status.success(), "{}", finished.output);
    assert!(
        !finished.output.contains("now in members/active"),
        "{}",
        finished.output
    );
    let inspect = cmd()
        .args(["inspect", "--json"])
        .arg(fixture.secrets_file())
        .output()
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    let recipients = parsed["wrap_data"]["recipients"].as_array().unwrap();
    assert!(
        recipients.contains(&serde_json::json!(BOB_MEMBER_HANDLE)),
        "{parsed:#}"
    );
}

#[cfg(unix)]
fn remove_bob_from_active_members(fixture: &UnapprovedReadFixture) {
    let active = fixture.workspace.join("members/active");
    fs::remove_file(active.join(format!("{BOB_MEMBER_HANDLE}.json"))).unwrap();
}

#[cfg(unix)]
fn build_non_member_rewrap_command(fixture: &UnapprovedReadFixture) -> StdCommand {
    let mut command = StdCommand::new(kapsaro_bin());
    command
        .args(["rewrap", "--allow-non-member", "--member-handle"])
        .arg(ALICE_MEMBER_HANDLE)
        .arg("--target")
        .arg(&fixture.artifact_path)
        .arg("--workspace")
        .arg(&fixture.workspace)
        .env("HOME", fixture.home.path())
        .env("KAPSARO_HOME", fixture.home.path())
        .env("KAPSARO_SSH_SIGNING_METHOD", "ssh-keygen")
        .env("KAPSARO_SSH_IDENTITY", &fixture.ssh_identity);
    command
}

/// Bob signed a file for Alice and himself, and is no longer a member. What
/// Alice accepts is the file her rewrap leaves behind, not the one Bob wrote.
#[cfg(unix)]
#[test]
fn test_rewrap_non_member_review_shows_the_resulting_recipients_and_signer() {
    let fixture = setup_unapproved_file_read_fixture();
    remove_bob_from_active_members(&fixture);
    let mut command = build_non_member_rewrap_command(&fixture);

    let result = run_command_with_pty(&mut command, "Accept this signed artifact once?", b"y\r");

    assert!(result.status.success(), "{}", result.output);
    let output = result.output.replace('\r', "");
    assert!(
        output.contains(&format!(
            "Recipients after rewrap\n  - {ALICE_MEMBER_HANDLE}\n"
        )),
        "{output}"
    );
    assert!(
        !output.contains(&format!("  - {BOB_MEMBER_HANDLE}")),
        "{output}"
    );
    assert!(
        output.contains("Rewrapping signs its content with your current key"),
        "{output}"
    );
}

/// One run can ask about several files, so each question names the file that is
/// about to be signed again.
#[cfg(unix)]
#[test]
fn test_rewrap_non_member_review_names_the_file() {
    let fixture = setup_unapproved_file_read_fixture();
    remove_bob_from_active_members(&fixture);

    let result = run_command_with_pty(
        &mut build_non_member_rewrap_command(&fixture),
        "Accept this signed artifact once?",
        b"n\r",
    );

    assert!(!result.status.success(), "{}", result.output);
    let output = result.output.replace('\r', "");
    let file = format!("File\n  {}\n\nSigner\n", fixture.artifact_path.display());
    assert_stderr_order(
        output.as_bytes(),
        &file,
        "Accept this signed artifact once?",
    );
}

/// Fill the owner's trust store so that no further approval fits in it.
#[cfg(unix)]
fn fill_trust_store(home: &tempfile::TempDir, owner_handle: &str) {
    const ELEMENT_LIMIT: usize = 350_000;
    // Covers the document around the padding and leaves less than one record.
    const DOCUMENT_ELEMENTS: usize = 40;
    let approved_at = "2026-03-29T12:40:00Z";
    let mut known_key = build_known_key(
        "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
        CAROL_MEMBER_HANDLE,
        None,
    );
    known_key.extra.insert(
        "padding".to_string(),
        serde_json::Value::from(vec![0; ELEMENT_LIMIT - DOCUMENT_ELEMENTS]),
    );
    save_trust_store_signed_by_active_key(
        home,
        owner_handle,
        approved_at,
        vec![known_key],
        Vec::new(),
    );
}

/// bob is promoted before his approval is stored, so a trust store without room
/// for it stops rewrap with him already active. The operator is told both.
#[cfg(unix)]
#[test]
fn test_rewrap_reports_promotion_when_trust_store_is_full() {
    let (temp_dir, workspace_dir) =
        setup_test_workspace_from_fixtures(&[ALICE_MEMBER_HANDLE, BOB_MEMBER_HANDLE]);
    let members = workspace_dir.join("members");
    let bob_file = format!("{BOB_MEMBER_HANDLE}.json");
    let bob_active = members.join("active").join(&bob_file);
    fs::rename(&bob_active, members.join("incoming").join(&bob_file)).unwrap();
    let mut common_opts = default_common_options();
    common_opts.home = Some(temp_dir.path().to_path_buf());
    common_opts.workspace = Some(workspace_dir.clone());
    set_ssh_key_from_temp_dir(&mut common_opts, &temp_dir);
    save_kv_file(
        &workspace_dir,
        common_opts.clone(),
        ALICE_MEMBER_HANDLE,
        "full_store",
        &[("KEY", "value")],
    );
    fill_trust_store(&temp_dir, ALICE_MEMBER_HANDLE);

    let result = run_command_with_pty_script(
        &mut build_rewrap_command(&common_opts, ALICE_MEMBER_HANDLE, &[]),
        &[("Accept?", b"y")],
    );

    assert!(!result.status.success(), "{}", result.output);
    assert!(bob_active.exists(), "{}", result.output);
    for expected in [
        format!("Promoted '{BOB_MEMBER_HANDLE}' from incoming to active"),
        format!("Note: '{BOB_MEMBER_HANDLE}' is now in members/active"),
        format!("kapsaro member remove {BOB_MEMBER_HANDLE}"),
        "Local trust store has no room for this change".to_string(),
    ] {
        assert!(result.output.contains(&expected), "{}", result.output);
    }
}
