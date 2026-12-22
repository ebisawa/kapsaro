// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests for the operation-bound rewrap capability.
//! Covers both artifact formats and fail-closed post-promotion member checks.

use crate::service::workspace::{WorkspaceAccess, WorkspaceKind};
use crate::test_utils::open_test_workspace;
use std::fs;

use super::{
    RewrapOptions, RewrapParentBinding, RewrapSession, RewrapSessionDecision, RewrapTarget,
};
use crate::api::file::FileEncArtifact;
use crate::api::key::{KeyContext, LocalKeyStore, MemberHandle, RecipientKeys};
use crate::api::kv::{KvEncArtifact, KvInputEntry};
use crate::api::operation::OperationOptions;
use crate::api::rewrap::AuthorizedRewrapInput;
use crate::api::secret::SecretString;
use crate::api::trust::{
    CurrentMemberSnapshot, KnownKeyApprovalEvidence, TrustApproval, TrustCommandSession,
    TrustDecision, TrustPolicyEvaluator,
};
use crate::feature::envelope::suite::SuiteNotice;
use crate::io::trust::store::fail_next_trust_store_save;
use crate::service::artifact::verified::EncArtifactKind;
use crate::support::fs::relative::set_pre_publish_hook;
use crate::test_utils::{
    permission_denial_can_be_staged, setup_member_key_context, setup_test_workspace_from_fixtures,
};

const ALICE: &str = "alice@example.com";
const BOB: &str = "bob@example.com";
const CAROL: &str = "carol@example.com";

#[test]
fn explicit_rewrap_target_inherits_global_policy_through_aliases() {
    use crate::support::fs::relative::{DirectoryFd, DirectoryScope};
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("global");
    fs::create_dir_all(root.join("secrets")).unwrap();
    fs::write(root.join("secrets/file.json"), "artifact").unwrap();
    let alias = temp.path().join("alias");
    symlink(&root, &alias).unwrap();
    let global = WorkspaceAccess::open(&root, WorkspaceKind::Global).unwrap();
    let target = RewrapTarget::open(alias.join("secrets/file.json"), Some(&global)).unwrap();
    assert_eq!(target.dir.scope(), DirectoryScope::GlobalWorkspace);
}

fn member(value: &str) -> MemberHandle {
    MemberHandle::try_from(value).unwrap()
}

fn setup_self() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    KeyContext,
    crate::api::key::RecipientKeys,
) {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let recipients = LocalKeyStore::open(temp.path().join("keys"))
        .unwrap()
        .load_recipient_keys([member(ALICE)])
        .unwrap();
    (temp, workspace, key_ctx, recipients)
}

#[test]
fn test_rewrap_target_missing_entry_error() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing.json");

    let error = match RewrapTarget::open(&missing, None) {
        Ok(_) => panic!("a missing target must be rejected"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), crate::ErrorKind::NotFound);
    assert!(error.format_user_message().contains("no such file"));
}

#[test]
fn test_rewrap_target_non_regular_entry_error() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("artifact.json");
    fs::create_dir(&directory).unwrap();

    let error = match RewrapTarget::open(&directory, None) {
        Ok(_) => panic!("a directory must not become a rewrap target"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), crate::ErrorKind::InvalidOperation);
    assert!(error.format_user_message().contains("non-regular file"));
}

#[cfg(unix)]
#[test]
fn test_rewrap_target_identity_uses_directory_and_entry_name() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("targets");
    fs::create_dir(&directory).unwrap();
    let original = directory.join("artifact.json");
    let hardlink = directory.join("artifact-hardlink.json");
    fs::write(&original, "artifact").unwrap();
    fs::hard_link(&original, &hardlink).unwrap();

    let direct = RewrapTarget::open(&original, None).unwrap();
    let alternate_spelling =
        RewrapTarget::open(directory.join(".").join("artifact.json"), None).unwrap();
    let distinct_hardlink = RewrapTarget::open(&hardlink, None).unwrap();

    assert!(direct == alternate_spelling);
    assert!(direct != distinct_hardlink);
}

#[cfg(unix)]
#[test]
fn test_rewrap_target_identity_resolves_parent_components() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("nested")).unwrap();
    let artifact = root.path().join("artifact.json");
    fs::write(&artifact, "artifact").unwrap();

    let direct = RewrapTarget::open(&artifact, None).unwrap();
    let parent_spelling =
        RewrapTarget::open(root.path().join("nested/../artifact.json"), None).unwrap();

    assert!(direct == parent_spelling);
    assert_eq!(
        parent_spelling.path(),
        root.path().join("nested/../artifact.json")
    );
}

#[cfg(unix)]
#[test]
fn test_rewrap_target_identity_preserves_os_symlink_parent_resolution() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let resolved = root.path().join("resolved");
    let nested = resolved.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(resolved.join("artifact.json"), "resolved artifact").unwrap();
    fs::write(root.path().join("artifact.json"), "lexical artifact").unwrap();
    symlink(&nested, root.path().join("alias")).unwrap();

    let os_resolved = RewrapTarget::open(root.path().join("alias/../artifact.json"), None).unwrap();
    let direct = RewrapTarget::open(resolved.join("artifact.json"), None).unwrap();
    let lexical = RewrapTarget::open(root.path().join("artifact.json"), None).unwrap();

    assert!(os_resolved == direct);
    assert!(os_resolved != lexical);
}

#[cfg(unix)]
#[test]
fn test_rewrap_target_root_parent_missing_entry_error() {
    let missing =
        std::path::Path::new("/").join(format!(".kapsaro-rewrap-missing-{}", uuid::Uuid::new_v4()));

    let error = match RewrapTarget::open(&missing, None) {
        Ok(_) => panic!("a missing target below the fixed root must be rejected"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), crate::ErrorKind::NotFound);
}

#[cfg(unix)]
#[test]
fn test_rewrap_root_parent_binding_uses_fixed_directory() {
    use crate::support::fs::relative::{open_dir_nofollow, DirectoryScope};
    use std::sync::Arc;

    let outer = tempfile::tempdir().unwrap();
    let root = outer.path().join("root");
    let moved = outer.path().join("moved");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("artifact.json"), "artifact").unwrap();
    let dir = Arc::new(open_dir_nofollow(&root, DirectoryScope::Generic).unwrap());
    let target = RewrapTarget::from_fixed_parent(
        RewrapParentBinding::Root,
        dir,
        "artifact.json".to_string(),
        root.join("artifact.json"),
    )
    .unwrap();
    fs::rename(&root, &moved).unwrap();

    target.ensure_parent_current().unwrap();
    assert_eq!(
        fs::read_to_string(moved.join("artifact.json")).unwrap(),
        "artifact"
    );
}

fn quiet_suite_assessment() -> SuiteNotice {
    SuiteNotice {
        mixed: None,
        history_exposure: false,
        rotation_advised: false,
    }
}

#[test]
fn test_file_rewrap_requires_and_uses_authorized_capability() {
    let (_temp, workspace, key_ctx, recipients) = setup_self();
    let verified = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx)
        .unwrap()
        .0
        .verify(OperationOptions::default())
        .unwrap();
    let evaluator = TrustPolicyEvaluator::new(
        CurrentMemberSnapshot::load(&open_test_workspace(&workspace)).unwrap(),
        None,
    );

    let TrustDecision::Trusted(authorized) = evaluator
        .evaluate_rewrap(
            &evaluator,
            verified,
            recipients,
            &key_ctx,
            RewrapOptions::new().with_rotate_key(true),
            None,
            quiet_suite_assessment(),
        )
        .unwrap()
    else {
        panic!("self-only file rewrap must be authorized");
    };

    let rewritten = authorized.rewrite().unwrap();
    FileEncArtifact::parse(rewritten)
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap();
}

#[test]
fn test_kv_rewrap_requires_and_uses_authorized_capability() {
    let (_temp, workspace, key_ctx, recipients) = setup_self();
    let verified = KvEncArtifact::encrypt_entries(
        vec![KvInputEntry::new(
            "SECRET",
            SecretString::new("value".to_string()),
        )],
        &recipients,
        &key_ctx,
    )
    .unwrap()
    .0
    .verify(OperationOptions::default())
    .unwrap();
    let evaluator = TrustPolicyEvaluator::new(
        CurrentMemberSnapshot::load(&open_test_workspace(&workspace)).unwrap(),
        None,
    );

    let TrustDecision::Trusted(authorized) = evaluator
        .evaluate_rewrap(
            &evaluator,
            verified,
            recipients,
            &key_ctx,
            RewrapOptions::new().with_clear_disclosure_history(true),
            None,
            quiet_suite_assessment(),
        )
        .unwrap()
    else {
        panic!("self-only KV rewrap must be authorized");
    };

    let rewritten = authorized.rewrite().unwrap();
    KvEncArtifact::parse(rewritten)
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap();
}

#[test]
fn test_rewrap_discovers_later_approvals_only_with_lazy_trust_access() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let workspace = WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap();
    let alice = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let bob = KeyContext::from_inner(setup_member_key_context(&temp, BOB, None));
    let command = TrustCommandSession::from_test_parts(temp.path(), member(ALICE), alice).unwrap();
    let fixed = RewrapSession::from_trust_command(&workspace, &command).unwrap();
    let open = || {
        RewrapSession::open(&workspace, Some(temp.path().to_owned()), command.key_ctx()).unwrap()
    };
    let lazy = open();
    assert!(lazy.load_input_evaluator().unwrap().known_keys().is_empty());

    open()
        .apply_approvals(vec![TrustApproval::known_key_for_test(
            BOB,
            bob.kid().as_str(),
        )])
        .unwrap();

    assert_eq!(lazy.load_input_evaluator().unwrap().known_keys().len(), 1);
    assert!(fixed
        .load_input_evaluator()
        .unwrap()
        .known_keys()
        .is_empty());
}

#[test]
fn test_public_rewrap_session_issues_capabilities_for_both_formats() {
    assert_rewrap_session_formats(WorkspaceKind::Regular);
}

#[test]
fn global_rewrap_publishes_both_formats_with_owner_only_permissions() {
    assert_rewrap_session_formats(WorkspaceKind::Global);
}

fn assert_rewrap_session_formats(kind: WorkspaceKind) {
    let (temp, workspace, key_ctx, recipients) = setup_self();
    let secrets = save_both_artifacts(&workspace, &key_ctx, &recipients);
    let trust = TrustCommandSession::from_test_parts(temp.path(), member(ALICE), key_ctx).unwrap();
    let session = RewrapSession::from_trust_command(
        &WorkspaceAccess::open(&workspace, kind).unwrap(),
        &trust,
    )
    .unwrap();

    assert!(session.signing_key_warnings().unwrap().is_empty());

    assert_rewrap_formats(&session, &secrets, kind);
}

fn save_both_artifacts(
    workspace: &std::path::Path,
    key_ctx: &KeyContext,
    recipients: &RecipientKeys,
) -> std::path::PathBuf {
    let file = FileEncArtifact::encrypt_bytes(b"secret", recipients, key_ctx)
        .unwrap()
        .0;
    let kv = KvEncArtifact::encrypt_entries(
        vec![KvInputEntry::new(
            "SECRET",
            SecretString::new("value".to_string()),
        )],
        recipients,
        key_ctx,
    )
    .unwrap()
    .0;
    let secrets = workspace.join("secrets");
    file.save(secrets.join("secret.json")).unwrap();
    kv.save(secrets.join("secret.env.kvenc")).unwrap();
    secrets
}

fn assert_rewrap_formats(
    session: &RewrapSession<'_>,
    secrets: &std::path::Path,
    kind: WorkspaceKind,
) {
    let targets = session.list_workspace_targets().unwrap().into_targets();
    assert_eq!(targets.len(), 2);
    let mut file_target = None;
    let mut kv_target = None;
    for target in targets {
        match target.name() {
            "secret.json" => file_target = Some(target),
            "secret.env.kvenc" => kv_target = Some(target),
            other => panic!("unexpected target {other}"),
        }
    }
    let RewrapSessionDecision::Authorized(file) = session
        .begin_rewrap(file_target.unwrap(), RewrapOptions::new(), false)
        .unwrap()
    else {
        panic!("self-only file rewrap must be authorized");
    };
    let RewrapSessionDecision::Authorized(kv) = session
        .begin_rewrap(kv_target.unwrap(), RewrapOptions::new(), false)
        .unwrap()
    else {
        panic!("self-only KV rewrap must be authorized");
    };

    FileEncArtifact::parse(file.rewrite().unwrap())
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap();
    KvEncArtifact::parse(kv.rewrite().unwrap())
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap();
    file.publish().unwrap();
    kv.publish().unwrap();
    if kind == WorkspaceKind::Global {
        use std::os::unix::fs::PermissionsExt;
        for name in ["secret.json", "secret.env.kvenc"] {
            assert_eq!(
                fs::metadata(secrets.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
    FileEncArtifact::load(secrets.join("secret.json"))
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap();
    KvEncArtifact::load(secrets.join("secret.env.kvenc"))
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap();
}

#[test]
fn test_rewrap_session_reuses_post_promotion_recipients_across_targets() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let bob_path = workspace.join("members/active").join(format!("{BOB}.json"));
    let bob_document = fs::read_to_string(&bob_path).unwrap();
    fs::remove_file(&bob_path).unwrap();
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let recipients = LocalKeyStore::open(temp.path().join("keys"))
        .unwrap()
        .load_recipient_keys([member(ALICE)])
        .unwrap();
    let file = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx)
        .unwrap()
        .0;
    let kv = KvEncArtifact::encrypt_entries(
        vec![KvInputEntry::new(
            "SECRET",
            SecretString::new("value".to_string()),
        )],
        &recipients,
        &key_ctx,
    )
    .unwrap()
    .0;
    let secrets = workspace.join("secrets");
    file.save(secrets.join("secret.json")).unwrap();
    kv.save(secrets.join("secret.env.kvenc")).unwrap();
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        None,
        &key_ctx,
    )
    .unwrap();

    assert!(session.begin_promotion_review(false).unwrap().is_none());
    let RewrapSessionDecision::Authorized(file_authorized) = session
        .begin_rewrap(
            session.workspace_target("secret.json").unwrap(),
            RewrapOptions::new(),
            false,
        )
        .unwrap()
    else {
        panic!("the first target must use the fixed self-only recipient set");
    };
    fs::write(&bob_path, bob_document).unwrap();
    let RewrapSessionDecision::Authorized(kv_authorized) = session
        .begin_rewrap(
            session.workspace_target("secret.env.kvenc").unwrap(),
            RewrapOptions::new(),
            false,
        )
        .unwrap()
    else {
        panic!("the second target must reuse the fixed self-only recipient set");
    };

    let file_subject = FileEncArtifact::parse(file_authorized.rewrite().unwrap())
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap()
        .recipient_set_subject()
        .unwrap();
    let kv_subject = KvEncArtifact::parse(kv_authorized.rewrite().unwrap())
        .unwrap()
        .verify(OperationOptions::default())
        .unwrap()
        .recipient_set_subject()
        .unwrap();
    assert_eq!(
        file_subject.recipient_kids(),
        std::slice::from_ref(key_ctx.kid())
    );
    assert_eq!(kv_subject.recipient_kids(), file_subject.recipient_kids());
}

/// A caller may ask for expiry warnings before it promotes anyone, and that
/// question fixes the recipient set. Promotion has to replace it: a member
/// admitted to the workspace belongs in every artifact the session rewraps,
/// and keeping the earlier answer would leave that member unable to read them.
#[test]
fn test_apply_promotions_replaces_recipients_fixed_before_the_promotion() {
    assert_promotions_replace_recipients(WorkspaceKind::Regular);
}

#[test]
fn global_promotion_and_rewrap_allow_new_member_to_read_both_formats() {
    assert_promotions_replace_recipients(WorkspaceKind::Global);
}

/// A promotion is durable before its approval is stored, so a store that cannot
/// be written must not hide who was promoted from the caller.
#[test]
fn test_apply_promotions_save_failure_names_the_promoted_members() {
    let (temp, workspace, active_bob) = setup_workspace_with_incoming_bob();
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();
    let review = session.begin_promotion_review(true).unwrap().unwrap();
    fail_next_trust_store_save();

    let failure = session
        .apply_promotions(review, &[BOB.to_string()])
        .err()
        .expect("the injected save failure must surface");

    assert_eq!(failure.promoted_member_handles(), [BOB.to_string()]);
    assert!(active_bob.exists());
    let error = failure.into_error();
    assert_eq!(error.kind(), crate::ErrorKind::Io);
    assert!(error
        .to_string()
        .contains("Injected trust store save failure"));
}

/// Writing the promotion itself can stop after a member became active, here
/// because the incoming document cannot be removed. That member is named too.
#[test]
fn test_apply_promotions_interrupted_write_names_the_promoted_members() {
    use std::os::unix::fs::PermissionsExt;
    if !permission_denial_can_be_staged("interrupted promotion write") {
        return;
    }
    let (temp, workspace, active_bob) = setup_workspace_with_incoming_bob();
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();
    let review = session.begin_promotion_review(true).unwrap().unwrap();
    let incoming = workspace.join("members/incoming");
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o500)).unwrap();

    let failure = session
        .apply_promotions(review, &[BOB.to_string()])
        .err()
        .expect("the denied removal must surface");
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(active_bob.exists());
    assert_eq!(failure.promoted_member_handles(), [BOB.to_string()]);
    let message = failure.into_error().to_string();
    assert!(
        message.contains("Failed to clean incoming member"),
        "{message}"
    );
}

/// Move bob back to incoming and return the active path a promotion restores.
fn setup_workspace_with_incoming_bob() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf)
{
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let active_bob = workspace.join("members/active").join(format!("{BOB}.json"));
    let incoming = workspace.join("members/incoming");
    fs::create_dir_all(&incoming).unwrap();
    fs::rename(&active_bob, incoming.join(format!("{BOB}.json"))).unwrap();
    (temp, workspace, active_bob)
}

fn assert_promotions_replace_recipients(kind: WorkspaceKind) {
    let (temp, workspace, active_bob) = setup_workspace_with_incoming_bob();
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    if kind == WorkspaceKind::Global {
        let recipients = LocalKeyStore::open(temp.path().join("keys"))
            .unwrap()
            .load_recipient_keys([member(ALICE)])
            .unwrap();
        save_both_artifacts(&workspace, &key_ctx, &recipients);
    }
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, kind).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();

    session.post_promotion_warnings().unwrap();
    let review = session
        .begin_promotion_review(true)
        .unwrap()
        .expect("the incoming member must open a review");
    let outcome = session
        .apply_promotions(review, &[BOB.to_string()])
        .unwrap();
    if kind == WorkspaceKind::Global {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&active_bob).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    assert_eq!(
        outcome.promoted_member_handles(),
        [BOB.to_string()].as_slice()
    );
    let recipients = session.ensure_post_promotion_snapshot().unwrap();
    assert!(
        recipients.recipients().handles().contains(&BOB.to_string()),
        "{:?}",
        recipients.recipients().handles()
    );
    if kind == WorkspaceKind::Global {
        rewrap_promoted_member_artifacts(&session);
        let bob = KeyContext::from_inner(setup_member_key_context(&temp, BOB, None));
        assert_bob_reads_rewrapped_formats(&workspace, &bob);
    }
}

fn rewrap_promoted_member_artifacts(session: &RewrapSession<'_>) {
    use std::os::unix::fs::PermissionsExt;
    for target in session.list_workspace_targets().unwrap().into_targets() {
        let path = target.path().to_path_buf();
        authorize_rewrap(session, target).publish().unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

/// Approve whatever review the rewrap of `target` asks for, until it is authorized.
fn authorize_rewrap<'s>(
    session: &'s RewrapSession<'_>,
    target: RewrapTarget,
) -> AuthorizedRewrapInput<'s> {
    let mut decision = session
        .begin_rewrap(target, RewrapOptions::new(), false)
        .unwrap();
    loop {
        decision = match decision {
            RewrapSessionDecision::Authorized(authorized) => return authorized,
            RewrapSessionDecision::ReviewRequired(mut review) => {
                let request = review
                    .requests()
                    .first()
                    .expect("rewrap review must identify an approval");
                let approval = match request.known_key_candidate() {
                    Some(candidate) => {
                        TrustApproval::known_key(candidate, KnownKeyApprovalEvidence::none())
                            .unwrap()
                    }
                    None => TrustApproval::recipient_set(
                        request.sid().unwrap(),
                        request.recipient_kids().to_vec(),
                        request.recipient_handle_hints().to_vec(),
                    )
                    .unwrap(),
                };
                session
                    .apply_review_approval(&mut review, approval)
                    .unwrap();
                session
                    .resume_rewrap(review, RewrapOptions::new(), None)
                    .unwrap()
            }
        };
    }
}

fn assert_bob_reads_rewrapped_formats(workspace: &std::path::Path, bob: &KeyContext) {
    use crate::api::file::FileReadOperation;
    use crate::api::kv::KvReadOperation;
    use crate::api::trust::{KnownKeyReview, ReadTrustExceptions};
    let access = WorkspaceAccess::open(workspace, WorkspaceKind::Global).unwrap();
    let evaluator = TrustPolicyEvaluator::new(CurrentMemberSnapshot::load(&access).unwrap(), None);
    let options = OperationOptions::default();
    let exceptions = || ReadTrustExceptions::none().with_known_key_review(KnownKeyReview::Skipped);
    let file = FileEncArtifact::load(workspace.join("secrets/secret.json"))
        .unwrap()
        .verify(options)
        .unwrap();
    let TrustDecision::Trusted(file) = evaluator
        .evaluate_file(
            &file,
            bob,
            FileReadOperation::Decrypt,
            options,
            exceptions(),
        )
        .unwrap()
    else {
        panic!("promoted Bob must be authorized to decrypt the file");
    };
    assert_eq!(file.decrypt_bytes().unwrap().expose_secret(), b"secret");
    let kv = KvEncArtifact::load(workspace.join("secrets/secret.env.kvenc"))
        .unwrap()
        .verify(options)
        .unwrap();
    let TrustDecision::Trusted(kv) = evaluator
        .evaluate_kv(
            &kv,
            bob,
            KvReadOperation::Entry("SECRET".to_string()),
            options,
            exceptions(),
        )
        .unwrap()
    else {
        panic!("promoted Bob must be authorized to decrypt the entry");
    };
    assert_eq!(kv.decrypt_entry().unwrap().expose_secret(), "value");
}

#[test]
fn rewrap_review_rejects_changed_post_promotion_members() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let recipients = LocalKeyStore::open(temp.path().join("keys"))
        .unwrap()
        .load_recipient_keys([member(ALICE)])
        .unwrap();
    let artifact = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx)
        .unwrap()
        .0;
    let target_path = workspace.join("secrets/secret.json");
    artifact.save(&target_path).unwrap();
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        None,
        &key_ctx,
    )
    .unwrap();

    let RewrapSessionDecision::ReviewRequired(review) = session
        .begin_rewrap(
            session.workspace_target("secret.json").unwrap(),
            RewrapOptions::new(),
            false,
        )
        .unwrap()
    else {
        panic!("the unapproved current recipient must require review");
    };
    fs::remove_file(workspace.join("members/active").join(format!("{BOB}.json"))).unwrap();

    let error = match session.resume_rewrap(review, RewrapOptions::new(), None) {
        Ok(RewrapSessionDecision::Authorized(_)) => {
            panic!("changed post-promotion members must not be authorized")
        }
        Ok(RewrapSessionDecision::ReviewRequired(_)) => {
            panic!("changed post-promotion members must invalidate the review")
        }
        Err(error) => error,
    };

    assert_eq!(error.rule(), Some("E_TRUST_TARGET_CHANGED"));
    assert_eq!(fs::read_to_string(target_path).unwrap(), artifact.as_str());
}

#[test]
fn test_rewrap_review_member_change_during_approval_error() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let recipients = LocalKeyStore::open(temp.path().join("keys"))
        .unwrap()
        .load_recipient_keys([member(ALICE)])
        .unwrap();
    let artifact = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx)
        .unwrap()
        .0;
    let target_path = workspace.join("secrets/secret.json");
    artifact.save(&target_path).unwrap();
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();
    let RewrapSessionDecision::ReviewRequired(mut review) = session
        .begin_rewrap(
            session.workspace_target("secret.json").unwrap(),
            RewrapOptions::new(),
            false,
        )
        .unwrap()
    else {
        panic!("the new Bob recipient key must require review");
    };
    let candidate = review.requests()[0].known_key_candidate().unwrap();
    let approval = TrustApproval::known_key(candidate, KnownKeyApprovalEvidence::none()).unwrap();
    fs::remove_file(workspace.join("members/active").join(format!("{BOB}.json"))).unwrap();

    session
        .apply_review_approval(&mut review, approval)
        .unwrap();
    let error = match session.resume_rewrap(review, RewrapOptions::new(), None) {
        Ok(RewrapSessionDecision::Authorized(_)) => {
            panic!("changed post-promotion members must not be authorized")
        }
        Ok(RewrapSessionDecision::ReviewRequired(_)) => {
            panic!("changed post-promotion members must invalidate the review")
        }
        Err(error) => error,
    };

    assert_eq!(error.rule(), Some("E_TRUST_TARGET_CHANGED"));
    assert_eq!(fs::read_to_string(target_path).unwrap(), artifact.as_str());
}

/// A KV review carries the same artifact binding a file review does, so a
/// target rewritten between the review and the resume must be refused.
#[test]
fn test_resume_rewrap_kv_content_changed_error() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let recipients = LocalKeyStore::open(temp.path().join("keys"))
        .unwrap()
        .load_recipient_keys([member(ALICE)])
        .unwrap();
    let entries = || {
        vec![KvInputEntry::new(
            "SECRET",
            SecretString::new("value".to_string()),
        )]
    };
    let artifact = KvEncArtifact::encrypt_entries(entries(), &recipients, &key_ctx)
        .unwrap()
        .0;
    let target_path = workspace.join("secrets/secret.env.kvenc");
    artifact.save(&target_path).unwrap();
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();
    let RewrapSessionDecision::ReviewRequired(review) = session
        .begin_rewrap(
            session.workspace_target("secret.env.kvenc").unwrap(),
            RewrapOptions::new(),
            false,
        )
        .unwrap()
    else {
        panic!("the new Bob recipient key must require review");
    };
    let replacement = KvEncArtifact::encrypt_entries(entries(), &recipients, &key_ctx)
        .unwrap()
        .0;
    replacement.save(&target_path).unwrap();

    let error = match session.resume_rewrap(review, RewrapOptions::new(), None) {
        Ok(_) => panic!("a rewritten KV target must invalidate the review"),
        Err(error) => error,
    };

    assert!(
        error.format_user_message().contains("changed since review"),
        "{}",
        error.format_user_message()
    );
    assert_eq!(
        fs::read_to_string(target_path).unwrap(),
        replacement.as_str()
    );
}

#[test]
fn reviewed_approval_advances_only_the_opaque_rewrap_review() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let recipients = LocalKeyStore::open(temp.path().join("keys"))
        .unwrap()
        .load_recipient_keys([member(ALICE)])
        .unwrap();
    let artifact = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx)
        .unwrap()
        .0;
    artifact
        .save(workspace.join("secrets/secret.json"))
        .unwrap();
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();
    let RewrapSessionDecision::ReviewRequired(mut review) = session
        .begin_rewrap(
            session.workspace_target("secret.json").unwrap(),
            RewrapOptions::new(),
            false,
        )
        .unwrap()
    else {
        panic!("the new Bob recipient key must require review");
    };
    let candidate = review.requests()[0].known_key_candidate().unwrap();
    let approval = TrustApproval::known_key(candidate, KnownKeyApprovalEvidence::none()).unwrap();

    session
        .apply_review_approval(&mut review, approval)
        .unwrap();
    let resumed = session.resume_rewrap(review, RewrapOptions::new(), None);

    assert!(
        resumed.is_ok(),
        "the reviewed approval must advance the review"
    );
}

#[test]
fn non_member_rewrap_exposes_recipient_reviews_only_after_signer_acceptance() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB, CAROL]);
    let key_store = LocalKeyStore::open(temp.path().join("keys")).unwrap();
    let recipients = key_store
        .load_recipient_keys([member(ALICE), member(BOB)])
        .unwrap();
    let signer_ctx = KeyContext::from_inner(setup_member_key_context(&temp, BOB, None));
    let artifact = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &signer_ctx)
        .unwrap()
        .0;
    artifact
        .save(workspace.join("secrets/non-member.json"))
        .unwrap();
    fs::remove_file(workspace.join("members/active").join(format!("{BOB}.json"))).unwrap();
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();

    let RewrapSessionDecision::ReviewRequired(mut signer_review) = session
        .begin_rewrap(
            session.workspace_target("non-member.json").unwrap(),
            RewrapOptions::new(),
            true,
        )
        .unwrap()
    else {
        panic!("the non-member signer must require review");
    };
    assert_eq!(
        signer_review
            .non_member_signer()
            .unwrap()
            .recipient_handles(),
        [member(ALICE), member(CAROL)],
        "the review names the members the output is encrypted to"
    );
    assert!(signer_review.requests().is_empty());
    let acceptance = signer_review.accept_non_member().unwrap();

    let RewrapSessionDecision::ReviewRequired(recipient_review) = session
        .resume_rewrap(signer_review, RewrapOptions::new(), Some(acceptance))
        .unwrap()
    else {
        panic!("recipient reviews must follow signer acceptance");
    };

    assert!(recipient_review.non_member_signer().is_none());
    assert!(!recipient_review.requests().is_empty());
}

#[cfg(unix)]
fn assert_explicit_publish_rejects_parent_swap<F>(name: &str, build_artifact: F)
where
    F: FnOnce(&RecipientKeys, &KeyContext) -> String,
{
    let (_temp, workspace, key_ctx, recipients) = setup_self();
    let artifact = build_artifact(&recipients, &key_ctx);
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        None,
        &key_ctx,
    )
    .unwrap();
    let explicit_root = tempfile::tempdir().unwrap();
    let target_dir = explicit_root.path().join("targets");
    let substitute_dir = explicit_root.path().join("substitute");
    fs::create_dir(&target_dir).unwrap();
    fs::create_dir(&substitute_dir).unwrap();
    fs::write(target_dir.join(name), &artifact).unwrap();
    fs::write(substitute_dir.join(name), &artifact).unwrap();

    let target = RewrapTarget::open(target_dir.join(name), None).unwrap();
    let RewrapSessionDecision::Authorized(authorized) = session
        .begin_rewrap(target, RewrapOptions::new(), false)
        .unwrap()
    else {
        panic!("self-only explicit rewrap must be authorized");
    };
    let reviewed_dir = explicit_root.path().join("reviewed-targets");
    let swap_target = target_dir.clone();
    set_pre_publish_hook(move || {
        fs::rename(&swap_target, &reviewed_dir).unwrap();
        fs::rename(&substitute_dir, &swap_target).unwrap();
    });

    let error = authorized.publish().unwrap_err();

    assert_eq!(error.rule(), Some("E_TRUST_TARGET_CHANGED"));
    assert_eq!(fs::read_to_string(target_dir.join(name)).unwrap(), artifact);
    assert_eq!(
        fs::read_to_string(explicit_root.path().join("reviewed-targets").join(name)).unwrap(),
        artifact
    );
}

#[cfg(unix)]
#[test]
fn explicit_file_rewrap_rejects_parent_directory_swap_before_publish() {
    assert_explicit_publish_rejects_parent_swap("secret.json", |recipients, key_ctx| {
        FileEncArtifact::encrypt_bytes(b"secret", recipients, key_ctx)
            .unwrap()
            .0
            .as_str()
            .to_string()
    });
}

#[cfg(unix)]
#[test]
fn explicit_kv_rewrap_rejects_parent_directory_swap_before_publish() {
    assert_explicit_publish_rejects_parent_swap("secret.env.kvenc", |recipients, key_ctx| {
        KvEncArtifact::encrypt_entries(
            vec![KvInputEntry::new(
                "SECRET",
                SecretString::new("value".to_string()),
            )],
            recipients,
            key_ctx,
        )
        .unwrap()
        .0
        .as_str()
        .to_string()
    });
}

#[cfg(unix)]
#[test]
fn test_explicit_rewrap_parent_component_swap_before_publish_error() {
    let (_temp, workspace, key_ctx, recipients) = setup_self();
    let artifact = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx)
        .unwrap()
        .0
        .as_str()
        .to_string();
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        None,
        &key_ctx,
    )
    .unwrap();
    let explicit_root = tempfile::tempdir().unwrap();
    let target_dir = explicit_root.path().join("targets");
    let substitute_dir = explicit_root.path().join("substitute");
    let reviewed_dir = explicit_root.path().join("reviewed-targets");
    for directory in [&target_dir, &substitute_dir] {
        fs::create_dir(directory).unwrap();
        fs::create_dir(directory.join("nested")).unwrap();
        fs::write(directory.join("secret.json"), &artifact).unwrap();
    }
    let target = RewrapTarget::open(target_dir.join("nested/../secret.json"), None).unwrap();
    let RewrapSessionDecision::Authorized(authorized) = session
        .begin_rewrap(target, RewrapOptions::new(), false)
        .unwrap()
    else {
        panic!("self-only explicit file rewrap must be authorized");
    };
    let swap_target = target_dir.clone();
    set_pre_publish_hook(move || {
        fs::rename(&swap_target, &reviewed_dir).unwrap();
        fs::rename(&substitute_dir, &swap_target).unwrap();
    });

    let error = authorized.publish().unwrap_err();

    assert_eq!(error.rule(), Some("E_TRUST_TARGET_CHANGED"));
    assert_eq!(
        fs::read_to_string(target_dir.join("secret.json")).unwrap(),
        artifact
    );
    assert_eq!(
        fs::read_to_string(explicit_root.path().join("reviewed-targets/secret.json")).unwrap(),
        artifact
    );
}

#[test]
fn test_rewrap_rejects_recipients_from_stale_post_promotion_snapshot() {
    let (temp, _workspace, key_ctx, recipients) = setup_self();
    let verified = FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx)
        .unwrap()
        .0
        .verify(OperationOptions::default())
        .unwrap();
    let (_changed_temp, changed_workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let pre = TrustPolicyEvaluator::new(
        CurrentMemberSnapshot::from_recipient_keys(&recipients).unwrap(),
        None,
    );
    let post = TrustPolicyEvaluator::new(
        CurrentMemberSnapshot::load(&open_test_workspace(&changed_workspace)).unwrap(),
        None,
    );

    let error = match post.evaluate_rewrap(
        &pre,
        verified,
        recipients,
        &key_ctx,
        RewrapOptions::new(),
        None,
        quiet_suite_assessment(),
    ) {
        Ok(TrustDecision::Trusted(_)) => {
            panic!("stale output recipients must not receive a capability")
        }
        Ok(TrustDecision::ReviewRequired(_)) => {
            panic!("member-set mismatch cannot be approved as trust review")
        }
        Err(error) => error,
    };

    drop(temp);
    assert_eq!(error.rule(), Some("E_TRUST_REJECTED"));
}

/// Swap the named members' keys for X-Wing ones and load Alice's and Bob's recipient keys.
fn replace_keys_with_x_wing(
    home: &std::path::Path,
    store: &LocalKeyStore,
    replaced: &[&str],
) -> RecipientKeys {
    use crate::test_utils::{build_expiring_soon_timestamp, update_active_private_key_expires_at};

    for handle in replaced {
        update_active_private_key_expires_at(home, handle, &build_expiring_soon_timestamp(365));
    }
    store
        .load_recipient_keys([member(ALICE), member(BOB)])
        .unwrap()
}

/// Encrypt for Alice and Bob under X25519, then swap the named members' keys for X-Wing ones.
///
/// Returns the wrap items written before the swap and the recipients after it.
fn encrypt_then_replace_keys_with_x_wing(
    replaced: &[&str],
) -> (
    Vec<crate::model::common::WrapItem>,
    RecipientKeys,
    RecipientKeys,
) {
    use crate::service::artifact::verified::VerifiedEncArtifact;

    let (temp, _workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let store = LocalKeyStore::open(temp.path().join("keys")).unwrap();
    let before_recipients = replace_keys_with_x_wing(temp.path(), &store, &[]);
    let wrap_items = FileEncArtifact::encrypt_bytes(b"secret", &before_recipients, &key_ctx)
        .unwrap()
        .0
        .verify(OperationOptions::default())
        .unwrap()
        .wrap_items()
        .to_vec();
    let after_recipients = replace_keys_with_x_wing(temp.path(), &store, replaced);
    (wrap_items, before_recipients, after_recipients)
}

#[test]
fn test_encrypt_operations_return_the_suites_they_leave_recipients_on() {
    let (temp, _workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let store = LocalKeyStore::open(temp.path().join("keys")).unwrap();
    let recipients = replace_keys_with_x_wing(temp.path(), &store, &[BOB]);

    let (_, file_notice) =
        FileEncArtifact::encrypt_bytes(b"secret", &recipients, &key_ctx).unwrap();
    let entries = vec![KvInputEntry::new(
        "SECRET",
        SecretString::new("value".to_string()),
    )];
    let (_, kv_notice) = KvEncArtifact::encrypt_entries(entries, &recipients, &key_ctx).unwrap();

    for notice in [file_notice, kv_notice] {
        let mixed = notice.mixed.unwrap();
        assert_eq!(mixed.x25519_recipients, vec![ALICE.to_string()]);
        assert!(!notice.history_exposure);
        assert!(!notice.rotation_advised);
    }
}

#[test]
fn test_rewrap_suite_assessment_warns_about_the_remaining_x25519_recipient() {
    let (wrap_items, _, after) = encrypt_then_replace_keys_with_x_wing(&[BOB]);

    let assessment = super::assess_rewrap_suites(
        EncArtifactKind::File,
        &wrap_items,
        &after,
        RewrapOptions::new(),
    )
    .unwrap();

    let mixed = assessment.mixed.unwrap();
    assert_eq!(mixed.x25519_recipients, vec![ALICE.to_string()]);
    assert!(!assessment.history_exposure);
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_rewrap_suite_assessment_warns_when_a_hybrid_artifact_moves_to_x25519_only() {
    use crate::service::artifact::verified::VerifiedEncArtifact;

    let (temp, _workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let store = LocalKeyStore::open(temp.path().join("keys")).unwrap();
    let x25519 = replace_keys_with_x_wing(temp.path(), &store, &[]);
    let hybrid = replace_keys_with_x_wing(temp.path(), &store, &[ALICE, BOB]);
    let wrap_items = FileEncArtifact::encrypt_bytes(b"secret", &hybrid, &key_ctx)
        .unwrap()
        .0
        .verify(OperationOptions::default())
        .unwrap()
        .wrap_items()
        .to_vec();

    let assessment = super::assess_rewrap_suites(
        EncArtifactKind::File,
        &wrap_items,
        &x25519,
        RewrapOptions::new(),
    )
    .unwrap();

    assert_eq!(assessment.mixed, None);
    assert!(assessment.history_exposure);
}

#[test]
fn test_rewrap_suite_assessment_stays_quiet_without_an_x_wing_recipient() {
    let (wrap_items, before, _) = encrypt_then_replace_keys_with_x_wing(&[BOB]);

    let assessment = super::assess_rewrap_suites(
        EncArtifactKind::File,
        &wrap_items,
        &before,
        RewrapOptions::new(),
    )
    .unwrap();

    assert_eq!(assessment.mixed, None);
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_rewrap_suite_assessment_advises_rotation_once_every_key_is_x_wing() {
    let (wrap_items, _, after) = encrypt_then_replace_keys_with_x_wing(&[ALICE, BOB]);

    let kept = super::assess_rewrap_suites(
        EncArtifactKind::File,
        &wrap_items,
        &after,
        RewrapOptions::new(),
    )
    .unwrap();
    assert_eq!(kept.mixed, None);
    assert!(kept.rotation_advised);

    let rotated = super::assess_rewrap_suites(
        EncArtifactKind::File,
        &wrap_items,
        &after,
        RewrapOptions::new().with_rotate_key(true),
    )
    .unwrap();
    assert!(!rotated.rotation_advised);
}

#[test]
fn test_rewrap_suite_assessment_treats_a_removed_recipient_as_a_new_content_key() {
    let (wrap_items, _, after) = encrypt_then_replace_keys_with_x_wing(&[ALICE]);
    let alice_only = crate::api::key::RecipientKeys::from_verified_parts(
        vec![ALICE.to_string()],
        after.keys()[..1].to_vec(),
    )
    .unwrap();

    let assessment = super::assess_rewrap_suites(
        EncArtifactKind::File,
        &wrap_items,
        &alice_only,
        RewrapOptions::new(),
    )
    .unwrap();

    assert_eq!(assessment.mixed, None);
    assert!(!assessment.rotation_advised);
}

#[test]
fn test_rewrap_suite_assessment_treats_a_replaced_kv_recipient_key_as_a_new_content_key() {
    // Every key becomes X-Wing, which a kept file-enc content key reports as rotation advice.
    let (wrap_items, _, after) = encrypt_then_replace_keys_with_x_wing(&[ALICE, BOB]);

    let assessment = super::assess_rewrap_suites(
        EncArtifactKind::Kv,
        &wrap_items,
        &after,
        RewrapOptions::new(),
    )
    .unwrap();

    assert!(!assessment.rotation_advised);
    assert!(!assessment.history_exposure);
}

const BIG_ENTRY_VALUE_LEN: usize = 400_000;
const BIG_ENTRY_COUNT: usize = 23;

/// An Alice-only kv-enc whose size is `tail_len` plaintext bytes away from a round number.
fn big_kv_for(recipients: &RecipientKeys, key_ctx: &KeyContext, tail_len: usize) -> String {
    let mut entries: Vec<KvInputEntry> = (0..BIG_ENTRY_COUNT)
        .map(|index| {
            KvInputEntry::new(
                format!("BIG_{index}"),
                SecretString::new("a".repeat(BIG_ENTRY_VALUE_LEN)),
            )
        })
        .collect();
    entries.push(KvInputEntry::new(
        "TAIL",
        SecretString::new("a".repeat(tail_len)),
    ));
    KvEncArtifact::encrypt_entries(entries, recipients, key_ctx)
        .unwrap()
        .0
        .as_str()
        .to_string()
}

/// A kv-enc for Alice that fits the reader limit with less room than one wrap.
fn kv_just_under_the_read_limit(recipients: &RecipientKeys, key_ctx: &KeyContext) -> String {
    use crate::support::limits::MAX_KV_ENC_FILE_SIZE;

    let target = MAX_KV_ENC_FILE_SIZE - 200;
    let mut tail_len = 1_000;
    for _ in 0..3 {
        let text = big_kv_for(recipients, key_ctx, tail_len);
        if (target - 1_000..=MAX_KV_ENC_FILE_SIZE).contains(&text.len()) {
            return text;
        }
        tail_len = (tail_len as i64 + (target as i64 - text.len() as i64) * 9 / 16) as usize;
    }
    panic!("could not size the document next to the limit");
}

/// A rewrap that adds a recipient grows the document, and when the growth takes
/// it past what a reader accepts the stored file stays as it was.
#[test]
fn test_rewrap_past_the_read_limit_fails_and_keeps_the_stored_file() {
    let (temp, workspace) = setup_test_workspace_from_fixtures(&[ALICE, BOB]);
    let key_ctx = KeyContext::from_inner(setup_member_key_context(&temp, ALICE, None));
    let store = LocalKeyStore::open(temp.path().join("keys")).unwrap();
    let alice_only = store.load_recipient_keys([member(ALICE)]).unwrap();
    let stored = kv_just_under_the_read_limit(&alice_only, &key_ctx);
    let path = workspace.join("secrets").join("big.env.kvenc");
    fs::write(&path, &stored).unwrap();
    replace_keys_with_x_wing(temp.path(), &store, &[BOB]);
    crate::test_utils::save_active_public_key_to_workspace(temp.path(), &workspace, BOB).unwrap();
    let session = RewrapSession::open(
        &WorkspaceAccess::open(&workspace, WorkspaceKind::Regular).unwrap(),
        Some(temp.path().to_path_buf()),
        &key_ctx,
    )
    .unwrap();

    let authorized = authorize_rewrap(&session, session.workspace_target("big.env.kvenc").unwrap());
    let error = authorized.publish().unwrap_err();

    assert!(
        error.to_string().contains("exceeds maximum size limit"),
        "{error}"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), stored);
}
