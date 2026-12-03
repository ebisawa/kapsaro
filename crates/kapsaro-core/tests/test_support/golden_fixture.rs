// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Shared checks for golden artifact fixtures. Verifies and decrypts the files
//! recorded under one fixture directory through the stable facade API.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use kapsaro_core::api::file::{FileEncArtifact, FileReadOperation};
use kapsaro_core::api::key::{KeyContext, KeyContextOptions, LocalKeyStore, MemberHandle};
use kapsaro_core::api::kv::{KvEncArtifact, KvReadOperation};
use kapsaro_core::api::operation::OperationOptions;
use kapsaro_core::api::ssh::{SshRawSignature, SshSignatureBackend};
use kapsaro_core::api::trust::{
    CurrentMemberSnapshot, ReadTrustExceptions, TrustDecision, TrustPolicyEvaluator,
};
use kapsaro_core::Result;
use serde_json::Value;
use tempfile::TempDir;

use super::ed25519_backend::Ed25519DirectBackend;
use super::open_test_workspace;

/// Bridges the recorded SSH key into the facade signing trait.
struct GoldenSshBackend {
    inner: Ed25519DirectBackend,
}

impl SshSignatureBackend for GoldenSshBackend {
    fn sign_sshsig(
        &self,
        namespace: &str,
        ssh_pubkey: &str,
        message: &[u8],
    ) -> Result<SshRawSignature> {
        use kapsaro_core::test_support::storage::ssh::backend::SignatureBackend;

        self.inner
            .sign_sshsig(namespace, ssh_pubkey, message)
            .map(|signature| SshRawSignature::new(*signature.as_bytes()))
    }
}

pub fn check_file_enc_verifies_and_decrypts(name: &str) {
    let staged = stage_keystore(name);
    let key_ctx = load_golden_key_context(name, &staged);
    let expected = load_expected(name);

    let artifact = FileEncArtifact::load(fixture_dir(name).join("file_enc.json")).unwrap();
    let verified = artifact.verify(OperationOptions::default()).unwrap();
    let members = CurrentMemberSnapshot::load(&open_test_workspace(staged.path())).unwrap();
    let evaluator = TrustPolicyEvaluator::new(members, None);
    let TrustDecision::Trusted(trusted) = evaluator
        .evaluate_file(
            &verified,
            &key_ctx,
            FileReadOperation::Decrypt,
            OperationOptions::default(),
            ReadTrustExceptions::none(),
        )
        .unwrap()
    else {
        panic!("self-signed golden artifact must not require review");
    };
    let plaintext = trusted.decrypt_bytes().unwrap();

    assert_eq!(
        plaintext.expose_secret(),
        expected_str(&expected, "file_enc_plaintext").as_bytes()
    );
}

pub fn check_kv_enc_verifies_and_decrypts(name: &str) {
    let staged = stage_keystore(name);
    let key_ctx = load_golden_key_context(name, &staged);
    let expected = load_expected(name);

    let artifact = KvEncArtifact::load(fixture_dir(name).join("kv_enc.kvenc")).unwrap();
    let verified = artifact.verify(OperationOptions::default()).unwrap();
    let members = CurrentMemberSnapshot::load(&open_test_workspace(staged.path())).unwrap();
    let evaluator = TrustPolicyEvaluator::new(members, None);
    let TrustDecision::Trusted(trusted) = evaluator
        .evaluate_kv(
            &verified,
            &key_ctx,
            KvReadOperation::Entries,
            OperationOptions::default(),
            ReadTrustExceptions::none(),
        )
        .unwrap()
    else {
        panic!("self-signed golden artifact must not require review");
    };
    let entries = trusted.decrypt_entries().unwrap();

    let decrypted = entries
        .iter()
        .map(|(key, value)| (key.clone(), value.expose_secret().to_owned()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(decrypted, expected_kv_entries(&expected));
}

/// The facade verifies the embedded signer public key, and that check
/// re-derives `kid` from the signed `protected` object. A change to the
/// derivation therefore fails verification before this assertion runs.
pub fn check_key_context_resolves_the_recorded_kid(name: &str) {
    let staged = stage_keystore(name);
    let key_ctx = load_golden_key_context(name, &staged);
    let expected = load_expected(name);

    assert_eq!(key_ctx.kid().as_str(), expected_str(&expected, "kid"));
    assert_eq!(
        key_ctx.member_handle().as_str(),
        expected_str(&expected, "member_handle")
    );
}

fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("golden")
        .join(name)
}

fn load_expected(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(fixture_dir(name).join("expected.json")).unwrap())
        .unwrap()
}

fn expected_str(expected: &Value, key: &str) -> String {
    expected[key].as_str().unwrap().to_owned()
}

fn expected_kv_entries(expected: &Value) -> BTreeMap<String, String> {
    expected["kv_entries"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| (key.clone(), value.as_str().unwrap().to_owned()))
        .collect()
}

/// Copy the recorded keystore into a temporary directory with owner-only modes.
///
/// Git stores no permission bits beyond the executable flag, so the checked-out
/// fixtures are world-readable and would be rejected by keystore loading.
fn stage_keystore(name: &str) -> TempDir {
    let expected = load_expected(name);
    let handle = expected_str(&expected, "member_handle");
    let kid = expected_str(&expected, "kid");
    let temp = TempDir::new().unwrap();

    let key_dir = temp.path().join("keys").join(&handle).join(&kid);
    copy_restricted(
        &fixture_dir(name).join("private.json"),
        &key_dir,
        "private.json",
    );
    copy_restricted(
        &fixture_dir(name).join("public.json"),
        &key_dir,
        "public.json",
    );
    write_restricted(&temp.path().join("keys").join(&handle), "active", &kid);
    copy_restricted(
        &fixture_dir(name).join("public.json"),
        &temp.path().join("members").join("active"),
        &format!("{handle}.json"),
    );
    copy_restricted(
        &fixture_dir(name).join("id_ed25519"),
        &temp.path().join("ssh"),
        "id_ed25519",
    );
    restrict_dirs(temp.path());

    temp
}

fn copy_restricted(source: &Path, dir: &Path, name: &str) {
    write_restricted(dir, name, &fs::read_to_string(source).unwrap());
}

fn write_restricted(dir: &Path, name: &str, contents: &str) {
    use std::os::unix::fs::PermissionsExt;

    fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, contents).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Keystore loading walks the ancestor chain from the keystore root down, so
/// every staged directory has to be owner-only. Bounded to the staging tree.
fn restrict_dirs(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    for entry in fs::read_dir(root)
        .unwrap()
        .filter_map(std::result::Result::ok)
    {
        if entry.path().is_dir() {
            restrict_dirs(&entry.path());
        }
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
}

fn load_golden_key_context(name: &str, staged: &TempDir) -> KeyContext {
    let expected = load_expected(name);
    let ssh_pubkey = fs::read_to_string(fixture_dir(name).join("id_ed25519.pub"))
        .unwrap()
        .trim()
        .to_owned();
    let backend = GoldenSshBackend {
        inner: Ed25519DirectBackend::new(&staged.path().join("ssh").join("id_ed25519")).unwrap(),
    };

    LocalKeyStore::open(staged.path().join("keys"))
        .expect("open staged keystore")
        .load_key_context(KeyContextOptions::new(
            MemberHandle::try_from(expected_str(&expected, "member_handle"))
                .expect("valid member handle"),
            Box::new(backend),
            ssh_pubkey,
        ))
        .unwrap()
}
