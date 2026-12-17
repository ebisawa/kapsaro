// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! One encrypted store as store.integrity loaded and verified it.
//! The store checks judge it, and members.approval matches approvals against the keys it names.

use std::path::PathBuf;

use crate::feature::artifact::{artifact_recipient_evidence, verify_artifact_signature};
use crate::feature::envelope::wrap_set::WrapSet;
use crate::feature::trust::recipient_sets::{
    collect_wrap_algs, ArtifactRecipientEvidence, WrapAlgEntry,
};
use crate::format::content::EncContent;
use crate::model::verification::SignatureVerificationProof;
use crate::service::artifact::{load_artifact_content, ArtifactRef};
use crate::Result;

use super::finding::DoctorMemberKey;
use super::reader::recipient_kids_include;
use super::types::DoctorSubject;

/// One store as store.integrity read and verified it.
pub(super) struct StoreReading {
    pub(super) name: String,
    pub(super) path: PathBuf,
    pub(super) content: EncContent,
    pub(super) proof: SignatureVerificationProof,
    pub(super) evidence: ArtifactRecipientEvidence,
    /// The wraps as a read parses them, to find the one addressed to the reader.
    pub(super) wraps: WrapSet,
    /// The suite each wrap item declares for the key it addresses.
    pub(super) wrap_algs: Vec<WrapAlgEntry>,
    pub(super) removed: usize,
}

impl StoreReading {
    pub(super) fn subject(&self) -> DoctorSubject {
        DoctorSubject::Artifact(self.name.clone())
    }

    pub(super) fn signer(&self) -> DoctorMemberKey {
        DoctorMemberKey {
            member_handle: self.proof.member_handle.clone(),
            kid: self.proof.kid.clone(),
        }
    }

    pub(super) fn recipient_kids(&self) -> &[String] {
        self.evidence.recipient_set.recipient_kids()
    }

    /// Whether the store is encrypted for the key `kid` names.
    pub(super) fn lists_recipient(&self, kid: &str) -> bool {
        recipient_kids_include(self.recipient_kids(), kid)
    }

    /// Whether the store is signed with or encrypted for the key `kid`
    /// names, which a read of it judges either way.
    pub(super) fn names_key(&self, kid: &str) -> bool {
        self.proof.kid == kid || self.lists_recipient(kid)
    }
}

/// Load the store, verify its signature, and take its recipients and the
/// disclosure history out of it.
pub(super) fn load_store(artifact: &ArtifactRef) -> Result<StoreReading> {
    let content = load_artifact_content(artifact)?;
    let proof = verify_artifact_signature(&content)?;
    let evidence = artifact_recipient_evidence(&content)?;
    let (wraps, wrap_algs, removed) = extract_wrap_header(&content)?;
    Ok(StoreReading {
        name: artifact.name().to_string(),
        path: artifact.path().to_path_buf(),
        content,
        proof,
        evidence,
        wraps,
        wrap_algs,
        removed,
    })
}

/// The wraps as a read parses them, the suites they declare, and how many
/// removed recipients the store records.
fn extract_wrap_header(content: &EncContent) -> Result<(WrapSet, Vec<WrapAlgEntry>, usize)> {
    let (wrap, removed) = match content {
        EncContent::FileEnc(content) => {
            let protected = content.parse()?.protected;
            (protected.wrap, protected.removed_recipients)
        }
        EncContent::KvEnc(content) => {
            let wrap = content.parse()?.wrap;
            (wrap.wrap, wrap.removed_recipients)
        }
    };
    let removed = removed.map_or(0, |removed| removed.len());
    let wraps = WrapSet::parse(&wrap, "Document")?;
    Ok((wraps, collect_wrap_algs(&wrap)?, removed))
}
