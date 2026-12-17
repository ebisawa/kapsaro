// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The doctor check catalog as one table: every check's id, area and the
//! checks it rests on, and the shape that table has to keep.

use std::collections::BTreeSet;

use super::CheckId;
use crate::service::doctor::finding::DoctorArea;

use CheckId::*;
use DoctorArea::{Device, Key, Members, Secrets, Workspace};

/// One row per check: its id, its area, and its prerequisites.
const CATALOG: [(CheckId, &str, DoctorArea, &[CheckId]); 31] = [
    (DeviceHome, "device.home", Device, &[]),
    (DeviceFiles, "device.files", Device, &[DeviceHome]),
    (
        DeviceConfig,
        "device.config",
        Device,
        &[DeviceHome, DeviceFiles],
    ),
    (
        DeviceResidue,
        "device.residue",
        Device,
        &[DeviceHome, DeviceFiles],
    ),
    (
        DeviceTrustStore,
        "device.trust_store",
        Device,
        &[DeviceHome, DeviceFiles, KeyPair, KeyEnv],
    ),
    (DeviceStrict, "device.strict", Device, &[]),
    (
        KeyKeystore,
        "key.keystore",
        Key,
        &[DeviceHome, DeviceFiles, DeviceConfig],
    ),
    (KeyMember, "key.member", Key, &[KeyKeystore, DeviceFiles]),
    (KeyPair, "key.pair", Key, &[KeyMember, DeviceFiles]),
    (KeyEnv, "key.env", Key, &[]),
    (KeyExpiry, "key.expiry", Key, &[KeyPair, KeyEnv]),
    (
        WorkspaceTarget,
        "workspace.target",
        Workspace,
        &[DeviceConfig],
    ),
    (
        WorkspaceFiles,
        "workspace.files",
        Workspace,
        &[WorkspaceTarget],
    ),
    (
        WorkspaceLayout,
        "workspace.layout",
        Workspace,
        &[WorkspaceTarget, WorkspaceFiles],
    ),
    (
        WorkspaceGitless,
        "workspace.gitless",
        Workspace,
        &[WorkspaceTarget],
    ),
    (
        MembersFiles,
        "members.files",
        Members,
        &[WorkspaceLayout, WorkspaceFiles],
    ),
    (MembersUnique, "members.unique", Members, &[MembersFiles]),
    (MembersPresent, "members.present", Members, &[MembersFiles]),
    (
        MembersReader,
        "members.reader",
        Members,
        &[MembersFiles, MembersPresent, KeyMember, KeyEnv],
    ),
    (
        MembersIncoming,
        "members.incoming",
        Members,
        &[MembersFiles, MembersUnique],
    ),
    (MembersExpiry, "members.expiry", Members, &[MembersFiles]),
    (
        MembersApproval,
        "members.approval",
        Members,
        &[MembersFiles, DeviceTrustStore],
    ),
    (MembersGithub, "members.github", Members, &[MembersFiles]),
    (
        MembersKeyKinds,
        "members.key_kinds",
        Members,
        &[MembersFiles],
    ),
    (
        SecretsListing,
        "secrets.listing",
        Secrets,
        &[WorkspaceLayout, WorkspaceFiles],
    ),
    (
        StoreIntegrity,
        "store.integrity",
        Secrets,
        &[SecretsListing, WorkspaceFiles],
    ),
    (
        StoreSigner,
        "store.signer",
        Secrets,
        &[StoreIntegrity, MembersFiles, MembersUnique, MembersPresent],
    ),
    (StoreRecipients, "store.recipients", Secrets, &[StoreSigner]),
    (
        StoreReader,
        "store.reader",
        Secrets,
        &[
            StoreSigner,
            StoreRecipients,
            MembersApproval,
            KeyMember,
            KeyPair,
            KeyEnv,
        ],
    ),
    (
        StoreDisclosure,
        "store.disclosure",
        Secrets,
        &[StoreIntegrity],
    ),
    (
        StoreAlgorithms,
        "store.algorithms",
        Secrets,
        &[StoreIntegrity],
    ),
];

#[test]
fn test_every_check_has_its_id_area_and_prerequisites() {
    assert_eq!(CheckId::ALL.len(), CATALOG.len());
    for (check, (id, name, area, prerequisites)) in CheckId::ALL.iter().zip(CATALOG) {
        assert_eq!(*check, id);
        assert_eq!(check.as_str(), name);
        assert_eq!(check.area(), area, "{name}");
        assert_eq!(check.prerequisites(), prerequisites, "{name}");
    }
}

#[test]
fn test_check_ids_are_unique_and_prefixed_by_their_area() {
    let names: BTreeSet<&str> = CheckId::ALL.iter().map(|check| check.as_str()).collect();
    assert_eq!(names.len(), CheckId::ALL.len());
    for check in CheckId::ALL {
        let prefix = check.as_str().split('.').next().unwrap();
        let area = match prefix {
            "device" => Device,
            "key" => Key,
            "workspace" => Workspace,
            "members" => Members,
            "secrets" | "store" => Secrets,
            other => panic!("unknown prefix {other}"),
        };
        assert_eq!(check.area(), area, "{check}");
    }
}

/// A check line says which check it is about by its name alone, so every
/// check has one and no two checks share it.
#[test]
fn test_check_names_are_present_and_unique() {
    let names: BTreeSet<&str> = CheckId::ALL.iter().map(|check| check.name()).collect();
    assert_eq!(names.len(), CheckId::ALL.len());
    for check in CheckId::ALL {
        assert!(!check.name().trim().is_empty(), "{check}");
    }
}

/// No check rests on itself through its prerequisites, so every check has
/// an order to run in.
#[test]
fn test_no_check_rests_on_itself() {
    for check in CheckId::ALL {
        let mut pending: Vec<CheckId> = check.prerequisites().to_vec();
        let mut seen = BTreeSet::new();
        while let Some(prerequisite) = pending.pop() {
            assert_ne!(prerequisite, check, "{check} rests on itself");
            if seen.insert(prerequisite) {
                pending.extend_from_slice(prerequisite.prerequisites());
            }
        }
    }
}
