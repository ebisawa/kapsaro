// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! The doctor check catalog: every check id, the area it belongs to, and the checks it rests on.
//! Each check judges one property of one object; its prerequisites are declared here as data.

use super::finding::DoctorArea;

/// One check of the catalog.
///
/// A check judges one property of one object, and no two checks judge the
/// same property of the same object. A check runs on what its prerequisites
/// read, so when a prerequisite finds the object it read unusable, the check
/// does not run and its area points at that prerequisite's issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckId {
    DeviceHome,
    DeviceFiles,
    DeviceConfig,
    DeviceResidue,
    DeviceTrustStore,
    DeviceStrict,
    KeyKeystore,
    KeyMember,
    KeyPair,
    KeyEnv,
    KeyExpiry,
    WorkspaceTarget,
    WorkspaceFiles,
    WorkspaceLayout,
    WorkspaceGitless,
    MembersFiles,
    MembersUnique,
    MembersPresent,
    MembersReader,
    MembersIncoming,
    MembersExpiry,
    MembersApproval,
    MembersGithub,
    MembersKeyKinds,
    SecretsListing,
    StoreIntegrity,
    StoreSigner,
    StoreRecipients,
    StoreReader,
    StoreDisclosure,
    StoreAlgorithms,
}

impl CheckId {
    /// Every check, in the order the catalog lists them.
    pub const ALL: [Self; 31] = [
        Self::DeviceHome,
        Self::DeviceFiles,
        Self::DeviceConfig,
        Self::DeviceResidue,
        Self::DeviceTrustStore,
        Self::DeviceStrict,
        Self::KeyKeystore,
        Self::KeyMember,
        Self::KeyPair,
        Self::KeyEnv,
        Self::KeyExpiry,
        Self::WorkspaceTarget,
        Self::WorkspaceFiles,
        Self::WorkspaceLayout,
        Self::WorkspaceGitless,
        Self::MembersFiles,
        Self::MembersUnique,
        Self::MembersPresent,
        Self::MembersReader,
        Self::MembersIncoming,
        Self::MembersExpiry,
        Self::MembersApproval,
        Self::MembersGithub,
        Self::MembersKeyKinds,
        Self::SecretsListing,
        Self::StoreIntegrity,
        Self::StoreSigner,
        Self::StoreRecipients,
        Self::StoreReader,
        Self::StoreDisclosure,
        Self::StoreAlgorithms,
    ];

    /// The id reports and machine consumers name the check by.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeviceHome => "device.home",
            Self::DeviceFiles => "device.files",
            Self::DeviceConfig => "device.config",
            Self::DeviceResidue => "device.residue",
            Self::DeviceTrustStore => "device.trust_store",
            Self::DeviceStrict => "device.strict",
            Self::KeyKeystore => "key.keystore",
            Self::KeyMember => "key.member",
            Self::KeyPair => "key.pair",
            Self::KeyEnv => "key.env",
            Self::KeyExpiry => "key.expiry",
            Self::WorkspaceTarget => "workspace.target",
            Self::WorkspaceFiles => "workspace.files",
            Self::WorkspaceLayout => "workspace.layout",
            Self::WorkspaceGitless => "workspace.gitless",
            Self::MembersFiles => "members.files",
            Self::MembersUnique => "members.unique",
            Self::MembersPresent => "members.present",
            Self::MembersReader => "members.reader",
            Self::MembersIncoming => "members.incoming",
            Self::MembersExpiry => "members.expiry",
            Self::MembersApproval => "members.approval",
            Self::MembersGithub => "members.github",
            Self::MembersKeyKinds => "members.key_kinds",
            Self::SecretsListing => "secrets.listing",
            Self::StoreIntegrity => "store.integrity",
            Self::StoreSigner => "store.signer",
            Self::StoreRecipients => "store.recipients",
            Self::StoreReader => "store.reader",
            Self::StoreDisclosure => "store.disclosure",
            Self::StoreAlgorithms => "store.algorithms",
        }
    }

    /// The short name a check line's summary uses when its own message cannot
    /// say which check it is.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::DeviceHome => "Local state root",
            Self::DeviceFiles => "Local state permissions",
            Self::DeviceConfig => "Configuration",
            Self::DeviceResidue => "Unfinished writes",
            Self::DeviceTrustStore => "Local trust store",
            Self::DeviceStrict => "Strict key checking",
            Self::KeyKeystore => "Keystore",
            Self::KeyMember => "Active key",
            Self::KeyPair => "Key pair",
            Self::KeyEnv => "Environment key",
            Self::KeyExpiry => "Key expiry",
            Self::WorkspaceTarget => "Workspace selection",
            Self::WorkspaceFiles => "Global workspace permissions",
            Self::WorkspaceLayout => "Workspace layout",
            Self::WorkspaceGitless => "Git repository",
            Self::MembersFiles => "Member files",
            Self::MembersUnique => "Unique key IDs",
            Self::MembersPresent => "Active members",
            Self::MembersReader => "Your membership",
            Self::MembersIncoming => "Incoming members",
            Self::MembersExpiry => "Member key expiry",
            Self::MembersApproval => "Member key approvals",
            Self::MembersGithub => "GitHub bindings",
            Self::MembersKeyKinds => "Member key kinds",
            Self::SecretsListing => "Secrets directory",
            Self::StoreIntegrity => "Store integrity",
            Self::StoreSigner => "Store signer",
            Self::StoreRecipients => "Store recipients",
            Self::StoreReader => "Store access",
            Self::StoreDisclosure => "Disclosure history",
            Self::StoreAlgorithms => "Store algorithms",
        }
    }

    /// The area the check belongs to, which its id prefix names.
    pub fn area(self) -> DoctorArea {
        match self {
            Self::DeviceHome
            | Self::DeviceFiles
            | Self::DeviceConfig
            | Self::DeviceResidue
            | Self::DeviceTrustStore
            | Self::DeviceStrict => DoctorArea::Device,
            Self::KeyKeystore
            | Self::KeyMember
            | Self::KeyPair
            | Self::KeyEnv
            | Self::KeyExpiry => DoctorArea::Key,
            Self::WorkspaceTarget
            | Self::WorkspaceFiles
            | Self::WorkspaceLayout
            | Self::WorkspaceGitless => DoctorArea::Workspace,
            Self::MembersFiles
            | Self::MembersUnique
            | Self::MembersPresent
            | Self::MembersReader
            | Self::MembersIncoming
            | Self::MembersExpiry
            | Self::MembersApproval
            | Self::MembersGithub
            | Self::MembersKeyKinds => DoctorArea::Members,
            Self::SecretsListing
            | Self::StoreIntegrity
            | Self::StoreSigner
            | Self::StoreRecipients
            | Self::StoreReader
            | Self::StoreDisclosure
            | Self::StoreAlgorithms => DoctorArea::Secrets,
        }
    }

    /// The checks whose reading this check runs on.
    ///
    /// When one of them finds the object this check would read unusable, this
    /// check does not run, and the area points at that check's issue. A
    /// prerequisite that did not run itself hands on the issue that stopped
    /// it, so the area points at the issue that started the chain.
    pub fn prerequisites(self) -> &'static [Self] {
        match self {
            Self::DeviceHome | Self::DeviceStrict | Self::KeyEnv => &[],
            Self::DeviceFiles => &[Self::DeviceHome],
            Self::DeviceConfig | Self::DeviceResidue => &[Self::DeviceHome, Self::DeviceFiles],
            Self::DeviceTrustStore => &[
                Self::DeviceHome,
                Self::DeviceFiles,
                Self::KeyPair,
                Self::KeyEnv,
            ],
            Self::KeyKeystore => &[Self::DeviceHome, Self::DeviceFiles, Self::DeviceConfig],
            Self::KeyMember => &[Self::KeyKeystore, Self::DeviceFiles],
            Self::KeyPair => &[Self::KeyMember, Self::DeviceFiles],
            Self::KeyExpiry => &[Self::KeyPair, Self::KeyEnv],
            Self::WorkspaceTarget => &[Self::DeviceConfig],
            Self::WorkspaceFiles | Self::WorkspaceGitless => &[Self::WorkspaceTarget],
            Self::WorkspaceLayout => &[Self::WorkspaceTarget, Self::WorkspaceFiles],
            Self::MembersFiles => &[Self::WorkspaceLayout, Self::WorkspaceFiles],
            Self::MembersIncoming => &[Self::MembersFiles, Self::MembersUnique],
            Self::MembersUnique
            | Self::MembersPresent
            | Self::MembersExpiry
            | Self::MembersGithub
            | Self::MembersKeyKinds => &[Self::MembersFiles],
            Self::MembersReader => &[
                Self::MembersFiles,
                Self::MembersPresent,
                Self::KeyMember,
                Self::KeyEnv,
            ],
            Self::MembersApproval => &[Self::MembersFiles, Self::DeviceTrustStore],
            Self::SecretsListing => &[Self::WorkspaceLayout, Self::WorkspaceFiles],
            Self::StoreIntegrity => &[Self::SecretsListing, Self::WorkspaceFiles],
            Self::StoreSigner => &[
                Self::StoreIntegrity,
                Self::MembersFiles,
                Self::MembersUnique,
                Self::MembersPresent,
            ],
            Self::StoreRecipients => &[Self::StoreSigner],
            Self::StoreReader => &[
                Self::StoreSigner,
                Self::StoreRecipients,
                Self::MembersApproval,
                Self::KeyMember,
                Self::KeyPair,
                Self::KeyEnv,
            ],
            Self::StoreDisclosure | Self::StoreAlgorithms => &[Self::StoreIntegrity],
        }
    }
}

impl std::fmt::Display for CheckId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/service_doctor_catalog_test.rs"]
mod service_doctor_catalog_test;
