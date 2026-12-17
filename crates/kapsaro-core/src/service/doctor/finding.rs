// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! What a doctor check found, as typed issue and note kinds.
//! Each kind fixes its own severity and area, so no check can grade it otherwise.

use std::path::PathBuf;

/// The part of the reader's setup a check speaks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorArea {
    /// The reader's own key, from the keystore or from the environment.
    Key,
    /// The workspace members and the reader's approval of them.
    Members,
    /// The encrypted stores the workspace holds.
    Secrets,
    /// The local state on this machine.
    Device,
    /// The workspace layout itself.
    Workspace,
}

/// How soon an issue needs attention, most urgent first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Someone cannot read or write, or integrity or confidentiality is lost.
    MustFix,
    /// Left alone it becomes a problem, or a procedure stopped halfway.
    ToDo,
    /// The reader cannot go on until another member acts.
    Waiting,
}

/// The step of setting up a workspace an issue belongs to, in the order the
/// steps have to be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IssueStage {
    /// The reader's key has to be in place first.
    Key,
    /// Then the members have to be approved.
    Approval,
    /// Then the stores have to be encrypted for the right members.
    Reencryption,
    /// Everything else.
    Other,
}

/// A member key, named by the handle a person reads and the kid that identifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorMemberKey {
    pub member_handle: String,
    pub kid: String,
}

/// A member file, named by the handle of the member it holds and its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorMemberFile {
    pub member_handle: String,
    pub path: String,
}

/// What a check that did not come out clean found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorFinding {
    /// Something to fix or to do.
    Issue(DoctorIssueKind),
    /// Something worth knowing about how this workspace is run.
    Note(DoctorNoteKind),
}

impl DoctorFinding {
    pub fn area(&self) -> DoctorArea {
        match self {
            Self::Issue(kind) => kind.area(),
            Self::Note(kind) => kind.area(),
        }
    }
}

/// One situation that needs fixing or doing, grouped by the area it belongs to.
///
/// The group is the area, so an issue cannot be filed under another one, and
/// each group grades its own situations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorIssueKind {
    Key(KeyIssue),
    Members(MemberIssue),
    Secrets(SecretIssue),
    Device(DeviceIssue),
    Workspace(WorkspaceIssue),
}

impl DoctorIssueKind {
    pub fn severity(&self) -> Severity {
        match self {
            Self::Key(issue) => issue.severity(),
            Self::Members(issue) => issue.severity(),
            Self::Secrets(issue) => issue.severity(),
            Self::Device(issue) => issue.severity(),
            Self::Workspace(issue) => issue.severity(),
        }
    }

    pub fn area(&self) -> DoctorArea {
        match self {
            Self::Key(_) => DoctorArea::Key,
            Self::Members(_) => DoctorArea::Members,
            Self::Secrets(_) => DoctorArea::Secrets,
            Self::Device(_) => DoctorArea::Device,
            Self::Workspace(_) => DoctorArea::Workspace,
        }
    }

    pub fn stage(&self) -> IssueStage {
        match self {
            Self::Key(_) => IssueStage::Key,
            Self::Members(issue) => issue.stage(),
            Self::Secrets(issue) => issue.stage(),
            Self::Device(_) | Self::Workspace(_) => IssueStage::Other,
        }
    }

    /// Whether the reason the issue's checks recorded is its cause, shown as
    /// the issue's detail.
    ///
    /// Most such reasons are the error that stopped a check, which says what
    /// went wrong where the title cannot. A permission finding's reason ends in
    /// the repair a warning offers instead, which the issue's actions replace,
    /// and some reasons only repeat what the title already says.
    pub(super) fn reason_is_cause(&self) -> bool {
        match self {
            Self::Key(issue) => issue.reason_is_cause(),
            Self::Members(issue) => issue.reason_is_cause(),
            Self::Secrets(issue) => issue.reason_is_cause(),
            Self::Device(issue) => issue.reason_is_cause(),
            Self::Workspace(issue) => issue.reason_is_cause(),
        }
    }
}

impl From<KeyIssue> for DoctorIssueKind {
    fn from(issue: KeyIssue) -> Self {
        Self::Key(issue)
    }
}

impl From<MemberIssue> for DoctorIssueKind {
    fn from(issue: MemberIssue) -> Self {
        Self::Members(issue)
    }
}

impl From<SecretIssue> for DoctorIssueKind {
    fn from(issue: SecretIssue) -> Self {
        Self::Secrets(issue)
    }
}

impl From<DeviceIssue> for DoctorIssueKind {
    fn from(issue: DeviceIssue) -> Self {
        Self::Device(issue)
    }
}

impl From<WorkspaceIssue> for DoctorIssueKind {
    fn from(issue: WorkspaceIssue) -> Self {
        Self::Workspace(issue)
    }
}

/// Issues with the reader's own key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyIssue {
    /// No keystore exists under the local state root.
    NoKeystore { path: String },
    /// The keystore holds no member key at all.
    EmptyKeystore { path: String },
    /// The keystore root cannot be opened, for a reason no file check explains.
    KeystoreUnusable { path: String },
    /// The keystore root holds safe entries member enumeration skips.
    UnexpectedKeystoreEntries { path: String, entries: Vec<String> },
    /// The reader could not be named from the handle or the keystore.
    OwnerUnresolvable,
    /// The owner has no key directory.
    NoMemberKey { member: String },
    /// The owner's key directory holds what kapsaro cannot vouch for.
    KeystoreMemberUninspectable { member: String },
    /// The owner has no active key.
    NoActiveKey { member: String },
    /// The owner's active key setting cannot be read, so no key is known to be active.
    ActiveKeySettingUnreadable { member: String },
    /// The active private and public key cannot be loaded as a pair.
    KeyPairUnloadable { path: String },
    /// The key in KAPSARO_PRIVATE_KEY cannot be loaded.
    EnvKeyUnloadable,
    /// The reader's key expires soon.
    ActiveKeyExpiring {
        expires_at: String,
        days_remaining: i64,
    },
    /// The reader's key has expired.
    ActiveKeyExpired { expires_at: String },
    /// The reader's key carries an expiry kapsaro cannot read as a date.
    ActiveKeyExpiryUnknown,
}

impl KeyIssue {
    pub fn severity(&self) -> Severity {
        match self {
            Self::UnexpectedKeystoreEntries { .. } | Self::ActiveKeyExpiring { .. } => {
                Severity::ToDo
            }
            Self::NoKeystore { .. }
            | Self::EmptyKeystore { .. }
            | Self::KeystoreUnusable { .. }
            | Self::OwnerUnresolvable
            | Self::NoMemberKey { .. }
            | Self::KeystoreMemberUninspectable { .. }
            | Self::NoActiveKey { .. }
            | Self::ActiveKeySettingUnreadable { .. }
            | Self::KeyPairUnloadable { .. }
            | Self::EnvKeyUnloadable
            | Self::ActiveKeyExpired { .. }
            | Self::ActiveKeyExpiryUnknown => Severity::MustFix,
        }
    }

    fn reason_is_cause(&self) -> bool {
        match self {
            Self::KeystoreUnusable { .. }
            | Self::UnexpectedKeystoreEntries { .. }
            | Self::OwnerUnresolvable
            | Self::KeystoreMemberUninspectable { .. }
            | Self::ActiveKeySettingUnreadable { .. }
            | Self::KeyPairUnloadable { .. }
            | Self::EnvKeyUnloadable
            | Self::ActiveKeyExpiryUnknown => true,
            Self::NoKeystore { .. }
            | Self::EmptyKeystore { .. }
            | Self::NoMemberKey { .. }
            | Self::NoActiveKey { .. }
            | Self::ActiveKeyExpiring { .. }
            | Self::ActiveKeyExpired { .. } => false,
        }
    }
}

/// Issues with the workspace members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberIssue {
    /// The member directories could not be listed.
    MembersUninspectable,
    /// members/active holds no member.
    NoActiveMembers { path: String },
    /// An active member file does not load, verify or match its name.
    ActiveMemberFileInvalid { member: String, path: String },
    /// An incoming member file does not load, verify or match its name.
    IncomingMemberFileInvalid { member: String, path: String },
    /// Members other than the reader are waiting in members/incoming.
    IncomingMembersPending { members: Vec<String> },
    /// The reader is waiting in members/incoming for an active member to accept them.
    AwaitingApproval { member: String },
    /// The reader has a key that neither members/active nor members/incoming holds.
    NotAMember,
    /// Two member files carry the same kid.
    DuplicateKid {
        kid: String,
        first: DoctorMemberFile,
        second: DoctorMemberFile,
    },
    /// Another member's key expires soon.
    KeyExpiring {
        member: String,
        expires_at: String,
        days_remaining: i64,
    },
    /// Another member's key has expired.
    KeyExpired { member: String, expires_at: String },
    /// Another member's key expiry cannot be determined.
    KeyExpiryUnknown { member: String },
    /// A member's GitHub binding does not match the account's SSH keys.
    GithubVerificationFailed { member: String },
    /// Active members the reader has not approved, which a read asks the
    /// reader to approve at its prompt.
    NotApproved { members: Vec<DoctorMemberKey> },
    /// Active members the reader has not approved, while the reader cannot
    /// approve at a prompt, so reads of the stores naming them fail.
    ApprovalRequired {
        members: Vec<DoctorMemberKey>,
        stores: Vec<String>,
    },
    /// The reader's approval record holds an active member's kid under
    /// another handle, so reads of the stores naming that key fail.
    ApprovalConflict {
        member: DoctorMemberKey,
        recorded: String,
    },
    /// A key the reader's keystore holds under the reader's handle cannot be
    /// read or disagrees with its file, so reads of the stores naming it fail.
    ReaderKeyUnreadable { key: DoctorMemberKey },
}

impl MemberIssue {
    pub fn severity(&self) -> Severity {
        match self {
            Self::IncomingMembersPending { .. }
            | Self::NotAMember
            | Self::KeyExpiring { .. }
            | Self::NotApproved { .. } => Severity::ToDo,
            Self::AwaitingApproval { .. } => Severity::Waiting,
            Self::MembersUninspectable
            | Self::NoActiveMembers { .. }
            | Self::ActiveMemberFileInvalid { .. }
            | Self::IncomingMemberFileInvalid { .. }
            | Self::DuplicateKid { .. }
            | Self::KeyExpired { .. }
            | Self::KeyExpiryUnknown { .. }
            | Self::GithubVerificationFailed { .. }
            | Self::ApprovalRequired { .. }
            | Self::ApprovalConflict { .. }
            | Self::ReaderKeyUnreadable { .. } => Severity::MustFix,
        }
    }

    pub fn stage(&self) -> IssueStage {
        match self {
            Self::NotAMember | Self::ReaderKeyUnreadable { .. } => IssueStage::Key,
            Self::IncomingMembersPending { .. }
            | Self::AwaitingApproval { .. }
            | Self::NotApproved { .. }
            | Self::ApprovalRequired { .. }
            | Self::ApprovalConflict { .. } => IssueStage::Approval,
            Self::MembersUninspectable
            | Self::NoActiveMembers { .. }
            | Self::ActiveMemberFileInvalid { .. }
            | Self::IncomingMemberFileInvalid { .. }
            | Self::DuplicateKid { .. }
            | Self::KeyExpiring { .. }
            | Self::KeyExpired { .. }
            | Self::KeyExpiryUnknown { .. }
            | Self::GithubVerificationFailed { .. } => IssueStage::Other,
        }
    }

    fn reason_is_cause(&self) -> bool {
        match self {
            Self::MembersUninspectable
            | Self::ActiveMemberFileInvalid { .. }
            | Self::IncomingMemberFileInvalid { .. }
            | Self::KeyExpiryUnknown { .. }
            | Self::GithubVerificationFailed { .. }
            | Self::ApprovalRequired { .. }
            | Self::ReaderKeyUnreadable { .. } => true,
            Self::NoActiveMembers { .. }
            | Self::IncomingMembersPending { .. }
            | Self::AwaitingApproval { .. }
            | Self::NotAMember
            | Self::DuplicateKid { .. }
            | Self::KeyExpiring { .. }
            | Self::KeyExpired { .. }
            | Self::NotApproved { .. }
            | Self::ApprovalConflict { .. } => false,
        }
    }
}

/// Issues with the encrypted stores, each named by its path below the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretIssue {
    /// secrets/ could not be listed.
    ArtifactsUninspectable,
    /// An entry in secrets/ could not be inspected.
    EntryUninspectable,
    /// A store cannot be read, parsed or verified, so the last trusted version
    /// has to be restored.
    StoreDamaged { store: String, path: PathBuf },
    /// A store was signed by a key that is not an active member's.
    SignerNotActive {
        store: String,
        signer: DoctorMemberKey,
    },
    /// A store's signer kid belongs to another active member.
    SignerHandleConflict {
        store: String,
        signer: String,
        active_member: String,
    },
    /// Active members besides the reader are missing from a store's recipients.
    MissingRecipients {
        store: String,
        members: Vec<DoctorMemberKey>,
    },
    /// A store still has recipients that are no longer active members.
    StaleRecipients {
        store: String,
        recipients: Vec<DoctorMemberKey>,
    },
    /// A store labels a recipient kid with another member's handle.
    RecipientHandleConflict {
        store: String,
        kid: String,
        artifact_handle: String,
        active_handle: String,
    },
    /// The reader, reading with their own key, is not a recipient of these stores.
    ReaderNotRecipient { stores: Vec<String> },
    /// The key in KAPSARO_PRIVATE_KEY is not a recipient of these stores.
    EnvKeyNotRecipient { stores: Vec<String> },
    /// A store wraps its key for a recipient with a suite that does not fit
    /// the key kind of the active member the kid names, which a read refuses.
    WrapSuiteMismatch { store: String, path: PathBuf },
    /// A store records recipients that were removed and may know its values.
    DisclosureHistory { store: String, removed: usize },
}

impl SecretIssue {
    pub fn severity(&self) -> Severity {
        match self {
            Self::MissingRecipients { .. }
            | Self::ReaderNotRecipient { .. }
            | Self::DisclosureHistory { .. } => Severity::ToDo,
            Self::ArtifactsUninspectable
            | Self::EntryUninspectable
            | Self::StoreDamaged { .. }
            | Self::SignerNotActive { .. }
            | Self::SignerHandleConflict { .. }
            | Self::StaleRecipients { .. }
            | Self::RecipientHandleConflict { .. }
            | Self::EnvKeyNotRecipient { .. }
            | Self::WrapSuiteMismatch { .. } => Severity::MustFix,
        }
    }

    pub fn stage(&self) -> IssueStage {
        match self {
            Self::MissingRecipients { .. }
            | Self::StaleRecipients { .. }
            | Self::SignerNotActive { .. }
            | Self::DisclosureHistory { .. }
            | Self::ReaderNotRecipient { .. }
            | Self::EnvKeyNotRecipient { .. } => IssueStage::Reencryption,
            Self::ArtifactsUninspectable
            | Self::EntryUninspectable
            | Self::StoreDamaged { .. }
            | Self::SignerHandleConflict { .. }
            | Self::RecipientHandleConflict { .. }
            | Self::WrapSuiteMismatch { .. } => IssueStage::Other,
        }
    }

    fn reason_is_cause(&self) -> bool {
        match self {
            Self::ArtifactsUninspectable
            | Self::EntryUninspectable
            | Self::StoreDamaged { .. }
            | Self::WrapSuiteMismatch { .. } => true,
            Self::SignerNotActive { .. }
            | Self::SignerHandleConflict { .. }
            | Self::MissingRecipients { .. }
            | Self::StaleRecipients { .. }
            | Self::RecipientHandleConflict { .. }
            | Self::ReaderNotRecipient { .. }
            | Self::EnvKeyNotRecipient { .. }
            | Self::DisclosureHistory { .. } => false,
        }
    }
}

/// Issues with the local state on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceIssue {
    /// The local state root could not be resolved or opened.
    LocalStateUnresolvable,
    /// A private key file group or other can reach, whether or not its key is
    /// the active one; the private key loader refuses it.
    PrivateKeyFileExposed { path: PathBuf },
    /// A local state entry other users can write.
    LocalStateWritable { path: PathBuf },
    /// A local state entry other users can read but not write.
    LocalStateExposed { path: PathBuf },
    /// A local state entry is owned by another user.
    ForeignOwner { path: PathBuf },
    /// A local state entry is one kapsaro cannot vouch for.
    UnsafeEntry {
        path: PathBuf,
        reason: UnsafeEntryReason,
    },
    /// A directory above the local state root is writable by other users.
    AncestorWritable { path: PathBuf },
    /// config.toml could not be loaded.
    ConfigInvalid { path: String },
    /// An interrupted write left a staged entry behind.
    WriteResidue { path: PathBuf },
    /// The local trust store exists but cannot be verified.
    TrustStoreUnverifiable {
        path: String,
        fault: TrustStoreFault,
    },
    /// KAPSARO_STRICT_KEY_CHECKING holds a value that cannot be read.
    StrictKeyCheckingInvalid,
}

impl DeviceIssue {
    pub fn severity(&self) -> Severity {
        match self {
            Self::LocalStateExposed { .. }
            | Self::AncestorWritable { .. }
            | Self::WriteResidue { .. } => Severity::ToDo,
            Self::LocalStateUnresolvable
            | Self::PrivateKeyFileExposed { .. }
            | Self::LocalStateWritable { .. }
            | Self::ForeignOwner { .. }
            | Self::UnsafeEntry { .. }
            | Self::ConfigInvalid { .. }
            | Self::TrustStoreUnverifiable { .. }
            | Self::StrictKeyCheckingInvalid => Severity::MustFix,
        }
    }

    fn reason_is_cause(&self) -> bool {
        match self {
            Self::LocalStateUnresolvable
            | Self::ConfigInvalid { .. }
            | Self::TrustStoreUnverifiable { .. } => true,
            Self::PrivateKeyFileExposed { .. }
            | Self::LocalStateWritable { .. }
            | Self::LocalStateExposed { .. }
            | Self::ForeignOwner { .. }
            | Self::UnsafeEntry { .. }
            | Self::AncestorWritable { .. }
            | Self::WriteResidue { .. }
            | Self::StrictKeyCheckingInvalid => false,
        }
    }
}

/// Why a permission walk cannot vouch for an entry it reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsafeEntryReason {
    /// The entry is of a type kapsaro never writes, such as a symlink.
    UnexpectedType,
    /// The entry was replaced while it was being inspected.
    Replaced,
    /// The entry's name cannot be decoded.
    UndecodableName,
    /// The entry's metadata cannot be read.
    Unreadable,
}

/// Why a local trust store that exists could not be verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStoreFault {
    /// The keystore holding the owner's key is gone.
    KeystoreMissing,
    /// The public key that signed the store is gone.
    SignerKeyMissing,
    /// A path on the way to the store is unsafe.
    UnsafePath,
    /// The store's signature, format or owner does not verify.
    Invalid,
}

/// Issues with the workspace layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceIssue {
    /// Two selections could not be compared to tell whether they are one directory.
    IdentityUnknown,
    /// The workspace that was asked for does not exist.
    SelectedWorkspaceMissing { path: Option<String> },
    /// The workspace could not be resolved.
    Unresolvable,
    /// members/active, members/incoming or secrets/ is missing.
    Incomplete { path: String },
    /// A global workspace entry other users can write.
    GlobalWritable { path: PathBuf },
    /// A global workspace entry other users can read but not write.
    GlobalPermissionsExposed { path: PathBuf },
    /// A global workspace entry is owned by another user.
    GlobalForeignOwner { path: PathBuf },
    /// A global workspace entry is one kapsaro cannot vouch for.
    GlobalEntryUnsafe {
        path: PathBuf,
        reason: UnsafeEntryReason,
    },
    /// The global workspace at `path` and the local state root at
    /// `local_state` lie one inside the other.
    GlobalNested {
        path: PathBuf,
        local_state: PathBuf,
        nesting: TreeNesting,
    },
}

/// Which of the global workspace and the local state root holds the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeNesting {
    /// The global workspace lies inside the local state root.
    GlobalInLocalState,
    /// The local state root lies inside the global workspace, or is its root.
    LocalStateInGlobal,
}

impl WorkspaceIssue {
    pub fn severity(&self) -> Severity {
        match self {
            Self::GlobalPermissionsExposed { .. } => Severity::ToDo,
            Self::IdentityUnknown
            | Self::SelectedWorkspaceMissing { .. }
            | Self::Unresolvable
            | Self::Incomplete { .. }
            | Self::GlobalWritable { .. }
            | Self::GlobalForeignOwner { .. }
            | Self::GlobalEntryUnsafe { .. }
            | Self::GlobalNested { .. } => Severity::MustFix,
        }
    }

    fn reason_is_cause(&self) -> bool {
        match self {
            Self::IdentityUnknown | Self::Unresolvable => true,
            Self::SelectedWorkspaceMissing { .. }
            | Self::Incomplete { .. }
            | Self::GlobalWritable { .. }
            | Self::GlobalPermissionsExposed { .. }
            | Self::GlobalForeignOwner { .. }
            | Self::GlobalEntryUnsafe { .. }
            | Self::GlobalNested { .. } => false,
        }
    }
}

/// Something worth knowing that needs no action from the reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorNoteKind {
    /// Members whose keys are not bound to a GitHub account.
    GithubUnbound { members: Vec<String> },
    /// The workspace is not inside a git checkout.
    GitlessWorkspace { path: String },
    /// A directory above the local state root belongs to a third account.
    AncestorOwner { path: String, owner: u32 },
    /// KAPSARO_STRICT_KEY_CHECKING is set to no.
    StrictKeyCheckingOff,
    /// doctor cannot prove the CI runner, ref or workflow is trusted.
    CiTrustUnproven,
}

impl DoctorNoteKind {
    pub fn area(&self) -> DoctorArea {
        match self {
            Self::GithubUnbound { .. } => DoctorArea::Members,
            Self::GitlessWorkspace { .. } => DoctorArea::Workspace,
            Self::AncestorOwner { .. } | Self::StrictKeyCheckingOff | Self::CiTrustUnproven => {
                DoctorArea::Device
            }
        }
    }
}
