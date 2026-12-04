// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Error and diagnostic code strings shared by the library and the CLI.
//! Each code is defined once here; callers use the constant, never the literal.

// Recovery codes. Each names what would let the operator get past a failure,
// and each is independent of what the failure was: a path that cannot be
// trusted is repaired the same way whether reading it parsed badly or never
// got that far. They travel on `Error::recovery`, never as a rule.

/// A KV entry the store does not hold. Carried as a code so a caller can tell
/// this apart from any other refusal without reading the message text.
pub const KV_KEY_NOT_FOUND_RECOVERY: &str = "E_KV_KEY_NOT_FOUND";

pub const LOCAL_KEYSTORE_MISSING_RECOVERY: &str = "E_LOCAL_KEYSTORE_MISSING";

pub const LOCAL_STATE_PATH_UNSAFE_RECOVERY: &str = "E_LOCAL_STATE_PATH_UNSAFE";

/// A stored private key that group or other can reach, refused rather than
/// read. Kept apart from the permission warning and from the unsafe path: the
/// warning says an entry should be repaired and lets the command finish, and an
/// unsafe path is about what stands where local state belongs. This one is the
/// single case where local state permissions stop a read, and the repair for it
/// is one `chmod`.
pub const LOCAL_STATE_PRIVATE_KEY_EXPOSED_RECOVERY: &str = "E_LOCAL_STATE_PRIVATE_KEY_EXPOSED";

pub const MEMBER_HANDLE_REQUIRED_RECOVERY: &str = "E_MEMBER_HANDLE_REQUIRED";

/// A key that still signs the local trust store and cannot be replaced as its
/// signer, so removing it would leave the stored approvals unverifiable.
pub const TRUST_SIGNER_KEY_IN_USE_RECOVERY: &str = "E_TRUST_SIGNER_KEY_IN_USE";

pub const TRUST_SIGNER_KEY_MISSING_RECOVERY: &str = "E_TRUST_SIGNER_KEY_MISSING";

pub const TRUST_STORE_RESET_REQUIRED_RECOVERY: &str = "E_TRUST_STORE_RESET_REQUIRED";

// Rule codes carried on verification errors and on errors that name the rule
// they broke.

pub const ACTIVE_MEMBER_NOT_RECIPIENT_RULE: &str = "E_ACTIVE_MEMBER_NOT_RECIPIENT";

pub const ARTIFACT_RECIPIENT_KEY_MISMATCH_RULE: &str = "E_ARTIFACT_RECIPIENT_KEY_MISMATCH";

pub const ARTIFACT_RECIPIENT_NOT_ACTIVE_RULE: &str = "E_ARTIFACT_RECIPIENT_NOT_ACTIVE";

pub const CONFIG_VALUE_INVALID_RULE: &str = "E_CONFIG_VALUE_INVALID";

pub const DUPLICATE_KEY_RULE: &str = "E_DUPLICATE_KEY";

pub const DUPLICATE_RECIPIENT_HANDLE_RULE: &str = "E_DUPLICATE_RECIPIENT_HANDLE";

pub const KEY_EXPIRED_RULE: &str = "E_KEY_EXPIRED";

pub const KEY_POSSESSION_MAC_INVALID_RULE: &str = "E_KEY_POSSESSION_MAC_INVALID";

/// Carried in a serde error message, which cannot hold our own error type.
pub const KID_INVALID_RULE: &str = "E_KID_INVALID";

/// Carried in a serde error message, which cannot hold our own error type.
pub const MEMBER_HANDLE_INVALID_RULE: &str = "E_MEMBER_HANDLE_INVALID";

/// Raised only by the GitHub online verification.
pub const ONLINE_API_ERROR_RULE: &str = "E_ONLINE_API_ERROR";

/// Raised only by the GitHub online verification.
pub const ONLINE_KEY_MISMATCH_RULE: &str = "E_ONLINE_KEY_MISMATCH";

/// Raised only by the GitHub online verification.
pub const ONLINE_USER_NOT_FOUND_RULE: &str = "E_ONLINE_USER_NOT_FOUND";

pub const ONLINE_VERIFICATION_EVIDENCE_MISMATCH_RULE: &str =
    "E_ONLINE_VERIFICATION_EVIDENCE_MISMATCH";

pub const ONLINE_VERIFICATION_FAILED_RULE: &str = "E_ONLINE_VERIFICATION_FAILED";

pub const ONLINE_VERIFICATION_IDENTITY_MISMATCH_RULE: &str =
    "E_ONLINE_VERIFICATION_IDENTITY_MISMATCH";

pub const PRIVATE_KEY_MISMATCH_RULE: &str = "E_PRIVATE_KEY_MISMATCH";

pub const RECIPIENT_SET_CHANGED_RULE: &str = "E_RECIPIENT_SET_CHANGED";

pub const RECIPIENT_SET_DUPLICATE_KID_RULE: &str = "E_RECIPIENT_SET_DUPLICATE_KID";

pub const RECIPIENT_SET_DUPLICATE_SID_RULE: &str = "E_RECIPIENT_SET_DUPLICATE_SID";

pub const RECIPIENT_SET_HANDLE_MISMATCH_RULE: &str = "E_RECIPIENT_SET_HANDLE_MISMATCH";

pub const RECIPIENT_SET_HASH_MISMATCH_RULE: &str = "E_RECIPIENT_SET_HASH_MISMATCH";

pub const RECIPIENT_SET_INVALID_SID_RULE: &str = "E_RECIPIENT_SET_INVALID_SID";

pub const RECIPIENT_SET_KIDS_NOT_CANONICAL_RULE: &str = "E_RECIPIENT_SET_KIDS_NOT_CANONICAL";

pub const RECIPIENT_TRUST_MISSING_RULE: &str = "E_RECIPIENT_TRUST_MISSING";

pub const REWRAP_SELF_PROMOTION_MISMATCH_RULE: &str = "E_REWRAP_SELF_PROMOTION_MISMATCH";

pub const SCHEMA_INVALID_RULE: &str = "E_SCHEMA_INVALID";

pub const SIGNER_PUB_MISSING_RULE: &str = "E_SIGNER_PUB_MISSING";

/// Rule code of a signature whose algorithm differs from the kind of its signing key.
pub const SIG_ALG_MISMATCH_RULE: &str = "E_SIG_ALG_MISMATCH";

pub const SIG_LINE_MISSING_RULE: &str = "E_SIG_LINE_MISSING";

pub const TRUST_ACTIVE_MEMBER_MISMATCH_RULE: &str = "E_TRUST_ACTIVE_MEMBER_MISMATCH";

pub const TRUST_APPROVAL_EVIDENCE_MISMATCH_RULE: &str = "E_TRUST_APPROVAL_EVIDENCE_MISMATCH";

pub const TRUST_DUPLICATE_KID_RULE: &str = "E_TRUST_DUPLICATE_KID";

pub const TRUST_FORMAT_MISMATCH_RULE: &str = "E_TRUST_FORMAT_MISMATCH";

pub const TRUST_KID_INTEGRITY_ANOMALY_RULE: &str = "E_TRUST_KID_INTEGRITY_ANOMALY";

pub const TRUST_KID_MISMATCH_RULE: &str = "E_TRUST_KID_MISMATCH";

pub const TRUST_NON_MEMBER_RULE: &str = "E_TRUST_NON_MEMBER";

pub const TRUST_ONLINE_VERIFY_REQUIRED_RULE: &str = "E_TRUST_ONLINE_VERIFY_REQUIRED";

pub const TRUST_OWNER_MISMATCH_RULE: &str = "E_TRUST_OWNER_MISMATCH";

pub const TRUST_RECIPIENT_UNKNOWN_RULE: &str = "E_TRUST_RECIPIENT_UNKNOWN";

pub const TRUST_REJECTED_RULE: &str = "E_TRUST_REJECTED";

pub const TRUST_STORE_FILENAME_MISMATCH_RULE: &str = "E_TRUST_STORE_FILENAME_MISMATCH";

pub const TRUST_TARGET_CHANGED_RULE: &str = "E_TRUST_TARGET_CHANGED";

pub const TRUST_TIMESTAMP_INVALID_RULE: &str = "E_TRUST_TIMESTAMP_INVALID";

pub const TRUST_TIMESTAMP_NOT_UTC_RULE: &str = "E_TRUST_TIMESTAMP_NOT_UTC";

pub const TRUST_UNKNOWN_SIGNER_RULE: &str = "E_TRUST_UNKNOWN_SIGNER";

/// Rule code of a wrap whose suite differs from the KEM key it addresses.
pub const WRAP_ALG_MISMATCH_RULE: &str = "E_WRAP_ALG_MISMATCH";

pub const WRAP_LINE_MISSING_RULE: &str = "E_WRAP_LINE_MISSING";

pub const WRAP_LINE_POSITION_RULE: &str = "E_WRAP_LINE_POSITION";

// Diagnostic codes. Reported on a check the diagnostic command emits, never on
// an `Error`.

pub const GLOBAL_WORKSPACE_PERMISSIONS_RULE: &str = "W_GLOBAL_WORKSPACE_PERMISSIONS";

/// An ancestor of local state owned by neither the operator nor the machine
/// administrator. Reported by the diagnostic command only.
pub const LOCAL_STATE_ANCESTOR_OWNER_RULE: &str = "W_LOCAL_STATE_ANCESTOR_OWNER";

pub const LOCAL_STATE_PERMISSIONS_RULE: &str = "W_LOCAL_STATE_PERMISSIONS";

/// An entry an interrupted write staged and never published. Reported by the
/// diagnostic command while normal readers ignore internal staging names.
pub const LOCAL_STATE_WRITE_RESIDUE_RULE: &str = "W_LOCAL_STATE_WRITE_RESIDUE";
