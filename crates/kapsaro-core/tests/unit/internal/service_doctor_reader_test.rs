// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Tests whom the doctor report names when the reader has to ask another
//! member to re-encrypt.

use super::{MemberRoster, ReaderRole, RosterMember, WorkspaceView};
use crate::service::doctor::artifacts::StoreFacts;
use crate::service::doctor::finding::DoctorMemberKey;

const READER: &str = "alice";

fn member_key(handle: &str, kid: &str) -> DoctorMemberKey {
    DoctorMemberKey {
        member_handle: handle.to_string(),
        kid: kid.to_string(),
    }
}

fn roster_member(handle: &str) -> RosterMember {
    RosterMember {
        key: member_key(handle, &kid_of(handle)),
        fingerprint: None,
    }
}

fn kid_of(handle: &str) -> String {
    format!("{}KID", handle.to_uppercase())
}

/// A store `signer` signed last, encrypted for `recipients`.
fn store(signer: DoctorMemberKey, recipients: &[&str]) -> StoreFacts {
    StoreFacts {
        name: "default.kvenc".to_string(),
        signer,
        recipient_kids: recipients.iter().map(|handle| kid_of(handle)).collect(),
        env_key_readable: false,
    }
}

fn view(active: &[&str], stores: Vec<StoreFacts>) -> WorkspaceView {
    WorkspaceView {
        target: 0,
        role: ReaderRole::Active,
        roster: MemberRoster {
            active: active.iter().map(|handle| roster_member(handle)).collect(),
            incoming: Vec::new(),
        },
        discovered: stores.len(),
        stores,
        global: false,
    }
}

/// The member asked is named as members/active names them; the handle a
/// signature records is the signer's own claim.
#[test]
fn test_rewrap_member_is_named_by_the_roster_not_by_the_signature() {
    let forged = member_key("mallory", &kid_of("bob"));
    let workspace = view(&[READER, "bob"], vec![store(forged, &["bob"])]);

    let member = workspace.select_rewrap_member(Some(READER), workspace.stores.first());

    assert_eq!(member.as_deref(), Some("bob"));
}
