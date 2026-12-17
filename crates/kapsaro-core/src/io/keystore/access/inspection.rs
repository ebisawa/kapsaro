// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Enumeration of the keystore namespace.
//! Lists members and keys, skipping entries that are neither.

use super::{
    ensure_keystore_entry_safe, list_keystore_child_directories, KeystoreAccess, KeystoreLevel,
};
use crate::model::identity::{Kid, MemberHandle};
use crate::support::fs::relative::{list_child_entries_at, ChildType, DirectoryFd};
use crate::Result;

#[cfg(test)]
#[path = "../../../../tests/unit/internal/io_keystore_access_inspection_test.rs"]
mod io_keystore_access_inspection_test;

impl KeystoreAccess {
    pub(crate) fn list_members(&self) -> Result<Vec<MemberHandle>> {
        Ok(
            list_keystore_child_directories(&self.root, KeystoreLevel::Root)?
                .into_iter()
                .filter_map(|name| parse_stored_member_handle(&name))
                .collect(),
        )
    }

    /// Entries in the keystore root that member enumeration ignores.
    ///
    /// Safety is settled by the same check the reading paths use, so an entry
    /// this refuses cannot be listed here as merely ignored. What remains is
    /// the judgment this function owns: which safe entry is passed over.
    pub(crate) fn list_ignored_root_entries(&self) -> Result<Vec<String>> {
        let mut ignored = Vec::new();
        for (name, child_type) in list_child_entries_at(&self.root)? {
            ensure_keystore_entry_safe(&self.root, KeystoreLevel::Root, &name, child_type)?;
            if is_ignored_root_entry(&name, child_type) {
                ignored.push(name);
            }
        }
        Ok(ignored)
    }

    pub(crate) fn list_kids(&self, member: &MemberHandle) -> Result<Vec<Kid>> {
        let Some(member_dir) = self.open_member(member)? else {
            return Ok(Vec::new());
        };
        list_kids_in_verified_namespace(&member_dir)
    }
}

fn parse_stored_member_handle(name: &str) -> Option<MemberHandle> {
    MemberHandle::try_from(name).ok()
}

/// Whether member enumeration passes a safe entry over.
///
/// Dot-prefixed names are omitted as OS and tool metadata. A regular file, and
/// a directory whose name no member could carry, are listed so an operator
/// running diagnostics can see the name that will never be read as a member.
/// A symlink is left out even where the reading paths pass it over: the local
/// state file check reports every symlink in local state, so it is not named
/// here a second time.
fn is_ignored_root_entry(name: &str, child_type: ChildType) -> bool {
    if name.starts_with('.') {
        return false;
    }
    match child_type {
        ChildType::Directory => parse_stored_member_handle(name).is_none(),
        ChildType::RegularFile => true,
        ChildType::Symlink | ChildType::Other => false,
    }
}

pub(super) fn list_kids_in_verified_namespace<D>(member_dir: &D) -> Result<Vec<Kid>>
where
    D: DirectoryFd,
{
    Ok(
        list_keystore_child_directories(member_dir, KeystoreLevel::Member)?
            .into_iter()
            .filter_map(|name| Kid::from_canonical(name).ok())
            .collect(),
    )
}
