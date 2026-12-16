// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! What a doctor issue tells the reader to do, as argv and values rather than text.
//! Every command passes one check that refuses names a terminal would act on or hide.

use std::path::{Path, PathBuf};

use super::DoctorSelection;
pub use crate::support::display::is_undisplayable;

/// One thing the reader is shown to do about an issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoctorAction {
    /// A command the reader runs, which resolves the issue.
    Run { argv: Vec<String> },
    /// A command another member is asked to run, which resolves the issue.
    Ask { member: String, argv: Vec<String> },
    /// A value the reader compares out of band before acting.
    Verify { value: DoctorFingerprint },
    /// A value the reader hands to another member.
    Share { value: DoctorFingerprint },
    /// A command that helps find the fix without being the fix.
    Find { argv: Vec<String> },
}

/// A member's SSH fingerprint, taken from the key that attested their keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorFingerprint {
    pub member_handle: String,
    pub fingerprint: String,
}

/// Why a command an issue would carry was left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionWithheld {
    /// A name it would carry holds a control or format character, which a
    /// terminal acts on or hides instead of showing.
    UndisplayableCharacters,
    /// A path it would carry is not valid UTF-8.
    UndecodableName,
}

/// An argv ready to show, or why it cannot be shown.
pub(super) type Argv = std::result::Result<Vec<String>, ActionWithheld>;

/// Check every word of a command before it is offered.
///
/// Names in a command come from whoever can write the workspace or the local
/// state. A control character in one would let a copied command do something
/// other than what the reader saw, and a bidirectional control or zero-width
/// character would show the reader a different command than the one copied,
/// so such a command is not offered at all.
pub(super) fn build_argv(words: Vec<String>) -> Argv {
    if words.iter().any(|word| word.chars().any(is_undisplayable)) {
        return Err(ActionWithheld::UndisplayableCharacters);
    }
    Ok(words)
}

/// Spell a path as a command word, relative to `current_dir` when it lies
/// below it.
///
/// The caller names the working directory it started in, so the commands a
/// report offers and any it prints beside them shorten paths alike. A path
/// that is that directory itself is spelled in full rather than as nothing.
pub fn format_command_path(
    path: &Path,
    current_dir: Option<&Path>,
) -> std::result::Result<String, ActionWithheld> {
    let relative = current_dir
        .and_then(|cwd| path.strip_prefix(cwd).ok())
        .filter(|relative| !relative.as_os_str().is_empty());
    (relative.unwrap_or(path).to_str())
        .map(ToString::to_string)
        .ok_or(ActionWithheld::UndecodableName)
}

/// The options the offered kapsaro commands repeat from the caller's selection.
pub(crate) struct CommandOptions {
    /// --home and -m, which every kapsaro command the report offers takes.
    local: Argv,
    /// -w, which only commands that work on a workspace take.
    workspace: Argv,
    /// The working directory the caller started in, which paths are spelled against.
    current_dir: Option<PathBuf>,
}

impl CommandOptions {
    pub(super) fn derive(selection: &DoctorSelection, current_dir: Option<&Path>) -> Self {
        let home = derive_path_option("--home", selection.home.as_deref(), current_dir);
        let member =
            (selection.member_handle.iter()).flat_map(|member| ["-m".to_string(), member.clone()]);
        let workspace = selection.workspace.as_deref();
        Self {
            local: home.map(|home| home.into_iter().chain(member).collect()),
            workspace: derive_path_option("-w", workspace, current_dir),
            current_dir: current_dir.map(Path::to_path_buf),
        }
    }

    /// A command whose last word is a path.
    pub(super) fn build_path_command(&self, words: &[&str], path: &Path) -> Argv {
        let mut argv: Vec<String> = words.iter().map(ToString::to_string).collect();
        argv.push(format_command_path(path, self.current_dir.as_deref())?);
        build_argv(argv)
    }

    /// Options for a command about the reader's local key alone.
    pub(super) fn for_local_state(&self) -> Argv {
        self.local.clone()
    }

    /// Options for a command about the workspace the caller selected, if any.
    pub(super) fn for_selected_workspace(&self) -> Argv {
        Ok([self.local.clone()?, self.workspace.clone()?].concat())
    }

    /// Options for a command about one diagnosed workspace. The global
    /// workspace is named by its flag, which no command takes with -w.
    pub(super) fn for_workspace(&self, global: bool) -> Argv {
        if global {
            return Ok([self.local.clone()?, vec!["--global".to_string()]].concat());
        }
        self.for_selected_workspace()
    }
}

/// A flag and the path it names, or nothing when no path was given.
fn derive_path_option(flag: &str, path: Option<&Path>, current_dir: Option<&Path>) -> Argv {
    match path {
        Some(path) => Ok(vec![
            flag.to_string(),
            format_command_path(path, current_dir)?,
        ]),
        None => Ok(Vec::new()),
    }
}

/// The actions one issue offers, and whether a command had to be left out.
#[derive(Debug, Default)]
pub(super) struct ActionList {
    pub(super) actions: Vec<DoctorAction>,
    pub(super) withheld: Option<ActionWithheld>,
}

impl ActionList {
    pub(super) fn run(&mut self, argv: Argv) {
        self.push(argv.map(|argv| DoctorAction::Run { argv }));
    }

    pub(super) fn ask(&mut self, member: &str, argv: Argv) {
        let member = member.to_string();
        self.push(argv.map(|argv| DoctorAction::Ask { member, argv }));
    }

    pub(super) fn find(&mut self, argv: Argv) {
        self.push(argv.map(|argv| DoctorAction::Find { argv }));
    }

    pub(super) fn verify(&mut self, value: DoctorFingerprint) {
        self.push(Ok(DoctorAction::Verify { value }));
    }

    pub(super) fn share(&mut self, value: DoctorFingerprint) {
        self.push(Ok(DoctorAction::Share { value }));
    }

    fn push(&mut self, action: std::result::Result<DoctorAction, ActionWithheld>) {
        match action {
            Ok(action) if !self.actions.contains(&action) => self.actions.push(action),
            Ok(_) => {}
            Err(reason) => self.withheld = Some(reason),
        }
    }
}
