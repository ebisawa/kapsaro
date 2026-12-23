// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! CLI-owned environment and configuration resolution.
//! Produces explicit paths and policy values before invoking the public API.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::cli::common::output::text::layout::escape_field;
use crate::cli::common::presentation::{format_path_for_text, format_path_relative_to_cwd};
use crate::cli::options::{CommonOptions, ToCommonOptions};
use kapsaro_core::api::config::LocalStateSession;
use kapsaro_core::api::doctor::{DoctorWorkspaceResolution, DoctorWorkspaceSource};
use kapsaro_core::api::error_codes::CONFIG_VALUE_INVALID_RULE;
use kapsaro_core::api::key::{validate_github_login, MemberHandle};
use kapsaro_core::api::ssh::{resolve_ssh_agent_socket, SshSigningInputs, SshSigningMethod};
use kapsaro_core::api::trust::{StrictKeyChecking, StrictKeyCheckingResolution};
use kapsaro_core::api::workspace::select_workspace_creation_path;
use kapsaro_core::api::workspace::{
    detect_workspace_candidate_path, detect_workspace_path, detect_workspace_path_excluding,
    WorkspaceAccess, WorkspaceCreationTarget, WorkspaceKind,
};
use kapsaro_core::{Error, ErrorKind, Result};
use tracing::debug;

const ENV_HOME: &str = "KAPSARO_HOME";
const ENV_WORKSPACE: &str = "KAPSARO_WORKSPACE";
const ENV_ALLOW_EXPIRED_KEY: &str = "KAPSARO_ALLOW_EXPIRED_KEY";
const ENV_ALLOW_NON_MEMBER: &str = "KAPSARO_ALLOW_NON_MEMBER";
const ENV_MEMBER_HANDLE: &str = "KAPSARO_MEMBER_HANDLE";
const ENV_STRICT_KEY_CHECKING: &str = "KAPSARO_STRICT_KEY_CHECKING";
const ENV_GITHUB_USER: &str = "KAPSARO_GITHUB_USER";
const ENV_SSH_IDENTITY: &str = "KAPSARO_SSH_IDENTITY";
const ENV_SSH_SIGNING_METHOD: &str = "KAPSARO_SSH_SIGNING_METHOD";

/// Which input chooses the local state root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalStateSource {
    /// --home
    Cli,
    /// KAPSARO_HOME
    Environment,
    /// Below the home directory.
    Default,
}

/// Inputs selected once by the CLI for one command invocation.
pub(crate) struct CliContext {
    common: CommonOptions,
    base_dir: OnceCell<Option<PathBuf>>,
    local_state: OnceCell<Option<LocalStateSession>>,
    current_dir: std::result::Result<PathBuf, String>,
    home: std::result::Result<Option<PathBuf>, String>,
    workspace_environment: std::result::Result<Option<PathBuf>, String>,
    workspace: OnceCell<WorkspaceAccess>,
    creation_target: OnceCell<WorkspaceCreationTarget>,
    global_target: OnceCell<Option<WorkspaceCreationTarget>>,
    agent_socket: OnceCell<Option<PathBuf>>,
}

impl CliContext {
    pub(crate) fn resolve(common: &impl ToCommonOptions) -> Result<Self> {
        let context = Self::resolve_doctor(common);
        if context.common.global {
            context.global_workspace_path()?;
        }
        Ok(context)
    }

    pub(crate) fn resolve_doctor(common: &impl ToCommonOptions) -> Self {
        Self {
            common: common.to_common_options(),
            base_dir: OnceCell::new(),
            local_state: OnceCell::new(),
            current_dir: std::env::current_dir().map_err(|error| error.to_string()),
            home: optional_env_path("HOME").map_err(|error| error.to_string()),
            workspace_environment: optional_env_path(ENV_WORKSPACE)
                .map_err(|error| error.to_string()),
            workspace: OnceCell::new(),
            creation_target: OnceCell::new(),
            global_target: OnceCell::new(),
            agent_socket: OnceCell::new(),
        }
    }

    pub(crate) fn base_dir(&self) -> Result<&Path> {
        self.optional_base_dir()?.ok_or_else(home_required_error)
    }

    pub(crate) fn local_state(&self) -> Result<&LocalStateSession> {
        self.optional_local_state()?.ok_or_else(home_required_error)
    }

    pub(crate) fn optional_local_state(&self) -> Result<Option<&LocalStateSession>> {
        if self.local_state.get().is_none() {
            let local_state = self
                .optional_base_dir()?
                .map(|base_dir| LocalStateSession::open(base_dir.to_path_buf()))
                .transpose()?;
            if let Some(local_state) = &local_state {
                debug!(
                    "[CTX] paths: base_dir={}, keystore_root={}",
                    format_path_relative_to_cwd(local_state.base_dir()),
                    format_path_relative_to_cwd(&local_state.base_dir().join("keys"))
                );
            }
            let _ = self.local_state.set(local_state);
        }
        Ok(self
            .local_state
            .get()
            .expect("local state is fixed after successful resolution")
            .as_ref())
    }

    pub(crate) fn into_optional_local_state(self) -> Result<Option<LocalStateSession>> {
        if self.local_state.get().is_none() {
            let _ = self.optional_local_state()?;
        }
        Ok(self
            .local_state
            .into_inner()
            .expect("local state is fixed after successful resolution"))
    }

    pub(crate) fn workspace_access(&self) -> Result<&WorkspaceAccess> {
        if self.workspace.get().is_none() {
            let path = match self.selected_workspace_path()? {
                Some(path) => self.absolute_path(&path)?,
                None => self.detect_regular_workspace()?,
            };
            let target = self.open_workspace_target(&path)?;
            let access = target.existing_access().cloned().ok_or_else(|| {
                if target.kind() == WorkspaceKind::Global {
                    Error::build_not_found_error(format!(
                        "Global workspace {} is not initialized. Run kapsaro init --global.",
                        escape_field(&path.display().to_string())
                    ))
                } else {
                    Error::build_config_error(format!(
                        "Invalid workspace path '{}': directory does not exist. Select an existing workspace or run kapsaro init.",
                        format_path_for_text(&path)
                    ))
                }
            })?;
            access.validate()?;
            let _ = self.workspace.set(access);
        }
        Ok(self.workspace.get().expect("workspace selection is fixed"))
    }

    fn detect_regular_workspace(&self) -> Result<PathBuf> {
        let result = match self.optional_global_target()? {
            Some(global) => detect_workspace_path_excluding(self.current_dir()?, global),
            None => detect_workspace_path(self.current_dir()?),
        };
        result.map_err(|error| {
            if error.kind() == ErrorKind::NotFound {
                workspace_required_error()
            } else {
                error
            }
        })
    }

    pub(crate) fn registration_workspace_target(&self) -> Result<&WorkspaceCreationTarget> {
        if self.creation_target.get().is_none() {
            let explicit = self.selected_workspace_path()?;
            let path = match &explicit {
                Some(path) => self.absolute_path(path)?,
                None => select_workspace_creation_path(self.current_dir()?)?,
            };
            let target = self.open_workspace_target(&path)?;
            if explicit.is_none() && target.kind() == WorkspaceKind::Global {
                return Err(Error::build_invalid_argument_error(
                    "Select the global workspace explicitly with --global or --workspace <path>.",
                ));
            }
            let _ = self.creation_target.set(target);
        }
        Ok(self
            .creation_target
            .get()
            .expect("workspace creation target is fixed"))
    }

    pub(crate) fn doctor_workspace_resolutions(&self) -> Vec<DoctorWorkspaceResolution> {
        let regular = self
            .try_doctor_workspace_resolution()
            .unwrap_or_else(|error| DoctorWorkspaceResolution::Failure {
                error,
                source: DoctorWorkspaceSource::AutoDetect,
                kind: WorkspaceKind::Regular,
            });
        let global = self
            .global_workspace_path()
            .and_then(|path| self.doctor_selection(&path, DoctorWorkspaceSource::Global))
            .unwrap_or_else(|error| DoctorWorkspaceResolution::Failure {
                error,
                source: DoctorWorkspaceSource::Global,
                kind: WorkspaceKind::Global,
            });
        vec![regular, global]
    }

    fn try_doctor_workspace_resolution(&self) -> Result<DoctorWorkspaceResolution> {
        if let Some(path) = &self.common.workspace {
            return self.doctor_selection(path, DoctorWorkspaceSource::Cli);
        }
        match self.workspace_environment.as_ref() {
            Ok(Some(path)) => {
                return self.doctor_selection(path, DoctorWorkspaceSource::Environment)
            }
            Ok(None) => {}
            Err(error) => {
                return Ok(DoctorWorkspaceResolution::Failure {
                    error: Error::build_config_error(error),
                    source: DoctorWorkspaceSource::Environment,
                    kind: WorkspaceKind::Regular,
                })
            }
        }
        match self.configured_workspace_path() {
            Ok(Some(path)) => return self.doctor_selection(&path, DoctorWorkspaceSource::Config),
            Ok(None) => {}
            Err(error) => {
                return Ok(DoctorWorkspaceResolution::Failure {
                    error,
                    source: DoctorWorkspaceSource::Config,
                    kind: WorkspaceKind::Regular,
                })
            }
        }
        let detected = detect_workspace_candidate_path(
            self.current_dir()?,
            self.optional_global_target().ok().flatten(),
        );
        match detected {
            Ok(path) => self.doctor_selection(&path, DoctorWorkspaceSource::AutoDetect),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                Ok(DoctorWorkspaceResolution::Missing {
                    path: None,
                    source: DoctorWorkspaceSource::AutoDetect,
                    kind: WorkspaceKind::Regular,
                })
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn allow_expired_key(&self, cli_value: bool) -> Result<bool> {
        self.resolve_yes_no(cli_value, ENV_ALLOW_EXPIRED_KEY, "allow_expired_key")
    }

    pub(crate) fn allow_non_member(&self, cli_value: bool) -> Result<bool> {
        self.resolve_yes_no(cli_value, ENV_ALLOW_NON_MEMBER, "allow_non_member")
    }

    /// Read strict key checking together with where the value came from.
    ///
    /// The source travels with the value because a caller that refuses a
    /// disabled mode has to say whether the environment turned it off or the
    /// default left it on.
    pub(crate) fn strict_key_checking(&self) -> Result<StrictKeyCheckingResolution> {
        let Some(value) = optional_env(ENV_STRICT_KEY_CHECKING)? else {
            return Ok(StrictKeyCheckingResolution::strict());
        };
        let mode = if parse_yes_no(ENV_STRICT_KEY_CHECKING, &value)? {
            StrictKeyChecking::Yes
        } else {
            StrictKeyChecking::No
        };
        Ok(StrictKeyCheckingResolution::explicit(mode))
    }

    pub(crate) fn member_handle(&self, explicit: Option<String>) -> Result<Option<String>> {
        if let Some(member_handle) = self.configured_member_handle(explicit)? {
            return Ok(Some(member_handle));
        }
        let Some(local_state) = self.optional_local_state()? else {
            return Ok(None);
        };
        let Some(keys) = local_state.open_optional_key_store()? else {
            return Ok(None);
        };
        let members = keys.list_members()?;
        Ok((members.len() == 1).then(|| members[0].as_str().to_string()))
    }

    /// Resolve the member handle from the CLI option, the environment, and the
    /// global configuration, without the single-member keystore fallback.
    ///
    /// The doctor command needs the configured value alone, because its own
    /// fallback has to read the keystore directory it already opened safely.
    pub(crate) fn configured_member_handle(
        &self,
        explicit: Option<String>,
    ) -> Result<Option<String>> {
        if let Some(member_handle) = self.resolve_member_handle_override(explicit)? {
            return Ok(Some(member_handle));
        }
        let Some(local_state) = self.optional_local_state()? else {
            return Ok(None);
        };
        local_state
            .load_config()?
            .get("member_handle")
            .cloned()
            .map(MemberHandle::try_from)
            .transpose()
            .map(|handle| handle.map(MemberHandle::into_string))
    }

    fn resolve_member_handle_override(&self, explicit: Option<String>) -> Result<Option<String>> {
        match explicit {
            Some(value) => Some(value),
            None => optional_env(ENV_MEMBER_HANDLE)?,
        }
        .map(MemberHandle::try_from)
        .transpose()
        .map(|handle| handle.map(MemberHandle::into_string))
    }

    pub(crate) fn github_user(&self, explicit: Option<String>) -> Result<Option<String>> {
        let selected = match explicit {
            Some(value) => Some(value),
            None => match optional_env(ENV_GITHUB_USER)? {
                Some(value) => Some(value),
                None => self
                    .optional_local_state()?
                    .map(LocalStateSession::load_config)
                    .transpose()?
                    .and_then(|config| config.get("github_user").cloned()),
            },
        };
        if let Some(login) = selected.as_deref() {
            validate_github_login(login)?;
        }
        Ok(selected)
    }

    pub(crate) fn ssh_signing_inputs(&self) -> Result<SshSigningInputs> {
        let (method, identity, agent_socket) = self.resolve_ssh_method_inputs()?;
        let config = self
            .optional_local_state()?
            .map(LocalStateSession::load_config)
            .transpose()?;
        let ssh_keygen = config
            .and_then(|values| values.get("ssh_keygen_command"))
            .cloned()
            .unwrap_or_else(|| "ssh-keygen".to_string());
        let ssh_add = config
            .and_then(|values| values.get("ssh_add_command"))
            .cloned()
            .unwrap_or_else(|| "ssh-add".to_string());
        Ok(SshSigningInputs::new(
            method,
            identity,
            agent_socket,
            ssh_keygen,
            ssh_add,
        ))
    }

    fn resolve_ssh_method_inputs(
        &self,
    ) -> Result<(SshSigningMethod, Option<PathBuf>, Option<PathBuf>)> {
        let Some(method) = self.select_ssh_signing_method()? else {
            let agent_socket = self.ssh_agent_socket()?.cloned();
            let method = if agent_socket.is_some() {
                SshSigningMethod::SshAgent
            } else {
                SshSigningMethod::SshKeygen
            };
            let identity = self.ssh_identity(method)?;
            return Ok((method, identity, agent_socket));
        };
        let identity = self.ssh_identity(method)?;
        let agent_socket = if method == SshSigningMethod::SshAgent
            || identity.as_deref().is_some_and(is_ssh_public_identity)
        {
            self.ssh_agent_socket()?.cloned()
        } else {
            None
        };
        Ok((method, identity, agent_socket))
    }

    fn resolve_yes_no(&self, cli_value: bool, env_key: &str, config_key: &str) -> Result<bool> {
        if cli_value {
            return Ok(true);
        }
        let value = match optional_env(env_key)? {
            Some(value) => value,
            None => self
                .optional_local_state()?
                .map(LocalStateSession::load_config)
                .transpose()?
                .and_then(|config| config.get(config_key).cloned())
                .unwrap_or_else(|| "no".to_string()),
        };
        parse_yes_no(config_key, &value)
    }

    fn selected_workspace_path(&self) -> Result<Option<PathBuf>> {
        if self.common.global {
            return self.global_workspace_path().map(Some);
        }
        if let Some(path) = &self.common.workspace {
            return Ok(Some(path.clone()));
        }
        if let Some(path) = self
            .workspace_environment
            .as_ref()
            .map_err(Error::build_config_error)?
        {
            return Ok(Some(path.clone()));
        }
        self.configured_workspace_path()
    }

    fn select_ssh_signing_method(&self) -> Result<Option<SshSigningMethod>> {
        if let Some(method) = self.common.ssh_signing_method() {
            return Ok(Some(method));
        }
        let configured = match optional_env(ENV_SSH_SIGNING_METHOD)? {
            Some(value) => value,
            None => self
                .optional_local_state()?
                .map(LocalStateSession::load_config)
                .transpose()?
                .and_then(|config| config.get("ssh_signing_method").cloned())
                .unwrap_or_else(|| "auto".to_string()),
        };
        match configured.as_str() {
            "ssh-agent" => Ok(Some(SshSigningMethod::SshAgent)),
            "ssh-keygen" => Ok(Some(SshSigningMethod::SshKeygen)),
            "auto" => Ok(None),
            _ => Err(Error::build_invalid_argument_error(format!(
                "Invalid signing method '{configured}'. Expected 'auto', 'ssh-agent', or 'ssh-keygen'"
            ))),
        }
    }

    fn expand_tilde(&self, path: &Path) -> Result<PathBuf> {
        let Ok(suffix) = path.strip_prefix("~") else {
            return Ok(path.to_path_buf());
        };
        let home = self.resolve_home()?.ok_or_else(home_required_error)?;
        Ok(home.join(suffix))
    }

    fn ssh_identity(&self, method: SshSigningMethod) -> Result<Option<PathBuf>> {
        if let Some(path) = &self.common.identity {
            return self.expand_tilde(path).map(Some);
        }
        if let Some(path) = optional_env(ENV_SSH_IDENTITY)? {
            return self.expand_tilde(Path::new(&path)).map(Some);
        }
        if let Some(path) = self
            .optional_local_state()?
            .map(LocalStateSession::load_config)
            .transpose()?
            .and_then(|config| config.get("ssh_identity"))
        {
            return self.expand_tilde(Path::new(path)).map(Some);
        }
        match method {
            SshSigningMethod::SshAgent => Ok(None),
            SshSigningMethod::SshKeygen => self
                .resolve_home()?
                .map(|home| Some(home.join(".ssh").join("id_ed25519")))
                .ok_or_else(home_required_error),
        }
    }

    /// Which input chooses the local state root: --home, then KAPSARO_HOME,
    /// then the directory below the home directory.
    pub(crate) fn local_state_source(&self) -> LocalStateSource {
        if self.common.home.is_some() {
            LocalStateSource::Cli
        } else if std::env::var_os(ENV_HOME).is_some() {
            LocalStateSource::Environment
        } else {
            LocalStateSource::Default
        }
    }

    fn optional_base_dir(&self) -> Result<Option<&Path>> {
        if self.base_dir.get().is_none() {
            let base_dir = match self.local_state_source() {
                LocalStateSource::Cli => self.common.home.clone(),
                LocalStateSource::Environment => optional_env_path(ENV_HOME)?,
                LocalStateSource::Default => self
                    .resolve_home()?
                    .map(|path| path.join(".config").join("kapsaro")),
            };
            let _ = self.base_dir.set(base_dir);
        }
        Ok(self
            .base_dir
            .get()
            .expect("base directory is fixed after successful resolution")
            .as_deref())
    }

    /// The operating system home directory of the running process, which is
    /// distinct from the kapsaro base directory `base_dir` resolves.
    fn resolve_home(&self) -> Result<Option<&Path>> {
        self.home
            .as_ref()
            .map(|home| home.as_deref())
            .map_err(Error::build_config_error)
    }

    /// The working directory the command started in.
    pub(crate) fn current_dir(&self) -> Result<&Path> {
        self.current_dir.as_deref().map_err(|error| {
            Error::build_config_error(format!("Failed to get current directory: {error}"))
        })
    }

    fn absolute_path(&self, path: &Path) -> Result<PathBuf> {
        Ok(if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.current_dir()?.join(path)
        })
    }

    fn global_workspace_path(&self) -> Result<PathBuf> {
        let home = self
            .resolve_home()
            .ok()
            .flatten()
            .filter(|home| home.is_absolute());
        home.map(|home| home.join(".kapsaro")).ok_or_else(|| Error::build_invalid_argument_error(
            "HOME must be set to a non-empty absolute path. Correct HOME before selecting the global workspace."
        ))
    }

    pub(crate) fn global_workspace_access(&self) -> Result<Option<&WorkspaceAccess>> {
        Ok(self
            .optional_global_target()?
            .and_then(WorkspaceCreationTarget::existing_access))
    }

    pub(crate) fn optional_global_target(&self) -> Result<Option<&WorkspaceCreationTarget>> {
        if self.global_target.get().is_none() {
            let target = self
                .resolve_home()
                .ok()
                .flatten()
                .filter(|home| home.is_absolute())
                .map(|home| {
                    WorkspaceCreationTarget::open(home.join(".kapsaro"), WorkspaceKind::Global)
                })
                .transpose()?;
            let _ = self.global_target.set(target);
        }
        Ok(self
            .global_target
            .get()
            .expect("global target is fixed")
            .as_ref())
    }

    fn open_workspace_target(&self, path: &Path) -> Result<WorkspaceCreationTarget> {
        let global = self.optional_global_target()?;
        if self.common.global {
            return global.cloned().ok_or_else(|| {
                Error::build_invalid_argument_error(
                    "Correct HOME before selecting the global workspace.",
                )
            });
        }
        let candidate = WorkspaceCreationTarget::open(path.to_path_buf(), WorkspaceKind::Regular)?;
        let Some(global) = global else {
            return Ok(candidate);
        };
        if candidate.same_target(global)? {
            candidate.with_kind(WorkspaceKind::Global)
        } else {
            Ok(candidate)
        }
    }

    fn configured_workspace_path(&self) -> Result<Option<PathBuf>> {
        self.optional_local_state()?
            .map(LocalStateSession::load_config)
            .transpose()?
            .and_then(|config| config.get("workspace"))
            .map(|path| self.expand_tilde(Path::new(path)))
            .transpose()
    }

    fn doctor_selection(
        &self,
        path: &Path,
        source: DoctorWorkspaceSource,
    ) -> Result<DoctorWorkspaceResolution> {
        let path = match self.absolute_path(path) {
            Ok(path) => path,
            Err(error) => {
                return Ok(DoctorWorkspaceResolution::Failure {
                    error,
                    source,
                    kind: if source == DoctorWorkspaceSource::Global {
                        WorkspaceKind::Global
                    } else {
                        WorkspaceKind::Regular
                    },
                })
            }
        };
        let selection = if source == DoctorWorkspaceSource::Global {
            self.optional_global_target()
                .and_then(|target| target.cloned().ok_or_else(home_required_error))
        } else {
            WorkspaceCreationTarget::open(path.clone(), WorkspaceKind::Regular)
        };
        let target = match selection {
            Ok(target) => target,
            Err(error) => {
                return Ok(DoctorWorkspaceResolution::Failure {
                    error,
                    source,
                    kind: if source == DoctorWorkspaceSource::Global {
                        WorkspaceKind::Global
                    } else {
                        WorkspaceKind::Regular
                    },
                })
            }
        };
        Ok(match target.existing_access() {
            Some(access) => DoctorWorkspaceResolution::Selection {
                access: access.clone(),
                source,
            },
            None => DoctorWorkspaceResolution::Missing {
                path: Some(path),
                source,
                kind: target.kind(),
            },
        })
    }

    fn ssh_agent_socket(&self) -> Result<Option<&PathBuf>> {
        if self.agent_socket.get().is_none() {
            let ssh_auth_sock = optional_env_path("SSH_AUTH_SOCK")?;
            let mut expansion_values = environment_expansion_values();
            match self.resolve_home()? {
                Some(home) => {
                    expansion_values.insert("HOME".to_string(), home.display().to_string());
                }
                None => {
                    expansion_values.remove("HOME");
                }
            }
            let socket =
                resolve_ssh_agent_socket(self.resolve_home()?, ssh_auth_sock, &expansion_values)?;
            let _ = self.agent_socket.set(socket);
        }
        Ok(self
            .agent_socket
            .get()
            .expect("agent socket is fixed after successful resolution")
            .as_ref())
    }
}

fn optional_env_path(key: &str) -> Result<Option<PathBuf>> {
    optional_env(key).map(|value| value.map(PathBuf::from))
}

fn is_ssh_public_identity(path: &Path) -> bool {
    path.extension().and_then(|extension| extension.to_str()) == Some("pub")
}

fn optional_env(key: &str) -> Result<Option<String>> {
    match std::env::var(key) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::build_config_error(format!(
            "{key} environment variable contains invalid UTF-8"
        ))),
    }
}

fn environment_expansion_values() -> BTreeMap<String, String> {
    std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .collect()
}

fn home_required_error() -> Error {
    Error::build_config_error("HOME environment variable not set")
}

fn parse_yes_no(key: &str, value: &str) -> Result<bool> {
    if value.eq_ignore_ascii_case("yes") {
        return Ok(true);
    }
    if value.eq_ignore_ascii_case("no") {
        return Ok(false);
    }
    Err(Error::build_config_error_with_rule(
        CONFIG_VALUE_INVALID_RULE,
        format!("Invalid {key} value '{value}'. Expected 'yes' or 'no'."),
    ))
}

fn workspace_required_error() -> Error {
    Error::build_not_found_error(
        "workspace not found.\n\
         Reason: This command requires a Kapsaro workspace, but no workspace could be resolved.\n\
         Action: Initialize a workspace or select an existing one.\n\
         Options:\n\
         1. Run kapsaro init in a Git repository.\n\
         2. Use --workspace <path> to select a workspace.",
    )
}

#[cfg(test)]
#[path = "../../../tests/unit/internal/cli_common_context_test.rs"]
mod cli_common_context_test;
