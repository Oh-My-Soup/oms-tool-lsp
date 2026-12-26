//! Slot 3 `LspTool` (`oms_sdk::Tool`) exposing the 12 LSP 3.17 multiplexer operations
//! with transitive capability attenuation, per-session server isolation, fail-closed
//! workspace URI containment, and immutable [`crate::types::WorkspaceEditProposal`]s.

mod config;
mod input;
mod operations;
mod schema;
mod status;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::ExitStatus,
    sync::Arc,
};

use async_trait::async_trait;
use oms_confinement::ConfinementPolicy;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, ContentBlock, FsConstraints,
    HOST_FILESYSTEM_HANDLE, MountMode, RelativeResourcePath, ResourceHandleId, SchedulingClass,
    SessionId, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_kernel::{CapabilitySet, ResourceScope};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde_json::{Value, json};
use tokio::{sync::Mutex, task::JoinSet};

pub use self::{
    config::{LanguageServer, LspExecutionMode, LspToolConfig},
    status::{ConfiguredServerStatus, LspToolStatus},
};
use self::{
    input::{LspOp, LspToolInput},
    schema::lsp_tool_input_schema,
    status::render_status_output,
};
use crate::{
    authority::{
        LSP_SERVER_PROGRAM_HANDLE, LspServerPrincipal, WORKSPACE_ROOT_HANDLE,
        admit_lsp_capabilities, admit_unconfined_lsp_capabilities, authorizes_lsp_program_handle,
        capability_set_from_specs, required_lsp_server_capabilities,
        required_unconfined_lsp_server_capabilities,
    },
    error::LspError,
    mux::{
        LspClientConfig, LspMuxClient, MAX_RAW_REQUEST_PAYLOAD_BYTES, validate_raw_lsp_method,
        validate_raw_request_params, validate_reload_settings,
    },
    types::{LspReloadResult, ReconcileSummary},
    uri::{WorkspaceRoot, check_no_reserved_metadata_segment, infer_language_id},
};

/// Canonical tool identifier advertised by [`LspTool`].
pub const LSP_TOOL_ID: &str = "lsp";

/// The running language servers.
#[derive(Default)]
struct LspSessions {
    /// By session and index in [`LspTool::servers`].
    clients: BTreeMap<(SessionId, usize), Arc<LspMuxClient>>,
    /// Sessions whose authority was revoked. They never get a server again.
    revoked: BTreeSet<SessionId>,
}

impl LspSessions {
    fn check_active(&self, session_id: SessionId) -> Result<(), LspError> {
        if self.revoked.contains(&session_id) {
            return Err(LspError::Revoked {
                server_id: LSP_SERVER_PROGRAM_HANDLE.to_owned(),
                session_id,
            });
        }
        self.of_session(session_id)
            .filter_map(|client| client.principal())
            .try_for_each(|principal| principal.check_active())
    }

    fn of_session(&self, session_id: SessionId) -> impl Iterator<Item = &Arc<LspMuxClient>> {
        self.clients
            .range((session_id, 0)..=(session_id, usize::MAX))
            .map(|(_, client)| client)
    }
}

/// All servers of a configuration, the one for all other languages last.
fn configured_servers(config: &LspToolConfig) -> Vec<LanguageServer> {
    let mut servers = config.language_servers.clone();
    if let Some(program) = &config.server_program {
        servers.push(LanguageServer {
            program: program.clone(),
            args: config.server_args.clone(),
            languages: Vec::new(),
            execution_mode: config.execution_mode,
            env: None,
        });
    }
    servers
}

/// Shut all clients down at the same time, because each may need a moment to end.
///
/// # Errors
///
/// Returns the first error after all clients were tried.
async fn shutdown_clients(
    clients: impl IntoIterator<Item = Arc<LspMuxClient>>,
) -> Result<(), LspError> {
    let mut shutdowns = JoinSet::new();
    for client in clients {
        shutdowns.spawn(async move { client.shutdown().await });
    }
    let mut result = Ok(());
    while let Some(ended) = shutdowns.join_next().await {
        let ended = ended.unwrap_or_else(|error| Err(LspError::Io(error.to_string())));
        result = result.and(ended);
    }
    result
}

/// Refuse a sandboxed server on Windows before the user is asked to start it. The sandbox there
/// cannot give a program access to the workspace.
fn check_execution_mode(server: &LanguageServer) -> Result<(), LspError> {
    if cfg!(windows) && server.execution_mode == LspExecutionMode::OsConfined {
        return Err(LspError::CapabilityDenied {
            op: "spawn_lsp_server".to_owned(),
            reason: "Windows cannot run a language server in a sandbox. Only the user can start this one without it, with `confined = false` for the server in the user config.toml, or with `--unconfined` for the standalone program".to_owned(),
        });
    }
    Ok(())
}

/// Slot 3 LSP 3.17 multiplexer tool (`oms_sdk::Tool`).
pub struct LspTool {
    config: LspToolConfig,
    servers: Vec<LanguageServer>,
    /// `None` if the configured directory is not a valid root.
    root: Option<WorkspaceRoot>,
    sessions: Mutex<LspSessions>,
}

impl LspTool {
    /// Construct a new [`LspTool`] with `config`.
    pub fn new(config: LspToolConfig) -> Self {
        Self::with_sessions(config, LspSessions::default())
    }

    fn with_sessions(config: LspToolConfig, sessions: LspSessions) -> Self {
        Self {
            servers: configured_servers(&config),
            root: WorkspaceRoot::new(&config.workspace_dir).ok(),
            config,
            sessions: Mutex::new(sessions),
        }
    }

    /// Construct an [`LspTool`] pre-seeded with an existing [`LspMuxClient`] for `session_id`. It
    /// takes the place of the first configured server.
    pub fn with_seeded_client(
        config: LspToolConfig,
        session_id: SessionId,
        client: Arc<LspMuxClient>,
    ) -> Self {
        Self::with_sessions(
            config,
            LspSessions {
                clients: BTreeMap::from([((session_id, 0), client)]),
                revoked: BTreeSet::new(),
            },
        )
    }

    /// Index of the server for a call: the one that names the language of the call, or else one for
    /// all languages.
    fn select_server(&self, input: &LspToolInput) -> Result<usize, LspError> {
        let target = input.target().map(Path::new);
        let Some(language) = input
            .language_id
            .as_deref()
            .or_else(|| target.map(infer_language_id))
        else {
            return if self.servers.len() <= 1 {
                Ok(0)
            } else {
                Err(LspError::InvalidArgument(format!(
                    "several language servers are configured: pass `language_id` ({})",
                    self.language_names()
                )))
            };
        };
        let extension = target.and_then(|path| path.extension()?.to_str());
        self.servers
            .iter()
            .position(|server| server.handles(language, extension))
            .or_else(|| {
                self.servers
                    .iter()
                    .position(|server| server.languages.is_empty())
            })
            // Without any server, starting one reports that.
            .or_else(|| self.servers.is_empty().then_some(0))
            .ok_or_else(|| {
                LspError::InvalidArgument(format!(
                    "no language server is configured for `{language}`, only for {}",
                    self.language_names()
                ))
            })
    }

    fn language_names(&self) -> String {
        self.servers
            .iter()
            .flat_map(|server| &server.languages)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Borrow the tool configuration.
    pub fn config(&self) -> &LspToolConfig {
        &self.config
    }

    /// Shut down and terminate all active per-session language server subprocesses.
    pub async fn shutdown_all(&self) {
        let drained = std::mem::take(&mut self.sessions.lock().await.clients);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort shutdown of every session"
        )]
        let _ = shutdown_clients(drained.into_values()).await;
    }

    /// Revoke the authority of `session_id`: kill its language server, confined or not, and refuse
    /// every later call of the session.
    ///
    /// Returns the exit status of each server that was killed.
    ///
    /// # Errors
    ///
    /// If a kill failed. The session stays revoked, and calling this again retries the kill.
    pub async fn revoke_session(&self, session_id: SessionId) -> Result<Vec<ExitStatus>, LspError> {
        let clients: Vec<_> = {
            let mut sessions = self.sessions.lock().await;
            sessions.revoked.insert(session_id);
            sessions.of_session(session_id).cloned().collect()
        };
        let mut statuses = Vec::new();
        let mut first_error = None;
        for client in clients {
            let killed = match client.principal() {
                Some(principal) => principal.revoke_parent().await,
                None => client.kill_process_tree().await.map(|()| Vec::new()),
            };
            match killed {
                Ok(killed) => statuses.extend(killed),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(statuses), Err)
    }

    /// A principal carrying the minimum confined authority (`fs_read` + `process_spawn`), for a
    /// confined server start that carries no capabilities to derive one from.
    ///
    /// Never mints `fs_write` or `network_connect`; unconfined (`CleanEnvProcess`) servers must
    /// always derive their principal from explicit invocation grants.
    fn minimal_confined_principal(
        &self,
        session_id: SessionId,
    ) -> Result<Arc<LspServerPrincipal>, LspError> {
        let requested = required_lsp_server_capabilities(self.config.workspace_scope);
        let mut parent_caps = requested;
        parent_caps.flags.delegate = true;
        let auth_domain =
            AuthorizationDomain::new(format!("oms-tool-lsp-s{}", session_id.as_u64()))
                .map_err(|error| LspError::InvalidArgument(error.to_string()))?;
        let principal = LspServerPrincipal::attenuate(
            LSP_SERVER_PROGRAM_HANDLE,
            session_id,
            auth_domain,
            parent_caps,
            requested,
        )?;
        Ok(Arc::new(principal))
    }

    fn execution_mode_for(&self, server_index: usize) -> LspExecutionMode {
        self.servers
            .get(server_index)
            .map_or(self.config.execution_mode, |server| server.execution_mode)
    }

    fn has_unconfined_server(&self) -> bool {
        self.servers
            .iter()
            .any(|server| server.execution_mode == LspExecutionMode::CleanEnvProcess)
            || (self.servers.is_empty()
                && self.config.execution_mode == LspExecutionMode::CleanEnvProcess)
    }

    fn authorize_invocation(
        &self,
        invocation: &ToolInvocation,
        execution_mode: LspExecutionMode,
    ) -> Result<Option<Arc<LspServerPrincipal>>, LspError> {
        if let Some(ref layers) = self.config.authority_layers {
            match execution_mode {
                LspExecutionMode::OsConfined => {
                    admit_lsp_capabilities(layers, self.config.workspace_scope)?;
                }
                LspExecutionMode::CleanEnvProcess => {
                    admit_unconfined_lsp_capabilities(layers, self.config.workspace_scope)?;
                }
            }
        }

        let requested = required_capabilities_for_mode(execution_mode, self.config.workspace_scope);

        // Unconfined (`CleanEnvProcess`) servers always require explicit full invocation grants,
        // independent of `require_invocation_grants`, so capability-unaware callers cannot start
        // an unsandboxed server without the advertised `NO SANDBOX` grants.
        let enforce_invocation_grants = self.config.require_invocation_grants
            || execution_mode == LspExecutionMode::CleanEnvProcess
            || !invocation.granted_capabilities.is_empty();

        let inv_caps = if enforce_invocation_grants {
            let inv_caps = capability_set_from_specs(
                &invocation.granted_capabilities,
                self.config.workspace_scope,
            );
            if !inv_caps.flags.process_spawn {
                return Err(LspError::CapabilityDenied {
                    op: "lsp".to_owned(),
                    reason: format!(
                        "invocation lacks granted `ProcessSpawn` capability for `{LSP_SERVER_PROGRAM_HANDLE}`"
                    ),
                });
            }
            if !inv_caps.flags.fs_read {
                return Err(LspError::CapabilityDenied {
                    op: "lsp".to_owned(),
                    reason: "invocation lacks granted `FsRead` capability".to_owned(),
                });
            }
            if execution_mode == LspExecutionMode::CleanEnvProcess {
                check_unconfined_grants(&invocation.granted_capabilities)?;
            }
            Some(inv_caps)
        } else {
            None
        };

        let delegating_caps = match (self.config.parent_capabilities, inv_caps) {
            (Some(parent_caps), Some(inv_caps)) => Some(parent_caps.intersect(&inv_caps)),
            (Some(parent_caps), None) => Some(parent_caps),
            (None, Some(inv_caps)) => Some(inv_caps),
            (None, None) => None,
        };

        if let Some(parent_caps) = delegating_caps {
            let auth_domain = AuthorizationDomain::new(format!(
                "oms-tool-lsp-s{}",
                invocation.session_id.as_u64()
            ))
            .map_err(|error| LspError::InvalidArgument(error.to_string()))?;
            let principal = LspServerPrincipal::attenuate(
                LSP_SERVER_PROGRAM_HANDLE,
                invocation.session_id,
                auth_domain,
                parent_caps,
                requested,
            )?;
            return Ok(Some(Arc::new(principal)));
        }

        Ok(None)
    }

    /// Check a call that uses a running server. Starting it was authorized before.
    fn authorize_query(&self, invocation: &ToolInvocation) -> Result<(), LspError> {
        if let Some(layers) = &self.config.authority_layers {
            admit_lsp_capabilities(layers, self.config.workspace_scope)?;
        }
        let grants = &invocation.granted_capabilities;
        let needs_grant = self.config.require_invocation_grants || !grants.is_empty();
        if needs_grant
            && !capability_set_from_specs(grants, self.config.workspace_scope)
                .flags
                .fs_read
        {
            return Err(LspError::CapabilityDenied {
                op: "lsp".to_owned(),
                reason: "invocation lacks granted `FsRead` capability".to_owned(),
            });
        }
        Ok(())
    }

    async fn get_or_spawn_client(
        &self,
        invocation: &ToolInvocation,
        server_index: usize,
    ) -> Result<Arc<LspMuxClient>, LspError> {
        let client_key = (invocation.session_id, server_index);
        let mut guard = self.sessions.lock().await;
        guard.check_active(invocation.session_id)?;
        let execution_mode = self.execution_mode_for(server_index);
        let principal_opt = if let Some(existing) = guard.clients.get(&client_key) {
            if existing.is_usable() {
                self.authorize_query(invocation)?;
                return Ok(Arc::clone(existing));
            }
            let ended = guard.clients.remove(&client_key);
            shutdown_clients(ended).await?;
            // The capabilities of this call may be from before the end, without a process start.
            self.authorize_invocation(invocation, execution_mode)
                .map_err(|error| {
                    LspError::TransportClosed(format!(
                        "the language server has ended. Repeat the call to ask for a new one ({error})"
                    ))
                })?
        } else {
            self.authorize_invocation(invocation, execution_mode)?
        };

        let server = self.servers.get(server_index).ok_or_else(|| {
            LspError::InvalidArgument(
                "no LSP server binary configured on LspToolConfig (`--server-bin`)".to_owned(),
            )
        })?;
        check_execution_mode(server)?;

        let mut client_cfg = LspClientConfig::for_workspace(&self.config.workspace_dir);
        client_cfg.request_timeout = self.config.request_timeout;
        client_cfg.max_frame_bytes = self.config.max_frame_bytes;
        client_cfg
            .extra_allowed_raw_methods
            .clone_from(&self.config.extra_allowed_raw_methods);
        if let Some(env) = &server.env {
            client_cfg.allowed_env.clone_from(env);
        }

        // Both modes need a principal: it is what kills the server on revocation.
        let principal = match (principal_opt, server.execution_mode) {
            (Some(principal), _) => principal,
            (None, LspExecutionMode::OsConfined) => {
                self.minimal_confined_principal(invocation.session_id)?
            }
            (None, LspExecutionMode::CleanEnvProcess) => {
                return Err(LspError::CapabilityDenied {
                    op: "lsp".to_owned(),
                    reason: "unconfined LSP server requires explicit capability grants".to_owned(),
                });
            }
        };

        let client = match server.execution_mode {
            LspExecutionMode::CleanEnvProcess => {
                LspMuxClient::spawn_clean_env(
                    &self.config.workspace_dir,
                    &server.program,
                    &server.args,
                    Some(principal),
                    client_cfg,
                )
                .await?
            }
            LspExecutionMode::OsConfined => {
                let mut policy =
                    ConfinementPolicy::new(&server.program, principal.auth_domain.as_str())
                        .with_allow_network(false)
                        .with_allow_subprocess(false)
                        .with_allowed_env(client_cfg.allowed_env.clone());
                if self.config.workspace_dir.is_dir() {
                    policy = policy
                        .with_read_only_path(&self.config.workspace_dir)
                        .with_working_dir(&self.config.workspace_dir);
                }
                LspMuxClient::spawn_confined(
                    &self.config.workspace_dir,
                    principal,
                    policy,
                    &server.args,
                    client_cfg,
                )
                .await?
            }
        };

        let arc = Arc::new(client);
        guard.clients.insert(client_key, Arc::clone(&arc));
        Ok(arc)
    }

    /// Whether the server runs, so that a call only reads through it. A server that has ended needs
    /// a new start, and one counts as not running while another call holds the sessions.
    fn is_running(&self, server_index: usize) -> bool {
        self.sessions.try_lock().is_ok_and(|sessions| {
            sessions
                .clients
                .iter()
                .any(|((_, index), client)| *index == server_index && client.is_usable())
        })
    }

    /// The file that a call names, relative to the workspace.
    ///
    /// Workspace-wide operations always return `Ok(None)` (whole-workspace read scope) so passing
    /// an extraneous `file` or `uri` can never narrow declared `FsRead` capabilities to a single
    /// file while executing across the entire workspace.
    fn target_subpath(
        &self,
        input: &LspToolInput,
    ) -> Result<Option<RelativeResourcePath>, LspError> {
        let validated = match input.target() {
            Some(target) => {
                let root = self.root.as_ref().ok_or_else(|| {
                    LspError::InvalidArgument("the workspace directory is not valid".to_owned())
                })?;
                Some(
                    RelativeResourcePath::parse(root.relative_without_io(target)?)
                        .map_err(|error| LspError::InvalidArgument(error.to_string()))?,
                )
            }
            None => None,
        };
        if is_workspace_wide_op(input) {
            return Ok(None);
        }
        Ok(validated)
    }

    /// Validate `reload` configuration settings fail-closed BEFORE granting capabilities,
    /// spawning/restarting a server, or sending `workspace/didChangeConfiguration`.
    fn validate_reload_input(&self, input: &LspToolInput) -> Result<(), LspError> {
        if input.payload.is_some() {
            return Err(LspError::InvalidArgument(
                "LSP `reload` does not accept `payload`; pass a JSON object via `params`"
                    .to_owned(),
            ));
        }
        if let Some(ref settings) = input.params {
            let root = self.root.as_ref().ok_or_else(|| {
                LspError::InvalidArgument("the workspace directory is not valid".to_owned())
            })?;
            let payload_limit = MAX_RAW_REQUEST_PAYLOAD_BYTES.min(self.config.max_frame_bytes);
            validate_reload_settings(root, settings, payload_limit)?;
        }
        Ok(())
    }

    /// Validate raw `request` method allowlist, argument combinations, payload size, and
    /// recursive workspace URI containment fail-closed BEFORE granting capabilities or spawning
    /// a language server.
    fn validate_raw_request_input(&self, input: &LspToolInput) -> Result<(), LspError> {
        let method = input.raw_method()?;
        validate_raw_lsp_method(method, &self.config.extra_allowed_raw_methods)?;

        if input.params.is_some() && input.payload.is_some() {
            return Err(LspError::InvalidArgument(
                "LSP `request` cannot specify both `params` and `payload`".to_owned(),
            ));
        }
        if (input.params.is_some() || input.payload.is_some()) && input.target().is_some() {
            return Err(LspError::InvalidArgument(
                "LSP `request` cannot combine `file`/`uri` with explicit `params` or `payload`"
                    .to_owned(),
            ));
        }

        let root = self.root.as_ref().ok_or_else(|| {
            LspError::InvalidArgument("the workspace directory is not valid".to_owned())
        })?;
        let payload_limit = MAX_RAW_REQUEST_PAYLOAD_BYTES.min(self.config.max_frame_bytes);

        if let Some(ref explicit_params) = input.params {
            validate_raw_request_params(root, explicit_params, payload_limit)?;
        } else if let Some(ref raw_payload) = input.payload {
            if raw_payload.len() > payload_limit {
                return Err(LspError::InvalidArgument(format!(
                    "raw LSP request payload ({} bytes) exceeds limit ({payload_limit} bytes)",
                    raw_payload.len()
                )));
            }
            let parsed = serde_json::from_str::<Value>(raw_payload).map_err(|error| {
                LspError::InvalidArgument(format!("invalid JSON in `payload`: {error}"))
            })?;
            validate_raw_request_params(root, &parsed, payload_limit)?;
        } else if let Some(target) = input.target() {
            root.resolve_contained(target)?;
        }

        Ok(())
    }
}

fn is_workspace_wide_op(input: &LspToolInput) -> bool {
    match input.op {
        LspOp::Initialize
        | LspOp::WorkspaceSymbols
        | LspOp::RenameFile
        | LspOp::Status
        | LspOp::Reload
        | LspOp::Capabilities
        | LspOp::Shutdown => true,
        LspOp::Request => {
            input.params.is_some()
                || input.payload.is_some()
                || input
                    .raw_method()
                    .is_ok_and(|method| !method.starts_with("textDocument/"))
        }
        LspOp::DidOpen
        | LspOp::DidChange
        | LspOp::Diagnostics
        | LspOp::Hover
        | LspOp::Definition
        | LspOp::TypeDefinition
        | LspOp::Implementation
        | LspOp::References
        | LspOp::DocumentSymbols
        | LspOp::CodeAction
        | LspOp::Rename => false,
    }
}

#[expect(
    clippy::expect_used,
    reason = "the resource handle ids are fixed constants that pass validation"
)]
fn resource_handle(id: &str) -> ResourceHandleId {
    ResourceHandleId::new(id).expect("static handle valid")
}

fn workspace_read_capability(subpath: Option<RelativeResourcePath>) -> CapabilitySpec {
    CapabilitySpec::FsRead {
        root_handle: resource_handle(WORKSPACE_ROOT_HANDLE),
        subpath,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }
}

fn required_capabilities_for_mode(
    mode: LspExecutionMode,
    workspace_scope: ResourceScope,
) -> CapabilitySet {
    match mode {
        LspExecutionMode::OsConfined => required_lsp_server_capabilities(workspace_scope),
        LspExecutionMode::CleanEnvProcess => {
            required_unconfined_lsp_server_capabilities(workspace_scope)
        }
    }
}

/// Verify that an invocation starting an unconfined (`CleanEnvProcess`) server explicitly carries
/// `ProcessSpawn` for [`LSP_SERVER_PROGRAM_HANDLE`] with `allow_network: true` and unrestricted
/// `FsWrite` on `host-filesystem`.
fn check_unconfined_grants(granted: &[CapabilitySpec]) -> Result<(), LspError> {
    let has_network_spawn = granted.iter().any(|capability| {
        matches!(
            capability,
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                allow_network: true,
            } if authorizes_lsp_program_handle(allowed_program_handles)
        )
    });
    if !has_network_spawn {
        return Err(LspError::CapabilityDenied {
            op: "lsp".to_owned(),
            reason: format!(
                "invocation lacks granted `ProcessSpawn` for `{LSP_SERVER_PROGRAM_HANDLE}` with `allow_network: true` for unconfined LSP server"
            ),
        });
    }
    let has_host_fs_write = granted.iter().any(|capability| {
        matches!(
            capability,
            CapabilitySpec::FsWrite {
                root_handle,
                subpath,
                max_write_bytes: None,
            } if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
                && subpath.as_ref().is_none_or(RelativeResourcePath::is_root)
        )
    });
    if !has_host_fs_write {
        return Err(LspError::CapabilityDenied {
            op: "lsp".to_owned(),
            reason:
                "invocation lacks granted `FsWrite` on `host-filesystem` for unconfined LSP server"
                    .to_owned(),
        });
    }
    Ok(())
}

/// What starting a server needs, besides reading the workspace.
fn server_start_capabilities(allow_network: bool) -> [CapabilitySpec; 2] {
    [
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![resource_handle(LSP_SERVER_PROGRAM_HANDLE)],
            allow_network,
        },
        CapabilitySpec::Delegate {
            max_depth: 1,
            delegatable: vec![CapabilitySpec::FsRead {
                root_handle: resource_handle(WORKSPACE_ROOT_HANDLE),
                subpath: None,
                constraints: FsConstraints::default(),
            }],
        },
    ]
}

/// Full capability list required to start a server for `read` in `is_unconfined` mode.
fn capabilities_for_server_start(is_unconfined: bool, read: CapabilitySpec) -> Vec<CapabilitySpec> {
    let [spawn, delegate] = server_start_capabilities(is_unconfined);
    let mut capabilities = vec![spawn, read, delegate];
    if is_unconfined {
        capabilities.push(CapabilitySpec::FsWrite {
            root_handle: resource_handle(HOST_FILESYSTEM_HANDLE),
            subpath: None,
            max_write_bytes: None,
        });
    }
    capabilities
}

#[async_trait]
impl Tool for LspTool {
    fn descriptor(&self) -> ToolDescriptor {
        let mut description = "Query a workspace-confined LSP 3.17 language server (`initialize`, `did_open`, `did_change`, `diagnostics`, `hover`, `definition`, `type_definition`, `implementation`, `references`, `document_symbols`, `workspace_symbols`, `code_action`, `rename`, `rename_file`, `status`, `reload`, `capabilities`, `request`, `shutdown`). `rename`, `rename_file`, and `code_action` return immutable validated `WorkspaceEditProposal`s without mutating disk.".to_owned();
        let languages = self.language_names();
        if !languages.is_empty() {
            description.push_str(" Configured languages: ");
            description.push_str(&languages);
            description.push('.');
        }
        let has_unconfined = self.has_unconfined_server();
        if has_unconfined {
            description.push_str(
                " The server process itself is not sandboxed: it has the full access of the user.",
            );
            let names: Vec<&str> = self
                .servers
                .iter()
                .filter(|server| server.execution_mode == LspExecutionMode::CleanEnvProcess)
                .flat_map(|server| &server.languages)
                .map(String::as_str)
                .collect();
            if !names.is_empty() {
                description.push_str(" This applies to: ");
                description.push_str(&names.join(", "));
                description.push('.');
            }
        }

        ToolDescriptor {
            tool_id: LSP_TOOL_ID.to_owned(),
            description,
            input_schema_json: lsp_tool_input_schema(),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: capabilities_for_server_start(
                has_unconfined,
                workspace_read_capability(None),
            ),
        }
    }

    /// Reading the file that the call names, and starting the server if it does not run yet. An
    /// unconfined server also gets the network and all files.
    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = LspToolInput::parse(arguments)?;
        if input.op == LspOp::Request {
            self.validate_raw_request_input(&input)?;
        } else if input.op == LspOp::Reload {
            self.validate_reload_input(&input)?;
        }
        let read = workspace_read_capability(self.target_subpath(&input)?);
        if matches!(input.op, LspOp::Shutdown | LspOp::Status) {
            return Ok(vec![read]);
        }
        if input.op == LspOp::RenameFile {
            let source = input.target_uri_or_file("rename_file")?;
            let root = self.root.as_ref().ok_or_else(|| {
                LspError::InvalidArgument("the workspace directory is not valid".to_owned())
            })?;
            let source_rel = root.relative_without_io(source)?;
            check_no_reserved_metadata_segment(&source_rel, source)?;
            let dest = input.rename_file_destination(&source_rel)?;
            let dest_rel = root.relative_without_io(&dest)?;
            check_no_reserved_metadata_segment(&dest_rel, &dest)?;
        }
        let server_index = self.select_server(&input)?;
        let forces_restart = input.op == LspOp::Reload && input.restart == Some(true);
        if !forces_restart && self.is_running(server_index) {
            return Ok(vec![read]);
        }
        self.servers
            .get(server_index)
            .map_or(Ok(()), check_execution_mode)?;
        let is_unconfined =
            self.execution_mode_for(server_index) == LspExecutionMode::CleanEnvProcess;
        Ok(capabilities_for_server_start(is_unconfined, read))
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "LSP invocation cancelled before execution".to_owned(),
            ));
        }

        let input = LspToolInput::parse(&invocation.arguments_json)?;

        if input.op == LspOp::Status {
            self.authorize_query(&invocation)?;
            let status = self.session_status(invocation.session_id).await?;
            return Ok(render_status_output(&status));
        }

        if input.op == LspOp::Shutdown {
            self.authorize_query(&invocation)?;
            let existing: Vec<_> = {
                let mut sessions = self.sessions.lock().await;
                sessions.check_active(invocation.session_id)?;
                let session = (invocation.session_id, 0)..=(invocation.session_id, usize::MAX);
                sessions
                    .clients
                    .extract_if(session, |_, _| true)
                    .map(|(_, client)| client)
                    .collect()
            };
            shutdown_clients(existing).await?;
            return Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: "LSP server shut down cleanly.".to_owned(),
                }],
                details_json: json!({
                    "op": "shutdown",
                    "shut_down": true,
                }),
                is_error: false,
                artifacts: Vec::new(),
            });
        }

        let mut cancel = ctx.cancel.clone();
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(SdkError::Cancelled(
                "LSP call cancelled while it was running".to_owned(),
            )),
            result = self.run_on_server(&invocation, input, &ctx) => result,
        }
    }
}

impl LspTool {
    /// Run a call on its server, which is started if necessary. The future can be dropped at any
    /// time: a server that was left in an unknown state is replaced by the next call.
    async fn run_on_server(
        &self,
        invocation: &ToolInvocation,
        input: LspToolInput,
        ctx: &ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if input.op == LspOp::Request {
            self.validate_raw_request_input(&input)?;
        } else if input.op == LspOp::Reload {
            self.validate_reload_input(&input)?;
        }
        let server_index = self.select_server(&input)?;

        if input.op == LspOp::Reload && input.restart == Some(true) {
            return self.restart_server(invocation, server_index).await;
        }

        let client = self.get_or_spawn_client(invocation, server_index).await?;

        // Ensure LSP session is initialized automatically before document/symbol requests.
        if input.op != LspOp::Initialize {
            client.initialize().await?;
        }

        ctx.progress
            .emit(
                format!("executing LSP operation `{:?}`", input.op),
                None,
                None,
            )
            .await?;

        operations::run_operation(&client, input).await
    }

    async fn restart_server(
        &self,
        invocation: &ToolInvocation,
        server_index: usize,
    ) -> Result<ToolOutput, SdkError> {
        let execution_mode = self.execution_mode_for(server_index);
        self.authorize_invocation(invocation, execution_mode)?;
        let previous = {
            let mut sessions = self.sessions.lock().await;
            sessions.check_active(invocation.session_id)?;
            sessions
                .clients
                .remove(&(invocation.session_id, server_index))
        };
        if let Some(old_client) = previous {
            shutdown_clients([old_client]).await?;
        }
        let client = self.get_or_spawn_client(invocation, server_index).await?;
        let init = client.initialize().await?;
        let reloaded = LspReloadResult {
            server_name: init.server_name.clone(),
            method: "restart".to_owned(),
            restarted: true,
            reconciled: ReconcileSummary::default(),
        };
        let label = init.server_name.as_deref().unwrap_or("unknown-lsp-server");
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("Restarted LSP server `{label}`."),
            }],
            details_json: json!({
                "op": "reload",
                "reload": reloaded,
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
