//! Slot 3 `LspTool` (`oms_sdk::Tool`) exposing the 12 LSP 3.17 multiplexer operations
//! with transitive capability attenuation, per-session server isolation, fail-closed
//! workspace URI containment, and immutable [`crate::types::WorkspaceEditProposal`]s.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::ConfinementPolicy;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, ContentBlock, FsConstraints,
    HOST_FILESYSTEM_HANDLE, MountMode, RelativeResourcePath, ResourceHandleId, SchedulingClass,
    SessionId, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_kernel::{AuthorityLayers, CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{sync::Mutex, task::JoinSet};

use crate::{
    authority::{
        LSP_SERVER_PROGRAM_HANDLE, LspServerPrincipal, WORKSPACE_ROOT_HANDLE,
        admit_lsp_capabilities, capability_set_from_specs, required_lsp_server_capabilities,
    },
    error::LspError,
    framing::DEFAULT_MAX_FRAME_BYTES,
    mux::{DEFAULT_LSP_REQUEST_TIMEOUT, DocumentSymbolsResult, LspClientConfig, LspMuxClient},
    types::{Position, Range},
    uri::{WorkspaceRoot, infer_language_id},
};

/// Canonical tool identifier advertised by [`LspTool`].
pub const LSP_TOOL_ID: &str = "lsp";

/// Execution backend mode for language server subprocesses spawned by [`LspTool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LspExecutionMode {
    /// Unconfined process in its own process tree, with a clean environment. The server has the
    /// full access of the user, so this must be an explicit choice.
    CleanEnvProcess,
    /// The sandbox of the system with read access to the workspace, and without
    /// network, file writes or subprocesses. If the system cannot confine the server, it is not
    /// started.
    #[default]
    OsConfined,
}

/// A language server and the files it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageServer {
    /// Absolute path of the executable.
    pub program: PathBuf,
    pub args: Vec<String>,
    /// LSP language IDs (`rust`, `typescript`) or file extensions. Empty for every language that no
    /// other server names.
    pub languages: Vec<String>,
    pub execution_mode: LspExecutionMode,
    /// Environment of the server. `None` for a minimal one without the user's `HOME` and `PATH`.
    pub env: Option<Vec<(String, String)>>,
}

impl LanguageServer {
    fn handles(&self, language: &str, extension: Option<&str>) -> bool {
        self.languages.iter().any(|name| {
            name.eq_ignore_ascii_case(language)
                || extension.is_some_and(|extension| name.eq_ignore_ascii_case(extension))
        })
    }
}

/// Configuration for [`LspTool`].
#[derive(Debug, Clone)]
pub struct LspToolConfig {
    /// Authorized workspace root directory.
    pub workspace_dir: PathBuf,
    /// Language server executable path (if `None`, spawn requests fail closed unless configured).
    pub server_program: Option<PathBuf>,
    /// Command-line arguments passed to the language server executable.
    pub server_args: Vec<String>,
    /// Servers for certain languages. `server_program` is used for all others.
    pub language_servers: Vec<LanguageServer>,
    /// Per-request JSON-RPC timeout.
    pub request_timeout: Duration,
    /// Maximum `Content-Length` frame size in bytes (checked pre-allocation).
    pub max_frame_bytes: usize,
    /// Subprocess execution & confinement backend mode.
    pub execution_mode: LspExecutionMode,
    /// Workspace [`ResourceScope`] used for `oms-kernel` capability attenuation checks.
    pub workspace_scope: ResourceScope,
    /// Optional parent session [`CapabilitySet`] used for transitive attenuation via
    /// [`oms_kernel::delegate_capabilities`].
    pub parent_capabilities: Option<CapabilitySet>,
    /// Optional 6-layer [`AuthorityLayers`] evaluated via [`oms_kernel::admit_capability`].
    pub authority_layers: Option<AuthorityLayers>,
    /// When `true`, empty `invocation.granted_capabilities` is also denied unless
    /// `parent_capabilities` or `authority_layers` was explicitly provided.
    pub require_invocation_grants: bool,
}

impl LspToolConfig {
    /// Create a new [`LspToolConfig`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            server_program: None,
            server_args: Vec::new(),
            language_servers: Vec::new(),
            request_timeout: DEFAULT_LSP_REQUEST_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            execution_mode: LspExecutionMode::default(),
            workspace_scope: ResourceScope::Single(1),
            parent_capabilities: None,
            authority_layers: None,
            require_invocation_grants: false,
        }
    }

    /// Configure the language server executable path and arguments.
    pub fn with_server_command<I, S>(mut self, program: impl Into<PathBuf>, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.server_program = Some(program.into());
        self.server_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Add a server for certain languages.
    pub fn with_language_server(mut self, server: LanguageServer) -> Self {
        self.language_servers.push(server);
        self
    }

    /// Override per-request JSON-RPC timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Override maximum `Content-Length` frame cap in bytes.
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(64);
        self
    }

    /// Set the execution mode of `server_program` (`OsConfined` by default, `CleanEnvProcess` to
    /// start the server unconfined).
    pub fn with_execution_mode(mut self, mode: LspExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }

    /// Enforce transitive capability attenuation from `parent_caps` on every spawn/call.
    pub fn with_parent_capabilities(
        mut self,
        parent_caps: CapabilitySet,
        workspace_scope: ResourceScope,
    ) -> Self {
        self.parent_capabilities = Some(parent_caps);
        self.workspace_scope = workspace_scope;
        self
    }

    /// Enforce 6-layer kernel capability admission via [`oms_kernel::admit_capability`].
    pub fn with_authority_layers(
        mut self,
        layers: AuthorityLayers,
        workspace_scope: ResourceScope,
    ) -> Self {
        self.authority_layers = Some(layers);
        self.workspace_scope = workspace_scope;
        self
    }

    /// Require explicit capability grants on every `ToolInvocation`.
    pub fn with_require_invocation_grants(mut self, require: bool) -> Self {
        self.require_invocation_grants = require;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LspOp {
    Initialize,
    DidOpen,
    DidChange,
    Diagnostics,
    Hover,
    Definition,
    References,
    DocumentSymbols,
    WorkspaceSymbols,
    CodeAction,
    Rename,
    Shutdown,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LspToolInput {
    op: LspOp,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    language_id: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    version: Option<i64>,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    character: Option<u32>,
    #[serde(default)]
    end_line: Option<u32>,
    #[serde(default)]
    end_character: Option<u32>,
    #[serde(default)]
    include_declaration: Option<bool>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    new_name: Option<String>,
    #[serde(default)]
    only: Option<Vec<String>>,
}

impl LspToolInput {
    fn parse(arguments: &Value) -> Result<Self, SdkError> {
        Self::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid LSP tool arguments: {error}"))
        })
    }

    fn target(&self) -> Option<&str> {
        self.uri.as_deref().or(self.file.as_deref())
    }

    fn target_uri_or_file(&self, op_name: &str) -> Result<&str, LspError> {
        self.target().ok_or_else(|| {
            LspError::InvalidArgument(format!("LSP `{op_name}` requires `uri` or `file`"))
        })
    }

    fn position(&self, op_name: &str) -> Result<Position, LspError> {
        let line = self.line.ok_or_else(|| {
            LspError::InvalidArgument(format!("LSP `{op_name}` requires 0-based `line`"))
        })?;
        let character = self.character.unwrap_or(0);
        Ok(Position { line, character })
    }

    fn range(&self, op_name: &str) -> Result<Range, LspError> {
        let start = self.position(op_name)?;
        let end = Position {
            line: self.end_line.unwrap_or(start.line),
            character: self.end_character.unwrap_or(start.character),
        };
        Ok(Range { start, end })
    }
}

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

    /// A principal that may only read the workspace and run the server, for a call that carries no
    /// capabilities to derive one from.
    fn minimal_principal(
        &self,
        session_id: SessionId,
    ) -> Result<Arc<LspServerPrincipal>, LspError> {
        let mut parent_flags = CapFlags::empty();
        parent_flags.fs_read = true;
        parent_flags.process_spawn = true;
        parent_flags.delegate = true;
        let parent_caps = CapabilitySet {
            flags: parent_flags,
            resource_scope: self.config.workspace_scope,
            secret_scope: ResourceScope::Empty,
        };
        let auth_domain =
            AuthorizationDomain::new(format!("oms-tool-lsp-s{}", session_id.as_u64()))
                .map_err(|error| LspError::InvalidArgument(error.to_string()))?;
        let principal = LspServerPrincipal::attenuate_for_workspace(
            "lsp-server",
            session_id,
            auth_domain,
            parent_caps,
            self.config.workspace_scope,
        )?;
        Ok(Arc::new(principal))
    }

    fn authorize_invocation(
        &self,
        invocation: &ToolInvocation,
    ) -> Result<Option<Arc<LspServerPrincipal>>, LspError> {
        if let Some(ref layers) = self.config.authority_layers {
            admit_lsp_capabilities(layers, self.config.workspace_scope)?;
        }

        if self.config.require_invocation_grants || !invocation.granted_capabilities.is_empty() {
            let inv_caps = capability_set_from_specs(
                &invocation.granted_capabilities,
                self.config.workspace_scope,
            );
            if !inv_caps.flags.process_spawn {
                return Err(LspError::CapabilityDenied {
                    op: "lsp".to_owned(),
                    reason: "invocation lacks granted `ProcessSpawn` capability".to_owned(),
                });
            }
            if !inv_caps.flags.fs_read {
                return Err(LspError::CapabilityDenied {
                    op: "lsp".to_owned(),
                    reason: "invocation lacks granted `FsRead` capability".to_owned(),
                });
            }
            if self.config.parent_capabilities.is_none() {
                let auth_domain = AuthorizationDomain::new(format!(
                    "oms-tool-lsp-s{}",
                    invocation.session_id.as_u64()
                ))
                .map_err(|error| LspError::InvalidArgument(error.to_string()))?;
                let principal = LspServerPrincipal::attenuate_for_workspace(
                    "lsp-server",
                    invocation.session_id,
                    auth_domain,
                    inv_caps,
                    self.config.workspace_scope,
                )?;
                return Ok(Some(Arc::new(principal)));
            }
        }

        if let Some(parent_caps) = self.config.parent_capabilities {
            let auth_domain = AuthorizationDomain::new(format!(
                "oms-tool-lsp-s{}",
                invocation.session_id.as_u64()
            ))
            .map_err(|error| LspError::InvalidArgument(error.to_string()))?;
            let requested = required_lsp_server_capabilities(self.config.workspace_scope);
            let principal = LspServerPrincipal::attenuate(
                "lsp-server",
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
        if let Some(existing) = guard.clients.get(&client_key) {
            if existing.is_usable() {
                self.authorize_query(invocation)?;
                return Ok(Arc::clone(existing));
            }
            let ended = guard.clients.remove(&client_key);
            shutdown_clients(ended).await?;
            // The capabilities of this call may be from before the end, without a process start.
            if let Err(error) = self.authorize_invocation(invocation) {
                return Err(LspError::TransportClosed(format!(
                    "the language server has ended. Repeat the call to ask for a new one ({error})"
                )));
            }
        }
        let principal_opt = self.authorize_invocation(invocation)?;

        let server = self.servers.get(server_index).ok_or_else(|| {
            LspError::InvalidArgument(
                "no LSP server binary configured on LspToolConfig (`--server-bin`)".to_owned(),
            )
        })?;
        check_execution_mode(server)?;

        let mut client_cfg = LspClientConfig::for_workspace(&self.config.workspace_dir);
        client_cfg.request_timeout = self.config.request_timeout;
        client_cfg.max_frame_bytes = self.config.max_frame_bytes;
        if let Some(env) = &server.env {
            client_cfg.allowed_env.clone_from(env);
        }

        // Both modes need a principal: it is what kills the server on revocation.
        let principal = match principal_opt {
            Some(principal) => principal,
            None => self.minimal_principal(invocation.session_id)?,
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
    fn target_subpath(
        &self,
        input: &LspToolInput,
    ) -> Result<Option<RelativeResourcePath>, LspError> {
        let Some(target) = input.target() else {
            return Ok(None);
        };
        let root = self.root.as_ref().ok_or_else(|| {
            LspError::InvalidArgument("the workspace directory is not valid".to_owned())
        })?;
        RelativeResourcePath::parse(root.relative_without_io(target)?)
            .map(Some)
            .map_err(|error| LspError::InvalidArgument(error.to_string()))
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

#[async_trait]
impl Tool for LspTool {
    fn descriptor(&self) -> ToolDescriptor {
        let mut description = "Query a workspace-confined LSP 3.17 language server (`initialize`, `did_open`, `did_change`, `diagnostics`, `hover`, `definition`, `references`, `document_symbols`, `workspace_symbols`, `code_action`, `rename`, `shutdown`). `rename` and `code_action` return immutable validated `WorkspaceEditProposal`s without mutating disk.".to_owned();
        let languages = self.language_names();
        if !languages.is_empty() {
            description.push_str(" Configured languages: ");
            description.push_str(&languages);
            description.push('.');
        }
        let mut unconfined = self
            .servers
            .iter()
            .filter(|server| server.execution_mode == LspExecutionMode::CleanEnvProcess)
            .peekable();
        if unconfined.peek().is_some() {
            description.push_str(
                " The server process itself is not sandboxed: it has the full access of the user.",
            );
            let names: Vec<&str> = unconfined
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
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": [
                            "initialize",
                            "did_open",
                            "did_change",
                            "diagnostics",
                            "hover",
                            "definition",
                            "references",
                            "document_symbols",
                            "workspace_symbols",
                            "code_action",
                            "rename",
                            "shutdown"
                        ],
                        "description": "LSP multiplexer operation to perform."
                    },
                    "uri": {
                        "type": "string",
                        "description": "Workspace-contained `file://` URI."
                    },
                    "file": {
                        "type": "string",
                        "description": "Workspace-relative file path (alternative to `uri`)."
                    },
                    "language_id": {
                        "type": "string",
                        "description": "LSP languageId for `did_open`. Also selects the server, by default from the file extension. Needed for calls without a file if several servers are configured."
                    },
                    "text": {
                        "type": "string",
                        "description": "Full document text for `did_open` or `did_change`."
                    },
                    "version": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional explicit monotonic document version for `did_change`."
                    },
                    "line": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "0-based line number for `hover`, `definition`, `references`, `code_action`, or `rename`."
                    },
                    "character": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "0-based character column."
                    },
                    "end_line": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional 0-based end line for `code_action` range."
                    },
                    "end_character": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional 0-based end character for `code_action` range."
                    },
                    "include_declaration": {
                        "type": "boolean",
                        "description": "Include declaration in `references` results (default true)."
                    },
                    "query": {
                        "type": "string",
                        "description": "Search query string for `workspace_symbols`."
                    },
                    "new_name": {
                        "type": "string",
                        "description": "Replacement identifier for `rename`."
                    },
                    "only": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional CodeActionKind filter list for `code_action`."
                    }
                },
                "required": ["op"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: {
                let [spawn, delegate] = server_start_capabilities(false);
                vec![spawn, workspace_read_capability(None), delegate]
            },
        }
    }

    /// Reading the file that the call names, and starting the server if it does not run yet. An
    /// unconfined server also gets the network and all files.
    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = LspToolInput::parse(arguments)?;
        let read = workspace_read_capability(self.target_subpath(&input)?);
        if input.op == LspOp::Shutdown {
            return Ok(vec![read]);
        }
        let server_index = self.select_server(&input)?;
        if self.is_running(server_index) {
            return Ok(vec![read]);
        }
        self.servers
            .get(server_index)
            .map_or(Ok(()), check_execution_mode)?;
        let is_unconfined = self
            .servers
            .get(server_index)
            .is_some_and(|server| server.execution_mode == LspExecutionMode::CleanEnvProcess);
        let [spawn, delegate] = server_start_capabilities(is_unconfined);
        let mut capabilities = vec![spawn, read, delegate];
        if is_unconfined {
            capabilities.push(CapabilitySpec::FsWrite {
                root_handle: resource_handle(HOST_FILESYSTEM_HANDLE),
                subpath: None,
                max_write_bytes: None,
            });
        }
        Ok(capabilities)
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

        let server_index = self.select_server(&input)?;
        let client = self.get_or_spawn_client(&invocation, server_index).await?;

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

        match input.op {
            LspOp::Initialize => {
                let info = client.initialize().await?;
                let server_label = info
                    .server_name
                    .clone()
                    .unwrap_or_else(|| "unknown-lsp-server".to_owned());
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Initialized LSP server `{server_label}`."),
                    }],
                    details_json: json!({
                        "op": "initialize",
                        "server_name": info.server_name,
                        "server_version": info.server_version,
                        "supports_pull_diagnostics": info.supports_pull_diagnostics,
                        "capabilities": info.capabilities,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::DidOpen => {
                let target = input.target_uri_or_file("did_open")?;
                let text = input.text.clone().unwrap_or_default();
                let doc = client
                    .did_open(target, input.language_id.as_deref(), text)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!(
                            "Opened `{}` (language={}, version={}).",
                            doc.relative_path, doc.language_id, doc.version
                        ),
                    }],
                    details_json: json!({
                        "op": "did_open",
                        "uri": doc.uri,
                        "relative_path": doc.relative_path,
                        "language_id": doc.language_id,
                        "version": doc.version,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::DidChange => {
                let target = input.target_uri_or_file("did_change")?;
                let text = input.text.clone().ok_or_else(|| {
                    LspError::InvalidArgument("LSP `did_change` requires `text`".to_owned())
                })?;
                let doc = client.did_change(target, text, input.version).await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!(
                            "Updated `{}` to version {}.",
                            doc.relative_path, doc.version
                        ),
                    }],
                    details_json: json!({
                        "op": "did_change",
                        "uri": doc.uri,
                        "relative_path": doc.relative_path,
                        "version": doc.version,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::Diagnostics => {
                let target = input.uri.as_deref().or(input.file.as_deref());
                let snapshots = client.diagnostics(target).await?;
                let mut lines = Vec::new();
                let mut total_errors = 0usize;
                let mut total_warnings = 0usize;
                for snap in &snapshots {
                    total_errors += snap.error_count;
                    total_warnings += snap.warning_count;
                    for diagnostic in &snap.diagnostics {
                        lines.push(diagnostic.format_line(&snap.relative_path));
                    }
                }
                let text = if lines.is_empty() {
                    "No diagnostics.".to_owned()
                } else {
                    lines.join("\n")
                };
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "op": "diagnostics",
                        "error_count": total_errors,
                        "warning_count": total_warnings,
                        "files": snapshots,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::Hover => {
                let target = input.target_uri_or_file("hover")?;
                let pos = input.position("hover")?;
                let hover = client.hover(target, pos).await?;
                let text = hover
                    .as_ref()
                    .map(|info| info.markdown.clone())
                    .filter(|markdown| !markdown.is_empty())
                    .unwrap_or_else(|| "No hover information.".to_owned());
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "op": "hover",
                        "hover": hover,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::Definition => {
                let target = input.target_uri_or_file("definition")?;
                let pos = input.position("definition")?;
                let locations = client.definition(target, pos).await?;
                let text = if locations.is_empty() {
                    "No definition found.".to_owned()
                } else {
                    locations
                        .iter()
                        .map(|location| {
                            format!(
                                "{}:{}:{}",
                                location.uri,
                                location.range.start.line + 1,
                                location.range.start.character + 1
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "op": "definition",
                        "locations": locations,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::References => {
                let target = input.target_uri_or_file("references")?;
                let pos = input.position("references")?;
                let include_decl = input.include_declaration.unwrap_or(true);
                let locations = client.references(target, pos, include_decl).await?;
                let text = if locations.is_empty() {
                    "No references found.".to_owned()
                } else {
                    locations
                        .iter()
                        .map(|location| {
                            format!(
                                "{}:{}:{}",
                                location.uri,
                                location.range.start.line + 1,
                                location.range.start.character + 1
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "op": "references",
                        "locations": locations,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::DocumentSymbols => {
                let target = input.target_uri_or_file("document_symbols")?;
                let symbols = client.document_symbols(target).await?;
                let count = match &symbols {
                    DocumentSymbolsResult::Hierarchical(items) => items.len(),
                    DocumentSymbolsResult::Flat(items) => items.len(),
                };
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Found {count} document symbol(s)."),
                    }],
                    details_json: json!({
                        "op": "document_symbols",
                        "count": count,
                        "symbols": symbols,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::WorkspaceSymbols => {
                let query = input.query.as_deref().unwrap_or("");
                let symbols = client.workspace_symbols(query).await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Found {} workspace symbol(s).", symbols.len()),
                    }],
                    details_json: json!({
                        "op": "workspace_symbols",
                        "count": symbols.len(),
                        "symbols": symbols,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::CodeAction => {
                let target = input.target_uri_or_file("code_action")?.to_owned();
                let range = input.range("code_action")?;
                let proposals = client.code_action(&target, range, input.only).await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!(
                            "Found {} validated code action proposal(s).",
                            proposals.len()
                        ),
                    }],
                    details_json: json!({
                        "op": "code_action",
                        "proposals": proposals,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::Rename => {
                let target = input.target_uri_or_file("rename")?;
                let pos = input.position("rename")?;
                let new_name = input.new_name.as_deref().ok_or_else(|| {
                    LspError::InvalidArgument("LSP `rename` requires `new_name`".to_owned())
                })?;
                let proposal = client.rename(target, pos, new_name).await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!(
                            "Validated immutable WorkspaceEditProposal touching {} file(s) ({} text edit(s)).",
                            proposal.touched_files.len(),
                            proposal.total_text_edits
                        ),
                    }],
                    details_json: json!({
                        "op": "rename",
                        "proposal": proposal,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            LspOp::Shutdown => Err(SdkError::Internal(
                "LSP `shutdown` reached client dispatch".to_owned(),
            )),
        }
    }
}
