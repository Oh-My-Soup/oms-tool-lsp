//! Slot 3 `LspTool` (`oms_sdk::Tool`) exposing the 12 LSP 3.17 multiplexer operations
//! with transitive capability attenuation, per-session server isolation, fail-closed
//! workspace URI containment, and immutable [`crate::types::WorkspaceEditProposal`]s.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_confinement::ConfinementPolicy;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, ContentBlock, FsConstraints, MountMode,
    ResourceHandleId, SchedulingClass, SessionId, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput,
};
use oms_kernel::{AuthorityLayers, CapabilitySet, ResourceScope};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Mutex;

use crate::{
    authority::{
        LSP_SERVER_PROGRAM_HANDLE, LspServerPrincipal, WORKSPACE_ROOT_HANDLE,
        admit_lsp_capabilities, capability_set_from_specs, required_lsp_server_capabilities,
    },
    error::LspError,
    framing::DEFAULT_MAX_FRAME_BYTES,
    mux::{DEFAULT_LSP_REQUEST_TIMEOUT, DocumentSymbolsResult, LspClientConfig, LspMuxClient},
    types::{Position, Range},
};

/// Canonical tool identifier advertised by [`LspTool`].
pub const LSP_TOOL_ID: &str = "lsp";

/// Execution backend mode for language server subprocesses spawned by [`LspTool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LspExecutionMode {
    /// Clean-environment process-group spawn (`env_clear` + sanitized allowlist + `setpgid(0, 0)`).
    #[default]
    CleanEnvProcess,
    /// Fail-closed Linux Landlock + seccomp-BPF confinement via `oms_confinement::spawn_confined`
    /// with whole-tree `ConfinedChild::kill_tree` cleanup.
    OsConfined,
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
            request_timeout: DEFAULT_LSP_REQUEST_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            execution_mode: LspExecutionMode::CleanEnvProcess,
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

    /// Set execution mode (`CleanEnvProcess` or `OsConfined`).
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
    fn target_uri_or_file(&self, op_name: &str) -> Result<&str, LspError> {
        self.uri.as_deref().or(self.file.as_deref()).ok_or_else(|| {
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

/// Slot 3 LSP 3.17 multiplexer tool (`oms_sdk::Tool`).
pub struct LspTool {
    config: LspToolConfig,
    sessions: Mutex<BTreeMap<SessionId, Arc<LspMuxClient>>>,
}

impl LspTool {
    /// Construct a new [`LspTool`] with `config`.
    pub fn new(config: LspToolConfig) -> Self {
        Self {
            config,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Construct an [`LspTool`] pre-seeded with an existing [`LspMuxClient`] for `session_id`.
    pub fn with_seeded_client(
        config: LspToolConfig,
        session_id: SessionId,
        client: Arc<LspMuxClient>,
    ) -> Self {
        let mut map = BTreeMap::new();
        map.insert(session_id, client);
        Self {
            config,
            sessions: Mutex::new(map),
        }
    }

    /// Borrow the tool configuration.
    pub fn config(&self) -> &LspToolConfig {
        &self.config
    }

    /// Shut down and terminate all active per-session language server subprocesses.
    pub async fn shutdown_all(&self) {
        let drained: Vec<Arc<LspMuxClient>> = {
            let mut guard = self.sessions.lock().await;
            let vals = guard.values().cloned().collect();
            guard.clear();
            vals
        };
        for client in drained {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort shutdown of every session; one failure must not stop the rest"
            )]
            let _ = client.shutdown().await;
        }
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

    async fn get_or_spawn_client(
        &self,
        invocation: &ToolInvocation,
    ) -> Result<Arc<LspMuxClient>, LspError> {
        let principal_opt = self.authorize_invocation(invocation)?;

        let mut guard = self.sessions.lock().await;
        if let Some(existing) = guard.get(&invocation.session_id) {
            if let Some(existing_principal) = existing.principal() {
                existing_principal.check_active()?;
            }
            return Ok(Arc::clone(existing));
        }

        let program = self.config.server_program.as_ref().ok_or_else(|| {
            LspError::InvalidArgument(
                "no LSP server binary configured on LspToolConfig (`--server-bin`)".to_owned(),
            )
        })?;

        let mut client_cfg = LspClientConfig::for_workspace(&self.config.workspace_dir);
        client_cfg.request_timeout = self.config.request_timeout;
        client_cfg.max_frame_bytes = self.config.max_frame_bytes;

        let client = match self.config.execution_mode {
            LspExecutionMode::CleanEnvProcess => {
                LspMuxClient::spawn_clean_env(
                    &self.config.workspace_dir,
                    program,
                    &self.config.server_args,
                    principal_opt,
                    client_cfg,
                )
                .await?
            }
            LspExecutionMode::OsConfined => {
                let principal = if let Some(principal) = principal_opt {
                    principal
                } else {
                    // Mint a least-privilege read+spawn principal for confined execution.
                    let mut parent_flags = oms_kernel::CapFlags::empty();
                    parent_flags.fs_read = true;
                    parent_flags.process_spawn = true;
                    parent_flags.delegate = true;
                    let parent_caps = CapabilitySet {
                        flags: parent_flags,
                        resource_scope: self.config.workspace_scope,
                        secret_scope: ResourceScope::Empty,
                    };
                    let auth_domain = AuthorizationDomain::new(format!(
                        "oms-tool-lsp-s{}",
                        invocation.session_id.as_u64()
                    ))
                    .map_err(|error| LspError::InvalidArgument(error.to_string()))?;
                    Arc::new(LspServerPrincipal::attenuate_for_workspace(
                        "lsp-server",
                        invocation.session_id,
                        auth_domain,
                        parent_caps,
                        self.config.workspace_scope,
                    )?)
                };
                let mut policy = ConfinementPolicy::new(program, principal.auth_domain.as_str())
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
                    &self.config.server_args,
                    client_cfg,
                )
                .await?
            }
        };

        let arc = Arc::new(client);
        guard.insert(invocation.session_id, Arc::clone(&arc));
        Ok(arc)
    }
}

#[async_trait]
impl Tool for LspTool {
    #[expect(
        clippy::expect_used,
        reason = "both resource handle ids are fixed crate constants that pass validation"
    )]
    fn descriptor(&self) -> ToolDescriptor {
        let lsp_handle =
            ResourceHandleId::new(LSP_SERVER_PROGRAM_HANDLE).expect("static handle valid");
        let root_handle =
            ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).expect("static handle valid");

        ToolDescriptor {
            tool_id: LSP_TOOL_ID.to_owned(),
            description: "Query a workspace-confined LSP 3.17 language server (`initialize`, `did_open`, `did_change`, `diagnostics`, `hover`, `definition`, `references`, `document_symbols`, `workspace_symbols`, `code_action`, `rename`, `shutdown`). `rename` and `code_action` return immutable validated `WorkspaceEditProposal`s without mutating disk."
                .to_owned(),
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
                        "description": "Optional LSP languageId for `did_open`."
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
            required_capabilities: vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![lsp_handle],
                    allow_network: false,
                },
                CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::Delegate {
                    max_depth: 1,
                    delegatable: vec![CapabilitySpec::FsRead {
                        root_handle,
                        subpath: None,
                        constraints: FsConstraints::default(),
                    }],
                },
            ],
        }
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

        let input: LspToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid LSP tool arguments: {error}"))
            })?;

        if input.op == LspOp::Shutdown {
            self.authorize_invocation(&invocation)?;
            let existing = self.sessions.lock().await.remove(&invocation.session_id);
            if let Some(client) = existing {
                client.shutdown().await?;
            }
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

        let client = self.get_or_spawn_client(&invocation).await?;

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
