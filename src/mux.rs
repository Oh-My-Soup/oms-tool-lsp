//! Async full-duplex LSP 3.17 `Content-Length` JSON-RPC 2.0 multiplexer (`LspMuxClient`).
//!
//! Features:
//! - Bounded `Content-Length` framing checked BEFORE allocation (`DEFAULT_MAX_FRAME_BYTES` = 16 MiB).
//! - Concurrent request/response ID correlation with bounded per-request timeouts.
//! - Asynchronous server notification ingestion (`textDocument/publishDiagnostics` -> [`DiagnosticsLedger`](crate::DiagnosticsLedger)).
//! - Writethrough open-document version & content tracking (`did_open` -> `did_change`).
//! - Fail-closed workspace URI containment BEFORE dispatching any request/notification to the server.
//! - Immutable [`WorkspaceEditProposal`](crate::WorkspaceEditProposal) construction on `rename` & `code_action` rejecting any
//!   outside-workspace URI (`file:///etc/passwd`, `~/.bashrc`, `../escape.rs`) or protected `.git/` target.

mod connection;
mod diagnostics;
mod documents;
mod queries;
mod raw_request;

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use oms_confinement::{
    CHILD_LOCALE, ChildSlot, ConfinementPolicy, StdioConfig, StdioMode, TreeSlot,
    default_search_path, spawn_clean_env, spawn_confined_with_stdio,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    task::AbortHandle,
};

use self::connection::{BoxAsyncWrite, Connection, ConnectionFault};
pub(crate) use self::raw_request::{validate_raw_request_params, validate_reload_settings};
pub use self::{
    documents::OpenDocumentState,
    queries::DocumentSymbolsResult,
    raw_request::{
        DEFAULT_ALLOWED_RAW_LSP_METHODS, DENIED_RAW_LSP_METHODS, MAX_RAW_METHOD_LEN,
        MAX_RAW_REQUEST_PAYLOAD_BYTES, is_allowed_raw_lsp_method, validate_raw_lsp_method,
    },
};
use crate::{
    authority::LspServerPrincipal,
    error::LspError,
    framing::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES},
    types::{LspCapabilitiesSummary, LspClientState, LspClientStatus, LspReloadResult},
    uri::WorkspaceRoot,
};

/// Default per-request JSON-RPC timeout (15 seconds).
pub const DEFAULT_LSP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a server may take to end by itself before it is killed.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Sanitized environment allowlist passed to spawned language server subprocesses.
pub fn default_sanitized_lsp_env(workspace_dir: &Path) -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), default_search_path()),
        (
            "HOME".to_owned(),
            workspace_dir.to_string_lossy().into_owned(),
        ),
        ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
        ("LC_ALL".to_owned(), CHILD_LOCALE.to_owned()),
        ("TERM".to_owned(), "dumb".to_owned()),
    ]
}

/// Configuration for [`LspMuxClient`].
#[derive(Debug, Clone)]
pub struct LspClientConfig {
    pub request_timeout: Duration,
    pub max_header_bytes: usize,
    pub max_frame_bytes: usize,
    pub client_name: String,
    pub client_version: String,
    pub allowed_env: Vec<(String, String)>,
    /// Additional LSP method names permitted for [`LspMuxClient::raw_request`] beyond
    /// [`DEFAULT_ALLOWED_RAW_LSP_METHODS`] (still subject to [`DENIED_RAW_LSP_METHODS`]).
    pub extra_allowed_raw_methods: Vec<String>,
}

impl LspClientConfig {
    /// Construct a default [`LspClientConfig`] with sanitized env anchored at `workspace_dir`.
    pub fn for_workspace(workspace_dir: &Path) -> Self {
        Self {
            request_timeout: DEFAULT_LSP_REQUEST_TIMEOUT,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            client_name: "oms-tool-lsp".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            allowed_env: default_sanitized_lsp_env(workspace_dir),
            extra_allowed_raw_methods: Vec::new(),
        }
    }
}

/// Negotiated server metadata captured during LSP `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LspInitializeResult {
    pub server_name: Option<String>,
    pub server_version: Option<String>,
    pub capabilities: Value,
    pub supports_pull_diagnostics: bool,
}

/// Nobody reads the error stream of the server. A pipe would fill up and block it.
const SERVER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Piped,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

/// The server process. The principal shares the slot to kill it on revocation. Dropping a child
/// kills its process tree.
#[derive(Clone)]
enum SupervisedProcess {
    Confined(ChildSlot),
    CleanEnv(TreeSlot),
    ExternalStreams,
}

impl SupervisedProcess {
    /// The lock of the slot is held until the server is gone, so that a revocation at the same time
    /// does not report the end too early. If the kill fails, the child stays in the slot, and a
    /// revocation or the drop of the client tries again.
    async fn kill(&self) -> Result<(), LspError> {
        match self {
            Self::Confined(slot) => {
                let mut guard = slot.lock().await;
                if let Some(child) = guard.as_mut() {
                    child.kill_tree().await.map_err(kill_error)?;
                    *guard = None;
                }
            }
            Self::CleanEnv(slot) => {
                let mut guard = slot.lock().await;
                if let Some(tree) = guard.as_mut() {
                    tree.kill().await.map_err(kill_error)?;
                    *guard = None;
                }
            }
            Self::ExternalStreams => {}
        }
        Ok(())
    }
}

/// How far the handshake with the server has come.
enum Handshake {
    NotStarted,
    /// It was interrupted, so nobody knows what the server has received. A server takes `initialize`
    /// only once, so this one cannot be used any more.
    Interrupted,
    Done(LspInitializeResult),
}

/// Full-duplex LSP 3.17 `Content-Length` JSON-RPC 2.0 multiplexer with writethrough
/// document tracking, live [`DiagnosticsLedger`](crate::DiagnosticsLedger), and process tree supervision.
pub struct LspMuxClient {
    workspace: WorkspaceRoot,
    principal: Option<Arc<LspServerPrincipal>>,
    config: LspClientConfig,
    connection: Arc<Connection>,
    /// Held until a change is in line for the server, so that it gets the versions in their order. The
    /// record changes at that moment, because the change is sent even if the call is cancelled.
    open_docs: Mutex<BTreeMap<String, OpenDocumentState>>,
    /// Held during the handshake, so that calls at the same time wait for one.
    handshake: Mutex<Handshake>,
    shut_down: AtomicBool,
    pid: Option<u32>,
    process: SupervisedProcess,
    /// Runs [`Connection::run`], and kills the server after that.
    connection_task: AbortHandle,
}

impl LspMuxClient {
    /// Spawn a confined language server subprocess via [`oms_confinement::spawn_confined`]
    /// governed by an attenuated [`LspServerPrincipal`].
    pub async fn spawn_confined<I, S>(
        workspace_dir: impl AsRef<Path>,
        principal: Arc<LspServerPrincipal>,
        mut policy: ConfinementPolicy,
        args: I,
        config: LspClientConfig,
    ) -> Result<Self, LspError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        principal.check_active()?;
        let workspace = WorkspaceRoot::new(workspace_dir)?;

        // Enforce sanitized environment if caller left policy env empty.
        if policy.allowed_env.is_empty() {
            policy = policy.with_allowed_env(config.allowed_env.clone());
        }
        principal.validate_confinement_policy(&policy)?;

        let mut child = spawn_confined_with_stdio(&policy, args, SERVER_STDIO)?;
        let pid = child.id();
        let stdin = child.take_stdin().ok_or_else(|| {
            LspError::TransportClosed("confined LSP server missing piped stdin".to_owned())
        })?;
        let stdout = child.take_stdout().ok_or_else(|| {
            LspError::TransportClosed("confined LSP server missing piped stdout".to_owned())
        })?;

        let child_slot = Arc::new(Mutex::new(Some(child)));
        principal.attach_child(Arc::clone(&child_slot)).await?;

        Ok(Self::from_parts(
            workspace,
            Some(principal),
            config,
            Box::new(stdin),
            stdout,
            pid,
            SupervisedProcess::Confined(child_slot),
        ))
    }

    /// Spawn an unconfined language server subprocess as its own process tree
    /// (`setpgid(0, 0)`) with a cleared, sanitized environment (`env_clear` + explicit allowlist).
    ///
    /// Revoking `principal` kills the process tree. Without a principal only this client can.
    pub async fn spawn_clean_env<I, S>(
        workspace_dir: impl AsRef<Path>,
        program: impl AsRef<Path>,
        args: I,
        principal: Option<Arc<LspServerPrincipal>>,
        config: LspClientConfig,
    ) -> Result<Self, LspError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        if let Some(ref authority) = principal {
            authority.check_active()?;
        }
        let workspace = WorkspaceRoot::new(workspace_dir)?;
        let program_path = program.as_ref();
        let mut child = spawn_clean_env(
            program_path,
            args,
            workspace.as_path().is_dir().then_some(workspace.as_path()),
            &config.allowed_env,
            SERVER_STDIO,
        )
        .map_err(|error| {
            LspError::Io(format!(
                "failed spawning LSP server `{}`: {error}",
                program_path.display()
            ))
        })?;

        let pid = child.id();
        let stdin = child.take_stdin().ok_or_else(|| {
            LspError::TransportClosed("spawned LSP server missing piped stdin".to_owned())
        })?;
        let stdout = child.take_stdout().ok_or_else(|| {
            LspError::TransportClosed("spawned LSP server missing piped stdout".to_owned())
        })?;

        let tree_slot = Arc::new(Mutex::new(Some(child)));
        if let Some(authority) = &principal {
            authority
                .attach_unconfined_child(Arc::clone(&tree_slot))
                .await?;
        }

        Ok(Self::from_parts(
            workspace,
            principal,
            config,
            Box::new(stdin),
            stdout,
            pid,
            SupervisedProcess::CleanEnv(tree_slot),
        ))
    }

    /// Construct an [`LspMuxClient`] over arbitrary async streams (e.g. duplex memory pipes).
    pub fn from_streams<R, W>(
        workspace: WorkspaceRoot,
        reader: R,
        writer: W,
        principal: Option<Arc<LspServerPrincipal>>,
        config: LspClientConfig,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_parts(
            workspace,
            principal,
            config,
            Box::new(writer),
            reader,
            None,
            SupervisedProcess::ExternalStreams,
        )
    }

    fn from_parts<R>(
        workspace: WorkspaceRoot,
        principal: Option<Arc<LspServerPrincipal>>,
        config: LspClientConfig,
        writer: BoxAsyncWrite,
        reader: R,
        pid: Option<u32>,
        process: SupervisedProcess,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let (connection, messages) = Connection::new(workspace.clone(), config.max_frame_bytes);
        let connection = Arc::new(connection);
        let running = Arc::clone(&connection);
        let server = process.clone();
        let max_header_bytes = config.max_header_bytes;
        let reply_timeout = config.request_timeout;
        let connection_task = tokio::spawn(async move {
            let fault = running
                .run(reader, max_header_bytes, writer, messages, reply_timeout)
                .await;
            // Nobody can ask the server to end any more. On Windows, a write that ran out of time
            // also goes on until the server is gone.
            let fault = server.kill().await.map_or_else(
                |error| ConnectionFault::Closed(error.to_string()),
                |()| fault,
            );
            running.end(fault);
        })
        .abort_handle();

        Self {
            workspace,
            principal,
            config,
            connection,
            open_docs: Mutex::new(BTreeMap::new()),
            handshake: Mutex::new(Handshake::NotStarted),
            shut_down: AtomicBool::new(false),
            pid,
            process,
            connection_task,
        }
    }

    /// Authorized workspace root governing this client.
    pub fn workspace(&self) -> &WorkspaceRoot {
        &self.workspace
    }

    /// OS PID of the spawned language server, if backed by a child process.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Optional authority principal governing this client.
    pub fn principal(&self) -> Option<&Arc<LspServerPrincipal>> {
        self.principal.as_ref()
    }

    fn check_ready_for_io(&self) -> Result<(), LspError> {
        if let Some(ref authority) = self.principal {
            authority.check_active()?;
        }
        if self.shut_down.load(Ordering::SeqCst) {
            return Err(LspError::TransportClosed(
                "LSP client has already been shut down".to_owned(),
            ));
        }
        Ok(())
    }

    /// Whether the client can still send requests: it was not shut down or revoked, the server has
    /// not closed the connection, it reads its input, and no handshake was interrupted.
    pub(crate) fn is_usable(&self) -> bool {
        let is_interrupted = self
            .handshake
            .try_lock()
            .is_ok_and(|handshake| matches!(*handshake, Handshake::Interrupted));
        self.check_ready_for_io().is_ok() && self.connection.is_open() && !is_interrupted
    }

    /// Send a JSON-RPC 2.0 notification (`no id`) to the language server.
    pub async fn send_notification(&self, method: &str, params: Value) -> Result<(), LspError> {
        self.check_ready_for_io()?;
        self.connection
            .notify(method, params, self.config.request_timeout)
            .await
    }

    /// Send a JSON-RPC 2.0 request with a unique monotonic `id` and await its correlated response
    /// subject to `config.request_timeout`.
    pub async fn send_request(&self, method: &str, params: Value) -> Result<Value, LspError> {
        self.check_ready_for_io()?;
        self.connection
            .request(method, params, self.config.request_timeout)
            .await
    }

    // =========================================================================
    // 12 LSP 3.17 Operations
    // =========================================================================

    /// 1. `initialize`: Complete LSP `initialize` -> `initialized` handshake (idempotent).
    pub async fn initialize(&self) -> Result<LspInitializeResult, LspError> {
        let mut handshake = self.handshake.lock().await;
        match &*handshake {
            Handshake::Done(existing) => return Ok(existing.clone()),
            Handshake::Interrupted => {
                return Err(LspError::TransportClosed(
                    "the start of the language server was interrupted".to_owned(),
                ));
            }
            Handshake::NotStarted => {}
        }
        // It stays so if this call is cancelled.
        *handshake = Handshake::Interrupted;
        let result = self.perform_handshake().await;
        match &result {
            Ok(info) => *handshake = Handshake::Done(info.clone()),
            // The server refused, so it can be asked again.
            Err(LspError::ServerRpc { .. }) => *handshake = Handshake::NotStarted,
            Err(_) => {}
        }
        result
    }

    async fn perform_handshake(&self) -> Result<LspInitializeResult, LspError> {
        let root_uri = self.workspace.root_uri();
        let ws_name = self.workspace.as_path().file_name().map_or_else(
            || "workspace".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );

        let params = json!({
            "processId": std::process::id(),
            "clientInfo": {
                "name": self.config.client_name,
                "version": self.config.client_version,
            },
            "rootUri": root_uri,
            "workspaceFolders": [{
                "uri": self.workspace.root_uri(),
                "name": ws_name,
            }],
            "capabilities": {
                "textDocument": {
                    "synchronization": {
                        "didSave": true,
                        "willSave": false
                    },
                    "publishDiagnostics": {
                        "versionSupport": true,
                        "relatedInformation": true
                    },
                    "diagnostic": {
                        "dynamicRegistration": false
                    },
                    "hover": {
                        "contentFormat": ["markdown", "plaintext"]
                    },
                    "definition": {
                        "linkSupport": true
                    },
                    "typeDefinition": {
                        "linkSupport": true
                    },
                    "implementation": {
                        "linkSupport": true
                    },
                    "references": {},
                    "documentSymbol": {
                        "hierarchicalDocumentSymbolSupport": true
                    },
                    "formatting": {},
                    "codeAction": {
                        "codeActionLiteralSupport": {
                            "codeActionKind": {
                                "valueSet": ["quickfix", "refactor", "source"]
                            }
                        }
                    },
                    "rename": {
                        "prepareSupport": false
                    }
                },
                "workspace": {
                    "workspaceFolders": true,
                    "symbol": {},
                    "fileOperations": {
                        "willRename": true,
                        "didRename": true
                    },
                    "workspaceEdit": {
                        "documentChanges": true,
                        "resourceOperations": ["create", "rename", "delete"]
                    }
                }
            }
        });

        let result = self.send_request("initialize", params).await?;
        let capabilities = result
            .get("capabilities")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let supports_pull_diagnostics = capabilities
            .get("diagnosticProvider")
            .is_some_and(|provider| !provider.is_null() && provider != &Value::Bool(false));
        let server_name = result
            .pointer("/serverInfo/name")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let server_version = result
            .pointer("/serverInfo/version")
            .and_then(Value::as_str)
            .map(str::to_owned);

        self.send_notification("initialized", json!({})).await?;

        Ok(LspInitializeResult {
            server_name,
            server_version,
            capabilities,
            supports_pull_diagnostics,
        })
    }

    /// Return a point-in-time status snapshot without spawning or sending any RPC traffic.
    pub async fn status(&self) -> LspClientStatus {
        let (handshake_state, server_name, server_version) = match &*self.handshake.lock().await {
            Handshake::NotStarted => (LspClientState::NotInitialized, None, None),
            Handshake::Interrupted => (LspClientState::Interrupted, None, None),
            Handshake::Done(info) => (
                LspClientState::Ready,
                info.server_name.clone(),
                info.server_version.clone(),
            ),
        };
        let state = if self
            .principal
            .as_ref()
            .is_some_and(|authority| authority.is_revoked())
        {
            LspClientState::Revoked
        } else if self.shut_down.load(Ordering::SeqCst) {
            LspClientState::ShutDown
        } else if !self.connection.is_open() {
            LspClientState::Disconnected
        } else {
            handshake_state
        };

        let open_document_count = self.open_docs.lock().await.len();
        let (tracked_diagnostic_files, total_errors, total_warnings) = {
            let snapshots = self.connection.lock_diagnostics().ledger.all_snapshots();
            let mut errors: usize = 0;
            let mut warnings: usize = 0;
            for snap in &snapshots {
                errors = errors.saturating_add(snap.error_count);
                warnings = warnings.saturating_add(snap.warning_count);
            }
            (snapshots.len(), errors, warnings)
        };

        LspClientStatus {
            state,
            server_name,
            server_version,
            pid: self.pid,
            open_document_count,
            tracked_diagnostic_files,
            total_errors,
            total_warnings,
        }
    }

    /// Query the negotiated LSP server capabilities (initializing idempotently if needed).
    pub async fn capabilities(&self) -> Result<LspCapabilitiesSummary, LspError> {
        let init = self.initialize().await?;
        Ok(LspCapabilitiesSummary::from_initialize(
            init.server_name,
            init.server_version,
            init.capabilities,
        ))
    }

    /// Reload server workspace configuration and reconcile all open documents against disk.
    ///
    /// Validates `settings` against payload size, nesting depth, workspace path/URI containment,
    /// and configuration confinement before forwarding any configuration notification.
    ///
    /// For `rust-analyzer`, attempts `rust-analyzer/reloadWorkspace` first and falls back to
    /// `workspace/didChangeConfiguration` when the server replies `-32601` (Method Not Found).
    pub async fn reload(&self, settings: Option<Value>) -> Result<LspReloadResult, LspError> {
        if let Some(ref value) = settings {
            let payload_limit = MAX_RAW_REQUEST_PAYLOAD_BYTES.min(self.config.max_frame_bytes);
            validate_reload_settings(&self.workspace, value, payload_limit)?;
        }
        let init = self.initialize().await?;
        let is_rust_analyzer = init
            .server_name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case("rust-analyzer"));

        let method = if is_rust_analyzer {
            match self
                .send_request("rust-analyzer/reloadWorkspace", Value::Null)
                .await
            {
                Ok(_) => "rust-analyzer/reloadWorkspace".to_owned(),
                Err(LspError::ServerRpc { code: -32601, .. }) => {
                    self.send_notification(
                        "workspace/didChangeConfiguration",
                        json!({ "settings": settings.unwrap_or_else(|| json!({})) }),
                    )
                    .await?;
                    "workspace/didChangeConfiguration".to_owned()
                }
                Err(error) => return Err(error),
            }
        } else {
            self.send_notification(
                "workspace/didChangeConfiguration",
                json!({ "settings": settings.unwrap_or_else(|| json!({})) }),
            )
            .await?;
            "workspace/didChangeConfiguration".to_owned()
        };

        let reconciled = self.reconcile_open_documents_from_disk().await?;
        Ok(LspReloadResult {
            server_name: init.server_name,
            method,
            restarted: false,
            reconciled,
        })
    }

    /// 12. `shutdown`: Send LSP `shutdown` request + `exit` notification, close stdin,
    ///     and terminate the entire supervised process tree (`kill_tree`).
    ///
    /// A server that was revoked or has closed the connection gets no request, because nothing
    /// would answer it. Requests that still wait for an answer fail.
    pub async fn shutdown(&self) -> Result<(), LspError> {
        let can_answer = self.is_usable();
        if !self.shut_down.swap(true, Ordering::SeqCst) && can_answer {
            // Best-effort graceful LSP shutdown -> exit bounded by 1s before hard tree kill.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort graceful shutdown; the process tree is killed afterwards regardless"
            )]
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, async {
                self.connection
                    .request("shutdown", Value::Null, SHUTDOWN_TIMEOUT)
                    .await?;
                self.connection
                    .notify("exit", Value::Null, SHUTDOWN_TIMEOUT)
                    .await
            })
            .await;
        }

        // This also closes the input of the server.
        self.connection_task.abort();
        let killed = self.kill_process_tree().await;
        self.connection.end(ConnectionFault::Closed(
            "the language server was shut down".to_owned(),
        ));
        killed
    }

    /// Terminate the underlying language server process tree immediately. If that fails, a
    /// revocation or the drop of this client tries again.
    pub async fn kill_process_tree(&self) -> Result<(), LspError> {
        self.process.kill().await
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "signature that `map_err` needs"
)]
fn kill_error(error: io::Error) -> LspError {
    LspError::Io(format!("failed to kill the language server: {error}"))
}

impl Drop for LspMuxClient {
    fn drop(&mut self) {
        // The principal can outlive this client, so the child must leave the shared slot.
        match &self.process {
            SupervisedProcess::Confined(slot) => {
                if let Ok(mut guard) = slot.try_lock() {
                    drop(guard.take());
                }
            }
            SupervisedProcess::CleanEnv(slot) => {
                if let Ok(mut guard) = slot.try_lock() {
                    drop(guard.take());
                }
            }
            SupervisedProcess::ExternalStreams => {}
        }
        self.connection_task.abort();
    }
}
