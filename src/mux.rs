//! Async full-duplex LSP 3.17 `Content-Length` JSON-RPC 2.0 multiplexer (`LspMuxClient`).
//!
//! Features:
//! - Bounded `Content-Length` framing checked BEFORE allocation (`DEFAULT_MAX_FRAME_BYTES` = 16 MiB).
//! - Concurrent request/response ID correlation with bounded per-request timeouts.
//! - Asynchronous server notification ingestion (`textDocument/publishDiagnostics` -> [`DiagnosticsLedger`]).
//! - Writethrough open-document version & content tracking (`did_open` -> `did_change`).
//! - Fail-closed workspace URI containment BEFORE dispatching any request/notification to the server.
//! - Immutable [`WorkspaceEditProposal`] construction on `rename` & `code_action` rejecting any
//!   outside-workspace URI (`file:///etc/passwd`, `~/.bashrc`, `../escape.rs`) or protected `.git/` target.

mod diagnostics;
mod documents;
mod queries;

use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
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
    io::{AsyncRead, AsyncWrite, BufReader},
    sync::{Mutex, Notify, oneshot},
};

pub use self::{documents::OpenDocumentState, queries::DocumentSymbolsResult};
use crate::{
    authority::LspServerPrincipal,
    error::LspError,
    framing::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, read_lsp_frame, write_lsp_frame},
    types::{DiagnosticsLedger, PublishDiagnosticsParams},
    uri::WorkspaceRoot,
};

/// Default per-request JSON-RPC timeout (15 seconds).
pub const DEFAULT_LSP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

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

#[derive(Debug, Clone)]
enum LatchedTransportFault {
    FrameTooLarge {
        content_length: u64,
        max_frame_bytes: usize,
    },
    HeaderTooLarge {
        max_header_bytes: usize,
    },
    Framing(String),
    Closed(String),
}

impl LatchedTransportFault {
    fn to_error(&self) -> LspError {
        match self {
            Self::FrameTooLarge {
                content_length,
                max_frame_bytes,
            } => LspError::FrameTooLarge {
                content_length: *content_length,
                max_frame_bytes: *max_frame_bytes,
            },
            Self::HeaderTooLarge { max_header_bytes } => LspError::HeaderTooLarge {
                max_header_bytes: *max_header_bytes,
            },
            Self::Framing(msg) => LspError::Framing(msg.clone()),
            Self::Closed(msg) => LspError::TransportClosed(msg.clone()),
        }
    }

    fn from_lsp_error(err: &LspError) -> Self {
        match err {
            LspError::FrameTooLarge {
                content_length,
                max_frame_bytes,
            } => Self::FrameTooLarge {
                content_length: *content_length,
                max_frame_bytes: *max_frame_bytes,
            },
            LspError::HeaderTooLarge { max_header_bytes } => Self::HeaderTooLarge {
                max_header_bytes: *max_header_bytes,
            },
            LspError::Framing(msg) => Self::Framing(msg.clone()),
            other => Self::Closed(other.to_string()),
        }
    }
}

/// Nobody reads the error stream of the server. A pipe would fill up and block it.
const SERVER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Piped,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

/// The server process. The principal shares the slot to kill it on revocation. Dropping a child
/// kills its process tree.
enum SupervisedProcess {
    Confined(ChildSlot),
    CleanEnv(TreeSlot),
    ExternalStreams,
}

type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;

struct SharedMuxState {
    workspace: WorkspaceRoot,
    pending: Mutex<HashMap<u64, oneshot::Sender<Result<Value, LspError>>>>,
    ledger: Mutex<DiagnosticsLedger>,
    diagnostics_notify: Notify,
    /// Set once, when the reader ends.
    latched_fault: OnceLock<LatchedTransportFault>,
}

/// Full-duplex LSP 3.17 `Content-Length` JSON-RPC 2.0 multiplexer with writethrough
/// document tracking, live [`DiagnosticsLedger`], and process tree supervision.
pub struct LspMuxClient {
    workspace: WorkspaceRoot,
    principal: Option<Arc<LspServerPrincipal>>,
    config: LspClientConfig,
    writer: Arc<Mutex<Option<BoxAsyncWrite>>>,
    state: Arc<SharedMuxState>,
    open_docs: Mutex<BTreeMap<String, OpenDocumentState>>,
    init_state: Mutex<Option<LspInitializeResult>>,
    next_id: AtomicU64,
    shut_down: AtomicBool,
    pid: Option<u32>,
    process: SupervisedProcess,
    reader_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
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
        let writer_arc = Arc::new(Mutex::new(Some(writer)));
        let state = Arc::new(SharedMuxState {
            workspace: workspace.clone(),
            pending: Mutex::new(HashMap::new()),
            ledger: Mutex::new(DiagnosticsLedger::new()),
            diagnostics_notify: Notify::new(),
            latched_fault: OnceLock::new(),
        });

        let reader_state = Arc::clone(&state);
        let reader_writer = Arc::clone(&writer_arc);
        let max_header = config.max_header_bytes;
        let max_frame = config.max_frame_bytes;

        let handle = tokio::spawn(async move {
            run_reader_loop(reader, reader_writer, reader_state, max_header, max_frame).await;
        });

        Self {
            workspace,
            principal,
            config,
            writer: writer_arc,
            state,
            open_docs: Mutex::new(BTreeMap::new()),
            init_state: Mutex::new(None),
            next_id: AtomicU64::new(1),
            shut_down: AtomicBool::new(false),
            pid,
            process,
            reader_task: Mutex::new(Some(handle)),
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

    /// Whether the client can still send requests: it was not shut down or revoked, and the server
    /// has not closed the connection.
    pub(crate) fn is_usable(&self) -> bool {
        self.check_ready_for_io().is_ok() && self.check_latched_fault().is_ok()
    }

    fn check_latched_fault(&self) -> Result<(), LspError> {
        match self.state.latched_fault.get() {
            Some(fault) => Err(fault.to_error()),
            None => Ok(()),
        }
    }

    /// Send a JSON-RPC 2.0 notification (`no id`) to the language server.
    pub async fn send_notification(&self, method: &str, params: Value) -> Result<(), LspError> {
        self.check_ready_for_io()?;
        self.check_latched_fault()?;

        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });

        let max_frame = self.config.max_frame_bytes;
        let timeout = self.config.request_timeout;
        let mut writer_guard = self.writer.lock().await;
        let Some(ref mut writer) = *writer_guard else {
            return Err(LspError::TransportClosed(
                "LSP stdin pipe is closed".to_owned(),
            ));
        };

        tokio::time::timeout(timeout, write_lsp_frame(writer, &msg, max_frame))
            .await
            .map_err(|_| LspError::Timeout {
                method: method.to_owned(),
                timeout_ms: timeout_millis(timeout),
            })??;
        Ok(())
    }

    /// Send a JSON-RPC 2.0 request with a unique monotonic `id` and await its correlated response
    /// subject to `config.request_timeout`.
    pub async fn send_request(&self, method: &str, params: Value) -> Result<Value, LspError> {
        self.check_ready_for_io()?;
        self.check_latched_fault()?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.state.pending.lock().await.insert(id, tx);

        // Re-check latched fault after inserting into `pending` to avoid any race with reader exit.
        if let Err(error) = self.check_latched_fault() {
            self.state.pending.lock().await.remove(&id);
            return Err(error);
        }

        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let max_frame = self.config.max_frame_bytes;
        let timeout = self.config.request_timeout;

        let write_res = {
            let mut writer_guard = self.writer.lock().await;
            match *writer_guard {
                Some(ref mut writer) => {
                    tokio::time::timeout(timeout, write_lsp_frame(writer, &msg, max_frame)).await
                }
                None => Ok(Err(LspError::TransportClosed(
                    "LSP stdin pipe is closed".to_owned(),
                ))),
            }
        };

        match write_res {
            Err(_) => {
                self.state.pending.lock().await.remove(&id);
                return Err(LspError::Timeout {
                    method: method.to_owned(),
                    timeout_ms: timeout_millis(timeout),
                });
            }
            Ok(Err(err)) => {
                self.state.pending.lock().await.remove(&id);
                return Err(err);
            }
            Ok(Ok(())) => {}
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => {
                self.check_latched_fault()?;
                Err(LspError::TransportClosed(format!(
                    "LSP server closed while awaiting `{method}` response"
                )))
            }
            Err(_) => {
                self.state.pending.lock().await.remove(&id);
                Err(LspError::Timeout {
                    method: method.to_owned(),
                    timeout_ms: timeout_millis(timeout),
                })
            }
        }
    }

    // =========================================================================
    // 12 LSP 3.17 Operations
    // =========================================================================

    /// 1. `initialize`: Complete LSP `initialize` -> `initialized` handshake (idempotent).
    pub async fn initialize(&self) -> Result<LspInitializeResult, LspError> {
        if let Some(existing) = self.init_state.lock().await.clone() {
            return Ok(existing);
        }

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
                    "references": {},
                    "documentSymbol": {
                        "hierarchicalDocumentSymbolSupport": true
                    },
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

        let init_res = LspInitializeResult {
            server_name,
            server_version,
            capabilities,
            supports_pull_diagnostics,
        };
        *self.init_state.lock().await = Some(init_res.clone());
        Ok(init_res)
    }

    /// 12. `shutdown`: Send LSP `shutdown` request + `exit` notification, close stdin,
    ///     and terminate the entire supervised process tree (`kill_tree`).
    ///
    /// A server that was revoked or has closed the connection gets no request, because nothing
    /// would answer it.
    pub async fn shutdown(&self) -> Result<(), LspError> {
        let can_answer = self.is_usable();
        if !self.shut_down.swap(true, Ordering::SeqCst) && can_answer {
            // Best-effort graceful LSP shutdown -> exit bounded by 1s before hard tree kill.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort graceful shutdown; the process tree is killed afterwards regardless"
            )]
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = oneshot::channel();
                self.state.pending.lock().await.insert(id, tx);
                // The reader may have ended since the check above, and then answers nothing.
                if self.check_latched_fault().is_err() {
                    return;
                }
                let shutdown_req = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "shutdown",
                    "params": Value::Null,
                });
                if let Some(ref mut writer) = *self.writer.lock().await {
                    let _ =
                        write_lsp_frame(writer, &shutdown_req, self.config.max_frame_bytes).await;
                }
                let _ = rx.await;
                let exit_notif = json!({
                    "jsonrpc": "2.0",
                    "method": "exit",
                    "params": Value::Null,
                });
                if let Some(ref mut writer) = *self.writer.lock().await {
                    let _ = write_lsp_frame(writer, &exit_notif, self.config.max_frame_bytes).await;
                }
            })
            .await;
        }

        // Close stdin pipe.
        let _ = self.writer.lock().await.take();

        // Hard-terminate the entire supervised child process tree.
        self.kill_process_tree().await?;

        if let Some(handle) = self.reader_task.lock().await.take() {
            handle.abort();
        }
        Ok(())
    }

    /// Terminate the underlying language server process tree immediately.
    pub async fn kill_process_tree(&self) -> Result<(), LspError> {
        match &self.process {
            SupervisedProcess::Confined(slot) => {
                if let Some(mut child) = slot.lock().await.take() {
                    child.kill_tree().await.map_err(|error| {
                        LspError::Io(format!("ConfinedChild::kill_tree failed: {error}"))
                    })?;
                }
            }
            SupervisedProcess::CleanEnv(slot) => {
                if let Some(mut server) = slot.lock().await.take() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort kill; the server may already have exited"
                    )]
                    let _ = server.kill().await;
                }
            }
            SupervisedProcess::ExternalStreams => {}
        }
        Ok(())
    }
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
        if let Ok(mut guard) = self.reader_task.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "request timeouts are far below u64::MAX milliseconds"
)]
const fn timeout_millis(timeout: Duration) -> u64 {
    timeout.as_millis() as u64
}

async fn run_reader_loop<R>(
    reader: R,
    writer: Arc<Mutex<Option<BoxAsyncWrite>>>,
    state: Arc<SharedMuxState>,
    max_header_bytes: usize,
    max_frame_bytes: usize,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut buf_reader = BufReader::new(reader);
    let fault = loop {
        match read_lsp_frame(&mut buf_reader, max_header_bytes, max_frame_bytes).await {
            Ok(Some(msg)) => {
                let has_id = msg.get("id").is_some_and(|id| !id.is_null());
                let method = msg.get("method").and_then(Value::as_str).map(str::to_owned);

                match (has_id, method) {
                    // Server -> Client request: respond with `result: null` so server never deadlocks.
                    (true, Some(_server_method)) => {
                        let req_id = msg.get("id").cloned();
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": Value::Null,
                        });
                        if let Some(ref mut sink) = *writer.lock().await {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort reply; a broken transport surfaces through the reader"
                            )]
                            let _ = write_lsp_frame(sink, &reply, max_frame_bytes).await;
                        }
                    }

                    // Server -> Client response to a pending client request.
                    (true, None) => {
                        if let Some(id_num) = msg.get("id").and_then(parse_jsonrpc_u64_id) {
                            if let Some(tx) = state.pending.lock().await.remove(&id_num) {
                                let outcome = extract_jsonrpc_outcome(&msg);
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "the requester may have timed out and dropped the receiver"
                                )]
                                let _ = tx.send(outcome);
                            }
                        }
                    }

                    // Server -> Client notification.
                    (false, Some(notif_method)) => {
                        if notif_method == "textDocument/publishDiagnostics" {
                            if let Some(params_val) = msg.get("params").cloned() {
                                if let Ok(params) =
                                    serde_json::from_value::<PublishDiagnosticsParams>(params_val)
                                {
                                    if let Ok(contained) =
                                        state.workspace.resolve_contained(&params.uri)
                                    {
                                        state.ledger.lock().await.record(
                                            contained.uri,
                                            contained.relative_path,
                                            params.version,
                                            params.diagnostics,
                                        );
                                        state.diagnostics_notify.notify_waiters();
                                    }
                                }
                            }
                        }
                    }

                    (false, None) => {}
                }
            }
            Ok(None) => {
                break LatchedTransportFault::Closed("LSP server closed stdout (EOF)".to_owned());
            }
            Err(err) => {
                break LatchedTransportFault::from_lsp_error(&err);
            }
        }
    };

    let fault = state.latched_fault.get_or_init(|| fault);
    let drained: Vec<_> = state
        .pending
        .lock()
        .await
        .drain()
        .map(|(_, tx)| tx)
        .collect();
    for tx in drained {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the requester may have timed out and dropped the receiver"
        )]
        let _ = tx.send(Err(fault.to_error()));
    }
    state.diagnostics_notify.notify_waiters();
}

fn parse_jsonrpc_u64_id(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
}

fn extract_jsonrpc_outcome(msg: &Value) -> Result<Value, LspError> {
    if let Some(err_obj) = msg.get("error") {
        if !err_obj.is_null() {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or(-32603);
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown LSP JSON-RPC error")
                .to_owned();
            let data = err_obj.get("data").cloned();
            return Err(LspError::ServerRpc {
                code,
                message,
                data,
            });
        }
    }
    Ok(msg.get("result").cloned().unwrap_or(Value::Null))
}
