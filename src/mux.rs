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

use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use oms_confinement::{ConfinedChild, ConfinementPolicy, spawn_confined};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    sync::{Mutex, Notify, oneshot},
};

use crate::{
    authority::LspServerPrincipal,
    error::LspError,
    framing::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, read_lsp_frame, write_lsp_frame},
    types::{
        CodeActionProposal, Diagnostic, DiagnosticsLedger, DocumentSymbol, FileDiagnosticsSnapshot,
        HoverInfo, Location, LocationLink, Position, PublishDiagnosticsParams, Range,
        RawWorkspaceEdit, SymbolInformation, WorkspaceEditProposal,
    },
    uri::{ContainedUri, WorkspaceRoot, infer_language_id},
};

/// Default per-request JSON-RPC timeout (15 seconds).
pub const DEFAULT_LSP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Sanitized environment allowlist passed to spawned language server subprocesses.
pub fn default_sanitized_lsp_env(workspace_dir: &Path) -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned()),
        (
            "HOME".to_owned(),
            workspace_dir.to_string_lossy().into_owned(),
        ),
        ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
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

/// Writethrough tracked state for an open workspace document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDocumentState {
    pub uri: String,
    pub relative_path: String,
    pub language_id: String,
    pub version: i64,
    pub text: String,
}

/// Document symbol response (hierarchical `DocumentSymbol` or flat `SymbolInformation`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "representation", content = "items", rename_all = "snake_case")]
pub enum DocumentSymbolsResult {
    Hierarchical(Vec<DocumentSymbol>),
    Flat(Vec<SymbolInformation>),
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

enum SupervisedProcess {
    Confined(Arc<Mutex<Option<ConfinedChild>>>),
    CleanEnv {
        child: Box<Mutex<Option<tokio::process::Child>>>,
        pgid: Option<u32>,
    },
    ExternalStreams,
}

type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;

struct SharedMuxState {
    workspace: WorkspaceRoot,
    pending: Mutex<HashMap<u64, oneshot::Sender<Result<Value, LspError>>>>,
    ledger: Mutex<DiagnosticsLedger>,
    diagnostics_notify: Notify,
    latched_fault: Mutex<Option<LatchedTransportFault>>,
}

/// Full-duplex LSP 3.17 `Content-Length` JSON-RPC 2.0 multiplexer with writethrough
/// document tracking, live [`DiagnosticsLedger`], and process-group supervision.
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

        let mut child = spawn_confined(&policy, args)?;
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

    /// Spawn a language server subprocess in a dedicated process group (`setpgid(0, 0)`)
    /// with a cleared, sanitized environment (`env_clear` + explicit allowlist) and
    /// optional [`LspServerPrincipal`] capability attenuation check.
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "public async signature that callers await"
    )]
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
        let program_path: PathBuf = program.as_ref().to_path_buf();

        let mut std_cmd = std::process::Command::new(&program_path);
        std_cmd
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear()
            .process_group(0);

        if workspace.as_path().is_dir() {
            std_cmd.current_dir(workspace.as_path());
        }
        for (key, value) in &config.allowed_env {
            std_cmd.env(key, value);
        }

        let mut cmd = tokio::process::Command::from(std_cmd);
        cmd.kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|error| {
            LspError::Io(format!(
                "failed spawning LSP server `{}`: {error}",
                program_path.display()
            ))
        })?;

        let pid = child.id();
        let stdin = child.stdin.take().ok_or_else(|| {
            LspError::TransportClosed("spawned LSP server missing piped stdin".to_owned())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            LspError::TransportClosed("spawned LSP server missing piped stdout".to_owned())
        })?;

        Ok(Self::from_parts(
            workspace,
            principal,
            config,
            Box::new(stdin),
            stdout,
            pid,
            SupervisedProcess::CleanEnv {
                child: Box::new(Mutex::new(Some(child))),
                pgid: pid,
            },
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
            latched_fault: Mutex::new(None),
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

    /// Return the current writethrough document version for a workspace file/URI, if open.
    pub async fn document_version(&self, uri_or_path: &str) -> Result<Option<i64>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let guard = self.open_docs.lock().await;
        Ok(guard.get(&contained.uri).map(|document| document.version))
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

    async fn check_latched_fault(&self) -> Result<(), LspError> {
        if let Some(ref fault) = *self.state.latched_fault.lock().await {
            return Err(fault.to_error());
        }
        Ok(())
    }

    /// Send a JSON-RPC 2.0 notification (`no id`) to the language server.
    pub async fn send_notification(&self, method: &str, params: Value) -> Result<(), LspError> {
        self.check_ready_for_io()?;
        self.check_latched_fault().await?;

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
        self.check_latched_fault().await?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.state.pending.lock().await.insert(id, tx);

        // Re-check latched fault after inserting into `pending` to avoid any race with reader exit.
        if let Some(ref fault) = *self.state.latched_fault.lock().await {
            self.state.pending.lock().await.remove(&id);
            return Err(fault.to_error());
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
                self.check_latched_fault().await?;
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

    /// 2. `did_open`: Validate URI containment, track document at initial version (or bump on reopen),
    ///    and send `textDocument/didOpen`.
    pub async fn did_open(
        &self,
        uri_or_path: &str,
        language_id: Option<&str>,
        text: String,
    ) -> Result<OpenDocumentState, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let lang = language_id.map_or_else(
            || infer_language_id(&contained.abs_path).to_owned(),
            str::to_owned,
        );

        let record = {
            let mut docs = self.open_docs.lock().await;
            let next_ver = docs
                .get(&contained.uri)
                .map_or(1, |prev| prev.version.saturating_add(1));
            let state = OpenDocumentState {
                uri: contained.uri.clone(),
                relative_path: contained.relative_path.clone(),
                language_id: lang.clone(),
                version: next_ver,
                text: text.clone(),
            };
            docs.insert(contained.uri.clone(), state.clone());
            state
        };

        self.send_notification(
            "textDocument/didOpen",
            json!({
                "textDocument": {
                    "uri": record.uri,
                    "languageId": record.language_id,
                    "version": record.version,
                    "text": record.text,
                }
            }),
        )
        .await?;

        Ok(record)
    }

    /// 3. `did_change`: Validate URI containment, advance monotonic writethrough document version,
    ///    update tracked text, and send `textDocument/didChange`.
    pub async fn did_change(
        &self,
        uri_or_path: &str,
        new_text: String,
        explicit_version: Option<i64>,
    ) -> Result<OpenDocumentState, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;

        let updated = {
            let mut docs = self.open_docs.lock().await;
            if let Some(prev) = docs.get(&contained.uri).cloned() {
                let next_ver = match explicit_version {
                    Some(requested) if requested > prev.version => requested,
                    Some(requested) => {
                        return Err(LspError::InvalidArgument(format!(
                            "did_change version {requested} must be strictly greater than current version {}",
                            prev.version
                        )));
                    }
                    None => prev.version.saturating_add(1),
                };
                let state = OpenDocumentState {
                    uri: prev.uri.clone(),
                    relative_path: prev.relative_path,
                    language_id: prev.language_id,
                    version: next_ver,
                    text: new_text,
                };
                docs.insert(prev.uri, state.clone());
                state
            } else {
                let Some(ver) = explicit_version else {
                    return Err(LspError::InvalidArgument(format!(
                        "document `{}` must be opened via `did_open` before `did_change`",
                        contained.relative_path
                    )));
                };
                if ver < 1 {
                    return Err(LspError::InvalidArgument(
                        "explicit document version must be >= 1".to_owned(),
                    ));
                }
                let state = OpenDocumentState {
                    uri: contained.uri.clone(),
                    relative_path: contained.relative_path,
                    language_id: infer_language_id(&contained.abs_path).to_owned(),
                    version: ver,
                    text: new_text,
                };
                docs.insert(contained.uri, state.clone());
                state
            }
        };

        self.send_notification(
            "textDocument/didChange",
            json!({
                "textDocument": {
                    "uri": updated.uri,
                    "version": updated.version,
                },
                "contentChanges": [{
                    "text": updated.text,
                }]
            }),
        )
        .await?;

        Ok(updated)
    }

    /// Wait until [`DiagnosticsLedger`] has recorded diagnostics for `uri_or_path`
    /// (with optional `min_version`), bounded by `timeout`.
    pub async fn wait_for_diagnostics(
        &self,
        uri_or_path: &str,
        min_version: Option<i64>,
        timeout: Duration,
    ) -> Result<Option<FileDiagnosticsSnapshot>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.state.diagnostics_notify.notified();
            {
                let ledger = self.state.ledger.lock().await;
                if let Some(snap) = ledger.get(&contained.uri) {
                    let version_ok = match (min_version, snap.version) {
                        (Some(min_v), Some(actual_v)) => actual_v >= min_v,
                        _ => true,
                    };
                    if version_ok {
                        return Ok(Some(snap.clone()));
                    }
                }
            }
            self.check_latched_fault().await?;
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let ledger = self.state.ledger.lock().await;
                return Ok(ledger.get(&contained.uri).cloned());
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "both a notification and an elapsed deadline re-check the ledger"
            )]
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }

    /// 4. `diagnostics`: Query the live [`DiagnosticsLedger`] (populated by `publishDiagnostics`
    ///    and `textDocument/diagnostic` pull queries when supported by the server).
    pub async fn diagnostics(
        &self,
        uri_or_path: Option<&str>,
    ) -> Result<Vec<FileDiagnosticsSnapshot>, LspError> {
        if let Some(target) = uri_or_path {
            let contained = self.workspace.resolve_contained(target)?;
            let supports_pull = self
                .init_state
                .lock()
                .await
                .as_ref()
                .is_some_and(|init| init.supports_pull_diagnostics);

            if supports_pull {
                if let Ok(resp) = self
                    .send_request(
                        "textDocument/diagnostic",
                        json!({
                            "textDocument": { "uri": contained.uri }
                        }),
                    )
                    .await
                {
                    if let Some(items_val) = resp.get("items") {
                        if let Ok(diags) =
                            serde_json::from_value::<Vec<Diagnostic>>(items_val.clone())
                        {
                            let doc_ver = self
                                .open_docs
                                .lock()
                                .await
                                .get(&contained.uri)
                                .map(|document| document.version);
                            let snap = self.state.ledger.lock().await.record(
                                contained.uri.clone(),
                                contained.relative_path.clone(),
                                doc_ver,
                                diags,
                            );
                            return Ok(vec![snap]);
                        }
                    }
                }
            } else {
                // Allow a brief non-blocking notification settle window if the document was just opened.
                let expected_ver = self
                    .open_docs
                    .lock()
                    .await
                    .get(&contained.uri)
                    .map(|document| document.version);
                let _ = self
                    .wait_for_diagnostics(&contained.uri, expected_ver, Duration::from_millis(100))
                    .await?;
            }

            let ledger = self.state.ledger.lock().await;
            let snap = ledger
                .get(&contained.uri)
                .cloned()
                .unwrap_or(FileDiagnosticsSnapshot {
                    uri: contained.uri,
                    relative_path: contained.relative_path,
                    version: None,
                    diagnostics: Vec::new(),
                    fresh_messages: Vec::new(),
                    error_count: 0,
                    warning_count: 0,
                    info_count: 0,
                    hint_count: 0,
                    update_seq: ledger.update_seq(),
                });
            Ok(vec![snap])
        } else {
            let ledger = self.state.ledger.lock().await;
            Ok(ledger.all_snapshots())
        }
    }

    /// 5. `hover`: Query `textDocument/hover` at 0-based `position`.
    pub async fn hover(
        &self,
        uri_or_path: &str,
        position: Position,
    ) -> Result<Option<HoverInfo>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let resp = self
            .send_request(
                "textDocument/hover",
                json!({
                    "textDocument": { "uri": contained.uri },
                    "position": position,
                }),
            )
            .await?;

        if resp.is_null() {
            return Ok(None);
        }
        let range = resp
            .get("range")
            .cloned()
            .and_then(|value| serde_json::from_value::<Range>(value).ok());
        let markdown = extract_hover_contents(resp.get("contents"));
        Ok(Some(HoverInfo { markdown, range }))
    }

    /// 6. `definition`: Query `textDocument/definition` and return workspace-validated locations.
    pub async fn definition(
        &self,
        uri_or_path: &str,
        position: Position,
    ) -> Result<Vec<Location>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let resp = self
            .send_request(
                "textDocument/definition",
                json!({
                    "textDocument": { "uri": contained.uri },
                    "position": position,
                }),
            )
            .await?;

        self.parse_locations_response(resp)
    }

    /// 7. `references`: Query `textDocument/references` and return locations.
    pub async fn references(
        &self,
        uri_or_path: &str,
        position: Position,
        include_declaration: bool,
    ) -> Result<Vec<Location>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let resp = self
            .send_request(
                "textDocument/references",
                json!({
                    "textDocument": { "uri": contained.uri },
                    "position": position,
                    "context": {
                        "includeDeclaration": include_declaration,
                    }
                }),
            )
            .await?;

        self.parse_locations_response(resp)
    }

    /// 8. `document_symbols`: Query `textDocument/documentSymbol`.
    pub async fn document_symbols(
        &self,
        uri_or_path: &str,
    ) -> Result<DocumentSymbolsResult, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let resp = self
            .send_request(
                "textDocument/documentSymbol",
                json!({
                    "textDocument": { "uri": contained.uri }
                }),
            )
            .await?;

        if resp.is_null() {
            return Ok(DocumentSymbolsResult::Hierarchical(Vec::new()));
        }
        let arr = resp.as_array().ok_or_else(|| {
            LspError::Protocol("documentSymbol response must be an array".to_owned())
        })?;
        if arr.is_empty() {
            return Ok(DocumentSymbolsResult::Hierarchical(Vec::new()));
        }
        if arr
            .first()
            .is_some_and(|first| first.get("selectionRange").is_some())
        {
            let syms: Vec<DocumentSymbol> = serde_json::from_value(resp).map_err(|error| {
                LspError::Protocol(format!("invalid DocumentSymbol[]: {error}"))
            })?;
            Ok(DocumentSymbolsResult::Hierarchical(syms))
        } else {
            let raw_syms: Vec<SymbolInformation> =
                serde_json::from_value(resp).map_err(|error| {
                    LspError::Protocol(format!("invalid SymbolInformation[]: {error}"))
                })?;
            let syms = self.filter_contained_symbols(raw_syms);
            Ok(DocumentSymbolsResult::Flat(syms))
        }
    }

    /// 9. `workspace_symbols`: Query `workspace/symbol`, filtering out any symbol whose
    ///    `location.uri` resolves outside the authorized workspace root.
    pub async fn workspace_symbols(&self, query: &str) -> Result<Vec<SymbolInformation>, LspError> {
        let resp = self
            .send_request("workspace/symbol", json!({ "query": query }))
            .await?;
        if resp.is_null() {
            return Ok(Vec::new());
        }
        let raw_syms = serde_json::from_value::<Vec<SymbolInformation>>(resp).map_err(|error| {
            LspError::Protocol(format!("invalid workspace/symbol response: {error}"))
        })?;
        Ok(self.filter_contained_symbols(raw_syms))
    }

    fn filter_contained_symbols(&self, syms: Vec<SymbolInformation>) -> Vec<SymbolInformation> {
        let mut out = Vec::with_capacity(syms.len());
        for mut sym in syms {
            if let Ok(contained) = self.workspace.resolve_contained(&sym.location.uri) {
                sym.location.uri = contained.uri;
                out.push(sym);
            }
        }
        out
    }

    /// 10. `code_action`: Query `textDocument/codeAction` and convert every embedded `WorkspaceEdit`
    ///     into a validated, immutable [`WorkspaceEditProposal`].
    ///
    /// Fails closed if ANY returned edit targets an outside-workspace URI or protected `.git/` path!
    pub async fn code_action(
        &self,
        uri_or_path: &str,
        range: Range,
        only_kinds: Option<Vec<String>>,
    ) -> Result<Vec<CodeActionProposal>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let file_diags = {
            let ledger = self.state.ledger.lock().await;
            ledger
                .get(&contained.uri)
                .map_or_default(|snapshot| snapshot.diagnostics.clone())
        };

        let mut context = serde_json::Map::new();
        context.insert("diagnostics".to_owned(), json!(file_diags));
        context.insert("triggerKind".to_owned(), json!(1));
        if let Some(only) = only_kinds {
            context.insert("only".to_owned(), json!(only));
        }

        let resp = self
            .send_request(
                "textDocument/codeAction",
                json!({
                    "textDocument": { "uri": contained.uri },
                    "range": range,
                    "context": context,
                }),
            )
            .await?;

        if resp.is_null() {
            return Ok(Vec::new());
        }
        let arr = resp
            .as_array()
            .ok_or_else(|| LspError::Protocol("codeAction response must be an array".to_owned()))?;

        let mut proposals = Vec::with_capacity(arr.len());
        for item in arr {
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("Untitled Code Action")
                .to_owned();
            let kind = item.get("kind").and_then(Value::as_str).map(str::to_owned);
            let is_preferred = item
                .get("isPreferred")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let edit_proposal = match item.get("edit") {
                Some(edit_val) if !edit_val.is_null() => {
                    let raw_edit: RawWorkspaceEdit = serde_json::from_value(edit_val.clone())
                        .map_err(|error| {
                            LspError::InvalidWorkspaceEdit(format!(
                                "invalid WorkspaceEdit in codeAction `{title}`: {error}"
                            ))
                        })?;
                    Some(WorkspaceEditProposal::from_raw(&self.workspace, &raw_edit)?)
                }
                _ => None,
            };

            let command = item
                .pointer("/command/command")
                .and_then(Value::as_str)
                .or_else(|| item.get("command").and_then(Value::as_str))
                .map(str::to_owned);

            proposals.push(CodeActionProposal {
                title,
                kind,
                is_preferred,
                edit_proposal,
                command,
            });
        }

        Ok(proposals)
    }

    /// 11. `rename`: Query `textDocument/rename` and return a validated, immutable
    ///     [`WorkspaceEditProposal`] without writing to disk.
    ///
    /// Fails closed if ANY target URI in the server's `WorkspaceEdit` escapes `workspace_root`
    /// (e.g. `file:///etc/passwd`, `~/.bashrc`, `../escape.rs`) or touches `.git/`!
    pub async fn rename(
        &self,
        uri_or_path: &str,
        position: Position,
        new_name: &str,
    ) -> Result<WorkspaceEditProposal, LspError> {
        let trimmed_name = new_name.trim();
        if trimmed_name.is_empty() {
            return Err(LspError::InvalidArgument(
                "rename `new_name` must not be empty".to_owned(),
            ));
        }
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let resp = self
            .send_request(
                "textDocument/rename",
                json!({
                    "textDocument": { "uri": contained.uri },
                    "position": position,
                    "newName": trimmed_name,
                }),
            )
            .await?;

        if resp.is_null() {
            return Ok(WorkspaceEditProposal {
                operations: Vec::new(),
                touched_files: Vec::new(),
                total_text_edits: 0,
            });
        }

        let raw_edit: RawWorkspaceEdit = serde_json::from_value(resp).map_err(|error| {
            LspError::InvalidWorkspaceEdit(format!("invalid WorkspaceEdit from rename: {error}"))
        })?;
        WorkspaceEditProposal::from_raw(&self.workspace, &raw_edit)
    }

    /// 12. `shutdown`: Send LSP `shutdown` request + `exit` notification, close stdin,
    ///     and terminate the entire supervised process group (`kill_tree`).
    pub async fn shutdown(&self) -> Result<(), LspError> {
        if !self.shut_down.swap(true, Ordering::SeqCst) {
            // Best-effort graceful LSP shutdown -> exit bounded by 1s before hard tree kill.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort graceful shutdown; the process tree is killed afterwards regardless"
            )]
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = oneshot::channel();
                self.state.pending.lock().await.insert(id, tx);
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
            SupervisedProcess::CleanEnv { child, pgid } => {
                if let Some(mut server) = child.lock().await.take() {
                    if let Some(group_id) = *pgid {
                        signal_process_group_kill(group_id);
                    }
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort kill; the server may already have exited"
                    )]
                    let _ = server.kill().await;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort reap; the server may already have been reaped"
                    )]
                    let _ = server.wait().await;
                }
            }
            SupervisedProcess::ExternalStreams => {}
        }
        Ok(())
    }

    fn parse_locations_response(&self, resp: Value) -> Result<Vec<Location>, LspError> {
        if resp.is_null() {
            return Ok(Vec::new());
        }
        let raw_locations: Vec<Location> = if resp.is_object() {
            let loc: Location = serde_json::from_value(resp)
                .map_err(|error| LspError::Protocol(format!("invalid Location object: {error}")))?;
            vec![loc]
        } else if let Some(arr) = resp.as_array() {
            if arr.is_empty() {
                Vec::new()
            } else if arr
                .first()
                .is_some_and(|first| first.get("targetUri").is_some())
            {
                let links: Vec<LocationLink> = serde_json::from_value(resp).map_err(|error| {
                    LspError::Protocol(format!("invalid LocationLink[]: {error}"))
                })?;
                links
                    .into_iter()
                    .map(|link| Location {
                        uri: link.target_uri,
                        range: link.target_selection_range,
                    })
                    .collect()
            } else {
                serde_json::from_value::<Vec<Location>>(resp)
                    .map_err(|error| LspError::Protocol(format!("invalid Location[]: {error}")))?
            }
        } else {
            return Err(LspError::Protocol(
                "unexpected definition/references response shape".to_owned(),
            ));
        };

        let mut validated = Vec::with_capacity(raw_locations.len());
        for loc in raw_locations {
            let ContainedUri { uri, .. } = self.workspace.resolve_contained(&loc.uri)?;
            validated.push(Location {
                uri,
                range: loc.range,
            });
        }
        Ok(validated)
    }
}

impl Drop for LspMuxClient {
    fn drop(&mut self) {
        match self.process {
            SupervisedProcess::Confined(ref slot) => {
                if let Ok(mut guard) = slot.try_lock() {
                    if let Some(ref mut child) = *guard {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort kill in Drop, which cannot report errors"
                        )]
                        let _ = child.start_kill_tree();
                    }
                }
            }
            SupervisedProcess::CleanEnv { ref child, pgid } => {
                if let Ok(mut guard) = child.try_lock() {
                    if let Some(ref mut server) = *guard {
                        if let Some(group_id) = pgid {
                            signal_process_group_kill(group_id);
                        }
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort kill in Drop, which cannot report errors"
                        )]
                        let _ = server.start_kill();
                    }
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

fn signal_process_group_kill(pgid: u32) {
    if pgid == 0 {
        return;
    }
    let target = format!("-{pgid}");
    for bin in ["/usr/bin/kill", "/bin/kill", "kill"] {
        if std::process::Command::new(bin)
            .args(["-s", "KILL", "--", &target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
        {
            return;
        }
    }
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

    *state.latched_fault.lock().await = Some(fault.clone());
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

fn extract_hover_contents(contents: Option<&Value>) -> String {
    let Some(val) = contents else {
        return String::new();
    };
    if let Some(text) = val.as_str() {
        return text.to_owned();
    }
    if let Some(obj) = val.as_object() {
        if let Some(value) = obj.get("value").and_then(Value::as_str) {
            if let Some(lang) = obj.get("language").and_then(Value::as_str) {
                return format!("```{lang}\n{value}\n```");
            }
            return value.to_owned();
        }
    }
    if let Some(arr) = val.as_array() {
        let parts: Vec<String> = arr
            .iter()
            .map(|item| extract_hover_contents(Some(item)))
            .filter(|part| !part.is_empty())
            .collect();
        return parts.join("\n\n");
    }
    String::new()
}
