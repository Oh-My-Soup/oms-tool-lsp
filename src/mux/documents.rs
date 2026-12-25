//! Open documents: what the server was told about them, their versions, and automatic
//! disk-to-overlay reconciliation (`didOpen` / versioned `didChange` / `didClose`).

use std::path::Path;

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{LspMuxClient, connection::QueuedMessage};
use crate::{
    error::LspError,
    position::resolve_symbol_position_in_text,
    types::{Position, ReconcileOutcome, ReconcileSummary},
    uri::infer_language_id,
};

/// The protocol counts versions with 32 bits. Servers end or ignore the change if one is larger.
const MAX_VERSION: i64 = i32::MAX as i64;

/// Hard cap on disk file size read during automatic disk reconciliation (4 MiB).
const MAX_RECONCILE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Writethrough tracked state for an open workspace document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDocumentState {
    pub uri: String,
    pub relative_path: String,
    pub language_id: String,
    pub version: i64,
    pub text: String,
    /// The [`DiagnosticsLedger::update_seq`](crate::DiagnosticsLedger::update_seq) when this version
    /// was put in line for the server. A report without a version that is not newer is about an older
    /// text.
    #[serde(skip)]
    pub(super) reports_before: u64,
    /// Deterministic hash of the file's on-disk contents when this version was opened/changed.
    /// When disk bytes still match this hash, an intentional in-memory overlay is preserved;
    /// when disk bytes diverge, automatic reconciliation pushes a versioned `didChange`.
    #[serde(skip)]
    pub(super) disk_hash: Option<u64>,
}

impl LspMuxClient {
    /// Return the current writethrough document version for a workspace file/URI, if open.
    pub async fn document_version(&self, uri_or_path: &str) -> Result<Option<i64>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let guard = self.open_docs.lock().await;
        Ok(guard.get(&contained.uri).map(|document| document.version))
    }

    /// 2. `did_open`: Validate URI containment, track document at initial version (or bump on reopen),
    ///    and send `textDocument/didOpen`.
    ///
    /// A document that is open already gets a `textDocument/didChange`, because a server may be told
    /// only once that it is open.
    pub async fn did_open(
        &self,
        uri_or_path: &str,
        language_id: Option<&str>,
        text: String,
    ) -> Result<OpenDocumentState, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let disk_hash = read_workspace_file_hash_best_effort(
            self.workspace.as_path(),
            &contained.relative_path,
            self.max_reconcile_bytes(),
        );
        let language_id = language_id
            .unwrap_or_else(|| infer_language_id(&contained.abs_path))
            .to_owned();
        let mut docs = self.open_docs.lock().await;
        let previous = docs.get(&contained.uri).cloned();
        let version_floor = previous.as_ref().map_or_else(
            || self.connection.closed_version_floor(&contained.uri),
            |open| open.version,
        );
        let mut document = OpenDocumentState {
            version: next_version(version_floor, None)?,
            uri: contained.uri,
            relative_path: contained.relative_path,
            language_id,
            text,
            reports_before: 0,
            disk_hash,
        };
        let (queued, opened_fresh) = match &previous {
            Some(open) if open.language_id == document.language_id => {
                (self.queue_change(&document).await?, false)
            }
            Some(open) => {
                self.queue_notification(
                    "textDocument/didClose",
                    json!({ "textDocument": { "uri": document.uri } }),
                )
                .await?;
                docs.remove(&document.uri);
                self.connection
                    .record_document_closed(&document.uri, open.version);
                (self.queue_open(&document).await?, true)
            }
            None => (self.queue_open(&document).await?, true),
        };
        document.reports_before = queued.reports_before();
        if opened_fresh {
            self.connection
                .clear_diagnostics_up_to(&document.uri, document.reports_before);
        }
        docs.insert(document.uri.clone(), document.clone());
        drop(docs);
        queued.written("textDocument/didOpen").await?;
        Ok(document)
    }

    /// 3. `did_change`: Validate URI containment, advance monotonic writethrough document version,
    ///    update tracked text, and send `textDocument/didChange`.
    ///
    /// With `explicit_version` the document need not be open. It is opened with that version then.
    pub async fn did_change(
        &self,
        uri_or_path: &str,
        new_text: String,
        explicit_version: Option<i64>,
    ) -> Result<OpenDocumentState, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let disk_hash = read_workspace_file_hash_best_effort(
            self.workspace.as_path(),
            &contained.relative_path,
            self.max_reconcile_bytes(),
        );
        let mut docs = self.open_docs.lock().await;
        let previous = docs.get(&contained.uri);
        if previous.is_none() && explicit_version.is_none() {
            return Err(LspError::InvalidArgument(format!(
                "document `{}` must be opened via `did_open` before `did_change`",
                contained.relative_path
            )));
        }
        let version_floor = previous.map_or_else(
            || self.connection.closed_version_floor(&contained.uri),
            |open| open.version,
        );
        let mut document = OpenDocumentState {
            version: next_version(version_floor, explicit_version)?,
            language_id: previous.map_or_else(
                || infer_language_id(&contained.abs_path).to_owned(),
                |open| open.language_id.clone(),
            ),
            uri: contained.uri,
            relative_path: contained.relative_path,
            text: new_text,
            reports_before: 0,
            disk_hash,
        };
        let was_open = previous.is_some();
        let queued = if was_open {
            self.queue_change(&document).await?
        } else {
            self.queue_open(&document).await?
        };
        document.reports_before = queued.reports_before();
        if !was_open {
            self.connection
                .clear_diagnostics_up_to(&document.uri, document.reports_before);
        }
        docs.insert(document.uri.clone(), document.clone());
        drop(docs);
        queued.written("textDocument/didChange").await?;
        Ok(document)
    }

    /// Close an open document (`textDocument/didClose`). Returns `true` if it was open.
    pub async fn did_close(&self, uri_or_path: &str) -> Result<bool, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let mut docs = self.open_docs.lock().await;
        let Some(closed_version) = docs.get(&contained.uri).map(|doc| doc.version) else {
            return Ok(false);
        };
        let queued = self
            .queue_notification(
                "textDocument/didClose",
                json!({ "textDocument": { "uri": contained.uri } }),
            )
            .await?;
        docs.remove(&contained.uri);
        self.connection
            .record_document_closed(&contained.uri, closed_version);
        drop(docs);
        queued.written("textDocument/didClose").await?;
        Ok(true)
    }

    /// Notify the language server that a document was saved (`textDocument/didSave`).
    pub async fn did_save(&self, uri_or_path: &str, text: Option<String>) -> Result<(), LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let params = match text {
            Some(saved_text) => json!({
                "textDocument": { "uri": contained.uri },
                "text": saved_text,
            }),
            None => json!({
                "textDocument": { "uri": contained.uri },
            }),
        };
        self.send_notification("textDocument/didSave", params).await
    }

    /// Reconcile a single workspace document from disk:
    /// - If unopened and present as a regular file on disk, sends `textDocument/didOpen` (version 1).
    /// - If already open and disk bytes changed externally since last sync, sends a versioned
    ///   `textDocument/didChange` with monotonically increasing version.
    /// - If previously backed by disk and deleted externally, sends `textDocument/didClose`.
    /// - If unopened and absent from disk (or if an in-memory overlay leads an unchanged disk file),
    ///   leaves state intact without error.
    pub async fn reconcile_file_from_disk(
        &self,
        uri_or_path: &str,
    ) -> Result<ReconcileOutcome, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let disk_text = read_workspace_file_bounded(
            self.workspace.as_path(),
            &contained.relative_path,
            self.max_reconcile_bytes(),
        )?;

        let mut docs = self.open_docs.lock().await;
        match (docs.get(&contained.uri).cloned(), disk_text) {
            (None, None) => Ok(ReconcileOutcome::NotOnDisk),
            (None, Some(text)) => {
                let disk_hash = Some(fnv1a_64(text.as_bytes()));
                let version_floor = self.connection.closed_version_floor(&contained.uri);
                let version = next_version(version_floor, None)?;
                let mut document = OpenDocumentState {
                    uri: contained.uri,
                    relative_path: contained.relative_path,
                    language_id: infer_language_id(&contained.abs_path).to_owned(),
                    version,
                    text,
                    reports_before: 0,
                    disk_hash,
                };
                let queued = self.queue_open(&document).await?;
                document.reports_before = queued.reports_before();
                self.connection
                    .clear_diagnostics_up_to(&document.uri, document.reports_before);
                let version = document.version;
                docs.insert(document.uri.clone(), document);
                drop(docs);
                queued.written("textDocument/didOpen").await?;
                Ok(ReconcileOutcome::Opened { version })
            }
            (Some(existing), Some(text)) => {
                let current_hash = fnv1a_64(text.as_bytes());
                if existing.disk_hash == Some(current_hash) {
                    return Ok(ReconcileOutcome::Unchanged);
                }
                if existing.text == text {
                    if let Some(entry) = docs.get_mut(&contained.uri) {
                        entry.disk_hash = Some(current_hash);
                    }
                    return Ok(ReconcileOutcome::Unchanged);
                }
                let next_ver = next_version(existing.version, None)?;
                let mut document = OpenDocumentState {
                    uri: existing.uri,
                    relative_path: existing.relative_path,
                    language_id: existing.language_id,
                    version: next_ver,
                    text,
                    reports_before: 0,
                    disk_hash: Some(current_hash),
                };
                let queued = self.queue_change(&document).await?;
                document.reports_before = queued.reports_before();
                let version = document.version;
                docs.insert(document.uri.clone(), document);
                drop(docs);
                queued.written("textDocument/didChange").await?;
                Ok(ReconcileOutcome::Changed { version })
            }
            (Some(existing), None) => {
                if existing.disk_hash.is_none() {
                    return Ok(ReconcileOutcome::Unchanged);
                }
                let queued = self
                    .queue_notification(
                        "textDocument/didClose",
                        json!({ "textDocument": { "uri": contained.uri } }),
                    )
                    .await?;
                docs.remove(&contained.uri);
                self.connection
                    .record_document_closed(&contained.uri, existing.version);
                drop(docs);
                queued.written("textDocument/didClose").await?;
                Ok(ReconcileOutcome::Closed)
            }
        }
    }

    /// Reconcile every currently open document against its on-disk content.
    pub async fn reconcile_open_documents_from_disk(&self) -> Result<ReconcileSummary, LspError> {
        let uris: Vec<String> = {
            let docs = self.open_docs.lock().await;
            docs.keys().cloned().collect()
        };
        let mut summary = ReconcileSummary::default();
        for uri in uris {
            match self.reconcile_file_from_disk(&uri).await? {
                ReconcileOutcome::Opened { .. } | ReconcileOutcome::Changed { .. } => {
                    summary.updated_count = summary.updated_count.saturating_add(1);
                }
                ReconcileOutcome::Closed => {
                    summary.closed_count = summary.closed_count.saturating_add(1);
                }
                ReconcileOutcome::Unchanged | ReconcileOutcome::NotOnDisk => {
                    summary.unchanged_count = summary.unchanged_count.saturating_add(1);
                }
            }
        }
        Ok(summary)
    }

    /// Reconcile `uri_or_path` from disk and resolve `symbol_spec` (`symbol` or `symbol#N`) on
    /// optional 1-based `one_based_line` into a 0-based UTF-16 LSP [`Position`].
    pub async fn resolve_symbol_position(
        &self,
        uri_or_path: &str,
        one_based_line: Option<u32>,
        symbol_spec: &str,
    ) -> Result<Position, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        self.reconcile_file_from_disk(&contained.uri).await?;
        let text = {
            let docs = self.open_docs.lock().await;
            docs.get(&contained.uri).map(|doc| doc.text.clone())
        };
        let text = text.ok_or_else(|| {
            LspError::InvalidArgument(format!(
                "cannot resolve symbol `{symbol_spec}`: `{}` is neither open nor present on disk",
                contained.relative_path
            ))
        })?;
        resolve_symbol_position_in_text(&text, one_based_line, symbol_spec)
    }

    fn max_reconcile_bytes(&self) -> usize {
        self.config
            .max_frame_bytes
            .saturating_sub(4096)
            .clamp(64, MAX_RECONCILE_FILE_BYTES)
    }

    async fn queue_notification(
        &self,
        method: &str,
        params: Value,
    ) -> Result<QueuedMessage<'_>, LspError> {
        self.check_ready_for_io()?;
        self.connection
            .queue_notification(method, params, self.config.request_timeout)
            .await
    }

    async fn queue_open(
        &self,
        document: &OpenDocumentState,
    ) -> Result<QueuedMessage<'_>, LspError> {
        self.queue_notification(
            "textDocument/didOpen",
            json!({
                "textDocument": {
                    "uri": document.uri,
                    "languageId": document.language_id,
                    "version": document.version,
                    "text": document.text,
                }
            }),
        )
        .await
    }

    async fn queue_change(
        &self,
        document: &OpenDocumentState,
    ) -> Result<QueuedMessage<'_>, LspError> {
        self.queue_notification(
            "textDocument/didChange",
            json!({
                "textDocument": {
                    "uri": document.uri,
                    "version": document.version,
                },
                "contentChanges": [{
                    "text": document.text,
                }]
            }),
        )
        .await
    }
}

/// The requested version, or the one strictly after `current_floor`.
fn next_version(current_floor: i64, requested: Option<i64>) -> Result<i64, LspError> {
    let version = requested.unwrap_or(current_floor.saturating_add(1));
    if version <= current_floor {
        return Err(LspError::InvalidArgument(format!(
            "did_change version {version} must be strictly greater than current version {current_floor}"
        )));
    }
    if version > MAX_VERSION {
        return Err(LspError::InvalidArgument(format!(
            "document version {version} must not be greater than {MAX_VERSION}"
        )));
    }
    Ok(version)
}

fn read_workspace_file_bounded(
    workspace_dir: &Path,
    relative_path: &str,
    max_bytes: usize,
) -> Result<Option<String>, LspError> {
    if relative_path.is_empty() {
        return Ok(None);
    }
    let root = match ConfinedRoot::open(workspace_dir) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        Err(error) => {
            return Err(LspError::Io(format!(
                "failed opening confined workspace `{}`: {error}",
                workspace_dir.display()
            )));
        }
    };
    let stat = match root.stat_entry(relative_path) {
        Ok(entry) => entry,
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        Err(FsSafeError::SymlinkBlocked { .. } | FsSafeError::PathTraversal { .. }) => {
            return Err(LspError::OutsideWorkspace {
                target: relative_path.to_owned(),
                reason: "symlink or traversal blocked during disk reconciliation".to_owned(),
            });
        }
        Err(error) => {
            return Err(LspError::Io(format!(
                "failed inspecting `{relative_path}` for disk reconciliation: {error}"
            )));
        }
    };
    if stat.kind != EntryKind::File {
        return Ok(None);
    }
    let bounded = match root.read_file_bounded(relative_path, max_bytes) {
        Ok(read) => read,
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        Err(FsSafeError::SymlinkBlocked { .. }) => {
            return Err(LspError::OutsideWorkspace {
                target: relative_path.to_owned(),
                reason: "symlink blocked during disk reconciliation".to_owned(),
            });
        }
        Err(error) => {
            return Err(LspError::Io(format!(
                "failed reading `{relative_path}` for disk reconciliation: {error}"
            )));
        }
    };
    if bounded.truncated {
        return Err(LspError::FrameTooLarge {
            content_length: bounded.total_size_bytes,
            max_frame_bytes: max_bytes,
        });
    }
    let text = String::from_utf8(bounded.bytes).map_err(|error| {
        LspError::InvalidArgument(format!(
            "workspace file `{relative_path}` is not valid UTF-8: {error}"
        ))
    })?;
    Ok(Some(text))
}

fn read_workspace_file_hash_best_effort(
    workspace_dir: &Path,
    relative_path: &str,
    max_bytes: usize,
) -> Option<u64> {
    read_workspace_file_bounded(workspace_dir, relative_path, max_bytes)
        .ok()
        .flatten()
        .map(|text| fnv1a_64(text.as_bytes()))
}

/// Deterministic 64-bit FNV-1a hash for fast change detection between disk reads.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::{
        error::LspError,
        mux::{LspClientConfig, LspMuxClient},
        uri::WorkspaceRoot,
    };

    #[tokio::test]
    async fn did_close_and_reconcile_preserve_open_doc_when_queueing_fails() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file_path = tmp.path().join("doc.rs");
        std::fs::write(&file_path, "pub fn keep() {}\n").expect("write doc.rs");

        let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");
        let (client_read, server_write) = tokio::io::duplex(4096);
        let (client_write, mut server_read) = tokio::io::duplex(4096);

        let mut cfg = LspClientConfig::for_workspace(tmp.path());
        cfg.request_timeout = Duration::from_millis(200);
        let client = LspMuxClient::from_streams(ws, client_read, client_write, None, cfg);

        // Drain the initial didOpen written by reconcile_file_from_disk.
        let drain_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let bytes_read = tokio::io::AsyncReadExt::read(&mut server_read, &mut buf)
                .await
                .expect("drain didOpen");
            assert!(bytes_read > 0);
            server_read
        });
        client
            .reconcile_file_from_disk("doc.rs")
            .await
            .expect("initial open succeeds");
        let server_read = drain_task.await.expect("drain task");
        assert_eq!(client.document_version("doc.rs").await.unwrap(), Some(1));

        // Drop server streams so subsequent queueing fails with TransportClosed.
        drop(server_write);
        drop(server_read);
        tokio::task::yield_now().await;

        let close_err = client
            .did_close("doc.rs")
            .await
            .expect_err("did_close must fail when transport is closed");
        assert!(
            matches!(close_err, LspError::TransportClosed(_)),
            "unexpected error: {close_err:?}"
        );
        assert_eq!(
            client.document_version("doc.rs").await.unwrap(),
            Some(1),
            "open_docs must retain document when didClose was not queued"
        );

        // Delete file on disk: reconcile_file_from_disk tries to queue didClose and fails,
        // so open_docs must STILL retain the document!
        std::fs::remove_file(&file_path).expect("remove doc.rs");
        let reconcile_err = client
            .reconcile_file_from_disk("doc.rs")
            .await
            .expect_err("reconcile_file_from_disk must fail when didClose cannot be queued");
        assert!(
            matches!(reconcile_err, LspError::TransportClosed(_)),
            "unexpected error: {reconcile_err:?}"
        );
        assert_eq!(
            client.document_version("doc.rs").await.unwrap(),
            Some(1),
            "open_docs must retain document when reconcile didClose was not queued"
        );
    }

    #[tokio::test]
    async fn did_close_preserves_open_doc_when_principal_is_revoked() {
        use std::sync::Arc;

        use oms_contracts::{AuthorizationDomain, SessionId};
        use oms_kernel::ResourceScope;

        use crate::authority::{
            LSP_SERVER_PROGRAM_HANDLE, LspServerPrincipal, required_lsp_server_capabilities,
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let file_path = tmp.path().join("revoked.rs");
        std::fs::write(&file_path, "pub fn ok() {}\n").expect("write revoked.rs");

        let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");
        let (client_read, _server_write) = tokio::io::duplex(4096);
        let (client_write, mut server_read) = tokio::io::duplex(4096);

        let requested = required_lsp_server_capabilities(ResourceScope::Single(1));
        let mut parent = requested;
        parent.flags.delegate = true;
        let domain = AuthorizationDomain::new("oms-tool-lsp-doc-test").expect("domain");
        let principal = Arc::new(
            LspServerPrincipal::attenuate(
                LSP_SERVER_PROGRAM_HANDLE,
                SessionId::initial(),
                domain,
                parent,
                requested,
            )
            .expect("attenuate"),
        );

        let client = LspMuxClient::from_streams(
            ws,
            client_read,
            client_write,
            Some(Arc::clone(&principal)),
            LspClientConfig::for_workspace(tmp.path()),
        );

        let drain_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let bytes_read = tokio::io::AsyncReadExt::read(&mut server_read, &mut buf)
                .await
                .expect("drain didOpen");
            assert!(bytes_read > 0);
            server_read
        });
        client
            .reconcile_file_from_disk("revoked.rs")
            .await
            .expect("open succeeds");
        let _server_read = drain_task.await.expect("drain task");
        assert_eq!(
            client.document_version("revoked.rs").await.unwrap(),
            Some(1)
        );

        principal.revoke_parent().await.expect("revoke");

        let close_err = client
            .did_close("revoked.rs")
            .await
            .expect_err("revoked did_close must fail");
        assert!(matches!(close_err, LspError::Revoked { .. }));
        assert_eq!(
            client.document_version("revoked.rs").await.unwrap(),
            Some(1),
            "open_docs must retain document when revoked did_close fails before queueing"
        );

        std::fs::remove_file(&file_path).expect("remove revoked.rs");
        let reconcile_err = client
            .reconcile_file_from_disk("revoked.rs")
            .await
            .expect_err("revoked reconcile didClose must fail");
        assert!(matches!(reconcile_err, LspError::Revoked { .. }));
        assert_eq!(
            client.document_version("revoked.rs").await.unwrap(),
            Some(1),
            "open_docs must retain document when revoked reconcile didClose fails before queueing"
        );
    }
}
