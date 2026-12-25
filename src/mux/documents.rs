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
        let previous = docs.get(&contained.uri);
        let mut document = OpenDocumentState {
            version: next_version(previous, None)?,
            uri: contained.uri,
            relative_path: contained.relative_path,
            language_id,
            text,
            reports_before: 0,
            disk_hash,
        };
        let queued = match previous {
            Some(open) if open.language_id == document.language_id => {
                self.queue_change(&document).await?
            }
            Some(_) => {
                self.queue_notification(
                    "textDocument/didClose",
                    json!({ "textDocument": { "uri": document.uri } }),
                )
                .await?;
                docs.remove(&document.uri);
                self.queue_open(&document).await?
            }
            None => self.queue_open(&document).await?,
        };
        document.reports_before = self.connection.lock_ledger().update_seq();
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
        let mut document = OpenDocumentState {
            version: next_version(previous, explicit_version)?,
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
        let queued = if previous.is_some() {
            self.queue_change(&document).await?
        } else {
            self.queue_open(&document).await?
        };
        document.reports_before = self.connection.lock_ledger().update_seq();
        docs.insert(document.uri.clone(), document.clone());
        drop(docs);
        queued.written("textDocument/didChange").await?;
        Ok(document)
    }

    /// Close an open document (`textDocument/didClose`). Returns `true` if it was open.
    pub async fn did_close(&self, uri_or_path: &str) -> Result<bool, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let mut docs = self.open_docs.lock().await;
        if docs.remove(&contained.uri).is_none() {
            return Ok(false);
        }
        let queued = self
            .queue_notification(
                "textDocument/didClose",
                json!({ "textDocument": { "uri": contained.uri } }),
            )
            .await?;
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
                let mut document = OpenDocumentState {
                    uri: contained.uri,
                    relative_path: contained.relative_path,
                    language_id: infer_language_id(&contained.abs_path).to_owned(),
                    version: 1,
                    text,
                    reports_before: 0,
                    disk_hash,
                };
                let queued = self.queue_open(&document).await?;
                document.reports_before = self.connection.lock_ledger().update_seq();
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
                let next_ver = next_version(Some(&existing), None)?;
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
                document.reports_before = self.connection.lock_ledger().update_seq();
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
                docs.remove(&contained.uri);
                let queued = self
                    .queue_notification(
                        "textDocument/didClose",
                        json!({ "textDocument": { "uri": contained.uri } }),
                    )
                    .await?;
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

/// The requested version, or the one after `previous`.
fn next_version(
    previous: Option<&OpenDocumentState>,
    requested: Option<i64>,
) -> Result<i64, LspError> {
    let current = previous.map_or(0, |open| open.version);
    let version = requested.unwrap_or(current.saturating_add(1));
    if version <= current {
        return Err(LspError::InvalidArgument(format!(
            "did_change version {version} must be strictly greater than current version {current}"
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
