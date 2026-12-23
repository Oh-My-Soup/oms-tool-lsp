//! Open documents: what the server was told about them, and their versions.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{LspMuxClient, connection::QueuedMessage};
use crate::{error::LspError, uri::infer_language_id};

/// The protocol counts versions with 32 bits. Servers end or ignore the change if one is larger.
const MAX_VERSION: i64 = i32::MAX as i64;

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
