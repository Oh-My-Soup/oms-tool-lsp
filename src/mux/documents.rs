//! Open documents: what the server was told about them, and their versions.

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::LspMuxClient;
use crate::{error::LspError, uri::infer_language_id};

/// Writethrough tracked state for an open workspace document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDocumentState {
    pub uri: String,
    pub relative_path: String,
    pub language_id: String,
    pub version: i64,
    pub text: String,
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
}
