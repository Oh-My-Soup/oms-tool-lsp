//! Questions about the code: hover, navigation, symbols, code actions, renames,
//! formatting, file renames, and bounded raw LSP requests.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    LspMuxClient,
    raw_request::{
        MAX_RAW_REQUEST_PAYLOAD_BYTES, validate_raw_lsp_method, validate_raw_request_params,
    },
};
use crate::{
    error::LspError,
    types::{
        CodeActionProposal, DocumentSymbol, FileRenameProposal, FormattingOptions, HoverInfo,
        Location, LocationLink, Position, ProposedFileOperation, Range, RawWorkspaceEdit,
        SymbolInformation, TextEdit, WorkspaceEditProposal, sort_and_validate_text_edits,
    },
    uri::ContainedUri,
};

/// Document symbol response (hierarchical `DocumentSymbol` or flat `SymbolInformation`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "representation", content = "items", rename_all = "snake_case")]
pub enum DocumentSymbolsResult {
    Hierarchical(Vec<DocumentSymbol>),
    Flat(Vec<SymbolInformation>),
}

impl LspMuxClient {
    /// 5. `hover`: Query `textDocument/hover` at 0-based `position`.
    pub async fn hover(
        &self,
        uri_or_path: &str,
        position: Position,
    ) -> Result<Option<HoverInfo>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        self.reconcile_file_from_disk(&contained.uri).await?;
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
        self.reconcile_file_from_disk(&contained.uri).await?;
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

    /// Query `textDocument/typeDefinition` and return workspace-validated locations.
    pub async fn type_definition(
        &self,
        uri_or_path: &str,
        position: Position,
    ) -> Result<Vec<Location>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        self.reconcile_file_from_disk(&contained.uri).await?;
        let resp = self
            .send_request(
                "textDocument/typeDefinition",
                json!({
                    "textDocument": { "uri": contained.uri },
                    "position": position,
                }),
            )
            .await?;

        self.parse_locations_response(resp)
    }

    /// Query `textDocument/implementation` and return workspace-validated locations.
    pub async fn implementation(
        &self,
        uri_or_path: &str,
        position: Position,
    ) -> Result<Vec<Location>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        self.reconcile_file_from_disk(&contained.uri).await?;
        let resp = self
            .send_request(
                "textDocument/implementation",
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
        self.reconcile_file_from_disk(&contained.uri).await?;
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
        self.reconcile_file_from_disk(&contained.uri).await?;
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
        self.reconcile_open_documents_from_disk().await?;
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
        self.reconcile_file_from_disk(&contained.uri).await?;
        let file_diags = {
            let state = self.connection.lock_diagnostics();
            state
                .ledger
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
        self.reconcile_file_from_disk(&contained.uri).await?;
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

    /// Query `workspace/willRenameFiles` and build an immutable, workspace-contained
    /// [`FileRenameProposal`] combining server-computed reference edits with the file move
    /// operation, without mutating disk.
    ///
    /// Fails closed if source, destination, or ANY server-returned edit targets a path outside
    /// `workspace_root` or inside `.git/`.
    pub async fn rename_file(
        &self,
        old_uri_or_path: &str,
        new_uri_or_path: &str,
    ) -> Result<FileRenameProposal, LspError> {
        let old_resolved = self.workspace.resolve_contained(old_uri_or_path)?;
        let old_contained = self.workspace.validate_edit_target_uri(&old_resolved.uri)?;
        let new_resolved = self.workspace.resolve_contained(new_uri_or_path)?;
        let new_contained = self.workspace.validate_edit_target_uri(&new_resolved.uri)?;

        if old_contained.uri == new_contained.uri {
            return Err(LspError::InvalidArgument(
                "rename_file source and destination must differ".to_owned(),
            ));
        }

        self.reconcile_open_documents_from_disk().await?;

        let answer = self
            .send_request(
                "workspace/willRenameFiles",
                json!({
                    "files": [{
                        "oldUri": old_contained.uri,
                        "newUri": new_contained.uri,
                    }]
                }),
            )
            .await;

        let (mut proposal, will_rename_supported) = match answer {
            Ok(Value::Null) => (
                WorkspaceEditProposal {
                    operations: Vec::new(),
                    touched_files: Vec::new(),
                    total_text_edits: 0,
                },
                true,
            ),
            Ok(edit_value) => {
                let raw_edit: RawWorkspaceEdit =
                    serde_json::from_value(edit_value).map_err(|error| {
                        LspError::InvalidWorkspaceEdit(format!(
                            "invalid WorkspaceEdit from workspace/willRenameFiles: {error}"
                        ))
                    })?;
                (
                    WorkspaceEditProposal::from_raw(&self.workspace, &raw_edit)?,
                    true,
                )
            }
            Err(LspError::ServerRpc { code: -32601, .. }) => (
                WorkspaceEditProposal {
                    operations: Vec::new(),
                    touched_files: Vec::new(),
                    total_text_edits: 0,
                },
                false,
            ),
            Err(error) => return Err(error),
        };

        let already_has_move = proposal.operations.iter().any(|op| {
            matches!(
                op,
                ProposedFileOperation::RenameFile {
                    old_uri,
                    new_uri,
                    ..
                } if old_uri == &old_contained.uri && new_uri == &new_contained.uri
            )
        });
        if !already_has_move {
            proposal.operations.push(ProposedFileOperation::RenameFile {
                old_uri: old_contained.uri.clone(),
                old_relative_path: old_contained.relative_path.clone(),
                new_uri: new_contained.uri.clone(),
                new_relative_path: new_contained.relative_path.clone(),
                overwrite: false,
                ignore_if_exists: false,
            });
        }

        let mut touched: BTreeSet<String> = proposal.touched_files.into_iter().collect();
        touched.insert(old_contained.relative_path.clone());
        touched.insert(new_contained.relative_path.clone());
        proposal.touched_files = touched.into_iter().collect();

        Ok(FileRenameProposal {
            old_uri: old_contained.uri,
            old_relative_path: old_contained.relative_path,
            new_uri: new_contained.uri,
            new_relative_path: new_contained.relative_path,
            will_rename_supported,
            proposal,
        })
    }

    /// Notify the language server after a file rename has been committed (`textDocument/didClose`
    /// on the old URI if open + `workspace/didRenameFiles`) and clear any diagnostics still tracked
    /// under the old URI.
    pub async fn did_rename_files(
        &self,
        old_uri_or_path: &str,
        new_uri_or_path: &str,
    ) -> Result<(), LspError> {
        let old_contained = self.workspace.resolve_contained(old_uri_or_path)?;
        let new_contained = self.workspace.resolve_contained(new_uri_or_path)?;
        self.did_close(&old_contained.uri).await?;
        self.send_notification(
            "workspace/didRenameFiles",
            json!({
                "files": [{
                    "oldUri": old_contained.uri,
                    "newUri": new_contained.uri,
                }]
            }),
        )
        .await?;
        let docs = self.open_docs.lock().await;
        if !docs.contains_key(&old_contained.uri) {
            self.connection.clear_diagnostics(&old_contained.uri);
        }
        drop(docs);
        Ok(())
    }

    /// Request document formatting edits (`textDocument/formatting`) without mutating disk.
    pub async fn format_document(
        &self,
        uri_or_path: &str,
        options: &FormattingOptions,
    ) -> Result<Vec<TextEdit>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        self.reconcile_file_from_disk(&contained.uri).await?;
        let resp = self
            .send_request(
                "textDocument/formatting",
                json!({
                    "textDocument": { "uri": contained.uri },
                    "options": options,
                }),
            )
            .await?;

        if resp.is_null() {
            return Ok(Vec::new());
        }
        let edits: Vec<TextEdit> = serde_json::from_value(resp).map_err(|error| {
            LspError::Protocol(format!("invalid textDocument/formatting response: {error}"))
        })?;
        sort_and_validate_text_edits(edits)
    }

    /// Execute a bounded raw LSP method request against the allowlist and fail-closed URI validator.
    pub async fn raw_request(&self, method: &str, params: Value) -> Result<Value, LspError> {
        let trimmed = method.trim();
        validate_raw_lsp_method(trimmed, &self.config.extra_allowed_raw_methods)?;
        let payload_limit = MAX_RAW_REQUEST_PAYLOAD_BYTES.min(self.config.max_frame_bytes);
        validate_raw_request_params(&self.workspace, &params, payload_limit)?;
        self.send_request(trimmed, params).await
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
