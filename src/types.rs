//! LSP 3.17 protocol DTOs, `DiagnosticsLedger` (faithful to upstream `diagnostics-ledger.ts`),
//! and validated immutable `WorkspaceEditProposal` (faithful to upstream `edits.ts` & RFC-0001 §4.3).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{error::LspError, uri::WorkspaceRoot};

/// 0-based line and character offset in a text document (LSP 3.17 `Position`). The offset counts
/// UTF-16 code units, because the client asks for no other encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Position {
    pub line: u32,
    pub character: u32,
}

impl Position {
    /// `line:column` as editors show it, both counted from 1. Servers use the largest number for the
    /// end of a line or file.
    pub(crate) fn one_based(self) -> String {
        format!(
            "{}:{}",
            self.line.saturating_add(1),
            self.character.saturating_add(1)
        )
    }
}

/// Half-open `[start, end)` document range (LSP 3.17 `Range`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Range {
    pub start: Position,
    pub end: Position,
}

impl Range {
    pub const fn is_empty(&self) -> bool {
        self.start.line == self.end.line && self.start.character == self.end.character
    }
}

/// LSP `Location` (`uri` + `range`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub uri: String,
    pub range: Range,
}

/// LSP `LocationLink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocationLink {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_selection_range: Option<Range>,
    pub target_uri: String,
    pub target_range: Range,
    pub target_selection_range: Range,
}

/// LSP `DiagnosticSeverity` (`1 = Error, 2 = Warning, 3 = Information, 4 = Hint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagnosticSeverity {
    Error = 1,
    Warning = 2,
    Information = 3,
    Hint = 4,
}

impl DiagnosticSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Information => "info",
            Self::Hint => "hint",
        }
    }
}

impl Serialize for DiagnosticSeverity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for DiagnosticSeverity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u8::deserialize(deserializer)?;
        match code {
            1 => Ok(Self::Error),
            2 => Ok(Self::Warning),
            3 => Ok(Self::Information),
            4 => Ok(Self::Hint),
            other => Err(serde::de::Error::custom(format!(
                "invalid LSP DiagnosticSeverity `{other}`"
            ))),
        }
    }
}

/// LSP `Diagnostic`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub range: Range,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<DiagnosticSeverity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub message: String,
}

impl Diagnostic {
    /// Identity key excluding transient line/column shift (matching upstream `diagnosticIdentity`).
    pub fn identity_key(&self) -> String {
        let sev = self.severity.unwrap_or(DiagnosticSeverity::Error).as_str();
        let src = self.source.as_deref().unwrap_or("");
        format!("{sev}:{src}:{}", self.message.trim())
    }

    /// Human-readable single-line diagnostic summary (`path:line:col [severity] message`).
    pub fn format_line(&self, display_path: &str) -> String {
        let sev = self.severity.unwrap_or(DiagnosticSeverity::Error).as_str();
        format!(
            "{display_path}:{} [{sev}] {}",
            self.range.start.one_based(),
            self.message
        )
    }
}

/// LSP `textDocument/publishDiagnostics` notification payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishDiagnosticsParams {
    pub uri: String,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub diagnostics: Vec<Diagnostic>,
}

/// Snapshot of diagnostics recorded for a single workspace document inside [`DiagnosticsLedger`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileDiagnosticsSnapshot {
    pub uri: String,
    pub relative_path: String,
    pub version: Option<i64>,
    pub diagnostics: Vec<Diagnostic>,
    pub fresh_messages: Vec<String>,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub hint_count: usize,
    pub update_seq: u64,
}

/// Live per-session diagnostics store populated by `textDocument/publishDiagnostics`
/// notifications and `textDocument/diagnostic` pull responses (upstream `diagnostics-ledger.ts`).
#[derive(Debug, Default)]
pub struct DiagnosticsLedger {
    entries: BTreeMap<String, FileDiagnosticsSnapshot>,
    seen_identities: BTreeMap<String, BTreeSet<String>>,
    seq: u64,
}

impl DiagnosticsLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Global monotonic sequence counter incremented on every diagnostic ingestion.
    pub fn update_seq(&self) -> u64 {
        self.seq
    }

    /// Record diagnostics for a validated workspace URI, deduplicating previously seen
    /// diagnostic identities into `fresh_messages` while preserving the full `diagnostics` list.
    pub fn record(
        &mut self,
        uri: String,
        relative_path: String,
        version: Option<i64>,
        diagnostics: Vec<Diagnostic>,
    ) -> FileDiagnosticsSnapshot {
        self.seq = self.seq.saturating_add(1);
        let prev_seen = self.seen_identities.get(&uri);
        let mut next_seen = BTreeSet::new();
        let mut fresh_messages = Vec::new();

        let mut error_count = 0usize;
        let mut warning_count = 0usize;
        let mut info_count = 0usize;
        let mut hint_count = 0usize;

        for diag in &diagnostics {
            match diag.severity.unwrap_or(DiagnosticSeverity::Error) {
                DiagnosticSeverity::Error => error_count = error_count.saturating_add(1),
                DiagnosticSeverity::Warning => warning_count = warning_count.saturating_add(1),
                DiagnosticSeverity::Information => info_count = info_count.saturating_add(1),
                DiagnosticSeverity::Hint => hint_count = hint_count.saturating_add(1),
            }
            let id_key = diag.identity_key();
            let is_new = prev_seen.is_none_or(|seen| !seen.contains(&id_key));
            next_seen.insert(id_key);
            if is_new {
                fresh_messages.push(diag.format_line(&relative_path));
            }
        }

        if next_seen.is_empty() {
            self.seen_identities.remove(&uri);
        } else {
            self.seen_identities.insert(uri.clone(), next_seen);
        }

        let snapshot = FileDiagnosticsSnapshot {
            uri: uri.clone(),
            relative_path,
            version,
            diagnostics,
            fresh_messages,
            error_count,
            warning_count,
            info_count,
            hint_count,
            update_seq: self.seq,
        };
        self.entries.insert(uri, snapshot.clone());
        snapshot
    }

    /// Remove any tracked diagnostics and deduplication state for a normalized `file://` URI
    /// (for example when a document is closed, deleted, or renamed away).
    ///
    /// Returns `true` if any ledger entry or deduplication state was removed.
    pub fn clear(&mut self, uri: &str) -> bool {
        let removed_entry = self.entries.remove(uri).is_some();
        let removed_seen = self.seen_identities.remove(uri).is_some();
        if removed_entry || removed_seen {
            self.seq = self.seq.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Remove a tracked snapshot for `uri` only if its `update_seq` is at or before `max_seq`.
    ///
    /// Used when reopening a document to discard pre-open diagnostics without disturbing reports
    /// published in response to the reopen.
    pub(crate) fn clear_if_at_or_before(&mut self, uri: &str, max_seq: u64) -> bool {
        let is_stale = self
            .entries
            .get(uri)
            .is_some_and(|snapshot| snapshot.update_seq <= max_seq);
        if is_stale { self.clear(uri) } else { false }
    }

    /// Query the latest diagnostics snapshot for a normalized `file://` URI.
    pub fn get(&self, uri: &str) -> Option<&FileDiagnosticsSnapshot> {
        self.entries.get(uri)
    }

    /// Return all tracked file diagnostic snapshots sorted by URI.
    pub fn all_snapshots(&self) -> Vec<FileDiagnosticsSnapshot> {
        self.entries.values().cloned().collect()
    }
}

/// LSP `Hover` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HoverInfo {
    pub markdown: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<Range>,
}

/// LSP `DocumentSymbol` (hierarchical).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentSymbol {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub kind: u32,
    pub range: Range,
    pub selection_range: Range,
    #[serde(default)]
    pub children: Vec<DocumentSymbol>,
}

/// LSP `SymbolInformation` (flat document/workspace symbol).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolInformation {
    pub name: String,
    pub kind: u32,
    pub location: Location,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
}

/// LSP `TextEdit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextEdit {
    pub range: Range,
    pub new_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert_text_format: Option<u8>,
}

/// Raw LSP `WorkspaceEdit` received from a language server BEFORE security validation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawWorkspaceEdit {
    #[serde(default)]
    pub changes: Option<BTreeMap<String, Vec<TextEdit>>>,
    #[serde(default)]
    pub document_changes: Option<Vec<serde_json::Value>>,
}

/// Single validated, workspace-contained file operation inside an immutable [`WorkspaceEditProposal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProposedFileOperation {
    TextEdits {
        uri: String,
        relative_path: String,
        version: Option<i64>,
        /// Non-overlapping edits sorted bottom-to-top for deterministic application.
        edits: Vec<TextEdit>,
    },
    CreateFile {
        uri: String,
        relative_path: String,
        overwrite: bool,
        ignore_if_exists: bool,
    },
    RenameFile {
        old_uri: String,
        old_relative_path: String,
        new_uri: String,
        new_relative_path: String,
        overwrite: bool,
        ignore_if_exists: bool,
    },
    DeleteFile {
        uri: String,
        relative_path: String,
        recursive: bool,
        ignore_if_not_exists: bool,
    },
}

/// Immutable, workspace-contained edit proposal produced by `rename` and `code_action`
/// (RFC-0001 v5 §4.3, R6, R15).
///
/// Guarantees:
/// - **Zero direct filesystem mutation** by `oms-tool-lsp`.
/// - Every target URI (including `oldUri` and `newUri` on renames) has been lexically and
///   canonically verified to lie inside `workspace_root` and outside protected `.git`/`.oms`/`.oms-*`
///   reserved metadata.
/// - Every text edit batch is validated free of snippet injection (`insertTextFormat == 2`)
///   and free of overlapping ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEditProposal {
    pub operations: Vec<ProposedFileOperation>,
    pub touched_files: Vec<String>,
    pub total_text_edits: usize,
}

impl WorkspaceEditProposal {
    /// Validate and construct an immutable [`WorkspaceEditProposal`] from an untrusted server
    /// [`RawWorkspaceEdit`], failing closed if ANY URI escapes `workspace_root`, touches reserved
    /// `.git`/`.oms`/`.oms-*` metadata, uses snippet edits, or contains overlapping edit ranges.
    pub fn from_raw(workspace: &WorkspaceRoot, raw: &RawWorkspaceEdit) -> Result<Self, LspError> {
        let mut operations = Vec::new();
        let mut touched_set = BTreeSet::new();
        let mut total_text_edits = 0usize;

        if let Some(ref doc_changes) = raw.document_changes {
            for entry in doc_changes {
                if let Some(kind) = entry.get("kind").and_then(serde_json::Value::as_str) {
                    match kind {
                        "create" => {
                            let raw_uri = entry
                                .get("uri")
                                .and_then(serde_json::Value::as_str)
                                .ok_or_else(|| {
                                    LspError::InvalidWorkspaceEdit(
                                        "CreateFile missing `uri`".to_owned(),
                                    )
                                })?;
                            let contained = workspace.validate_edit_target_uri(raw_uri)?;
                            let overwrite = entry
                                .pointer("/options/overwrite")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            let ignore_if_exists = entry
                                .pointer("/options/ignoreIfExists")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            touched_set.insert(contained.relative_path.clone());
                            operations.push(ProposedFileOperation::CreateFile {
                                uri: contained.uri,
                                relative_path: contained.relative_path,
                                overwrite,
                                ignore_if_exists,
                            });
                        }
                        "rename" => {
                            let raw_old = entry
                                .get("oldUri")
                                .and_then(serde_json::Value::as_str)
                                .ok_or_else(|| {
                                LspError::InvalidWorkspaceEdit(
                                    "RenameFile missing `oldUri`".to_owned(),
                                )
                            })?;
                            let raw_new = entry
                                .get("newUri")
                                .and_then(serde_json::Value::as_str)
                                .ok_or_else(|| {
                                LspError::InvalidWorkspaceEdit(
                                    "RenameFile missing `newUri`".to_owned(),
                                )
                            })?;
                            let old_c = workspace.validate_edit_target_uri(raw_old)?;
                            let new_c = workspace.validate_edit_target_uri(raw_new)?;
                            let overwrite = entry
                                .pointer("/options/overwrite")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            let ignore_if_exists = entry
                                .pointer("/options/ignoreIfExists")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            touched_set.insert(old_c.relative_path.clone());
                            touched_set.insert(new_c.relative_path.clone());
                            operations.push(ProposedFileOperation::RenameFile {
                                old_uri: old_c.uri,
                                old_relative_path: old_c.relative_path,
                                new_uri: new_c.uri,
                                new_relative_path: new_c.relative_path,
                                overwrite,
                                ignore_if_exists,
                            });
                        }
                        "delete" => {
                            let raw_uri = entry
                                .get("uri")
                                .and_then(serde_json::Value::as_str)
                                .ok_or_else(|| {
                                    LspError::InvalidWorkspaceEdit(
                                        "DeleteFile missing `uri`".to_owned(),
                                    )
                                })?;
                            let contained = workspace.validate_edit_target_uri(raw_uri)?;
                            let recursive = entry
                                .pointer("/options/recursive")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            let ignore_if_not_exists = entry
                                .pointer("/options/ignoreIfNotExists")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            touched_set.insert(contained.relative_path.clone());
                            operations.push(ProposedFileOperation::DeleteFile {
                                uri: contained.uri,
                                relative_path: contained.relative_path,
                                recursive,
                                ignore_if_not_exists,
                            });
                        }
                        other => {
                            return Err(LspError::InvalidWorkspaceEdit(format!(
                                "unsupported WorkspaceEdit resource operation kind `{other}`"
                            )));
                        }
                    }
                } else {
                    let raw_uri = entry
                        .pointer("/textDocument/uri")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            LspError::InvalidWorkspaceEdit(
                                "TextDocumentEdit missing `textDocument.uri`".to_owned(),
                            )
                        })?;
                    let version = entry
                        .pointer("/textDocument/version")
                        .and_then(serde_json::Value::as_i64);
                    let contained = workspace.validate_edit_target_uri(raw_uri)?;
                    let edits_val = entry.get("edits").cloned().ok_or_else(|| {
                        LspError::InvalidWorkspaceEdit(
                            "TextDocumentEdit missing `edits`".to_owned(),
                        )
                    })?;
                    let raw_edits: Vec<TextEdit> =
                        serde_json::from_value(edits_val).map_err(|error| {
                            LspError::InvalidWorkspaceEdit(format!(
                                "invalid TextEdit in TextDocumentEdit: {error}"
                            ))
                        })?;
                    let sorted_edits = sort_and_validate_text_edits(raw_edits)?;
                    if !sorted_edits.is_empty() {
                        total_text_edits += sorted_edits.len();
                        touched_set.insert(contained.relative_path.clone());
                        operations.push(ProposedFileOperation::TextEdits {
                            uri: contained.uri,
                            relative_path: contained.relative_path,
                            version,
                            edits: sorted_edits,
                        });
                    }
                }
            }
        }

        // Also validate `changes` map even if `documentChanges` was present so a malicious
        // server cannot hide an unvalidated out-of-workspace URI inside the fallback `changes` map!
        if let Some(ref changes_map) = raw.changes {
            let emit_from_changes = raw.document_changes.is_none();
            for (raw_uri, raw_edits) in changes_map {
                let contained = workspace.validate_edit_target_uri(raw_uri)?;
                let sorted_edits = sort_and_validate_text_edits(raw_edits.clone())?;
                if emit_from_changes && !sorted_edits.is_empty() {
                    total_text_edits += sorted_edits.len();
                    touched_set.insert(contained.relative_path.clone());
                    operations.push(ProposedFileOperation::TextEdits {
                        uri: contained.uri,
                        relative_path: contained.relative_path,
                        version: None,
                        edits: sorted_edits,
                    });
                }
            }
        }

        Ok(Self {
            operations,
            touched_files: touched_set.into_iter().collect(),
            total_text_edits,
        })
    }
}

/// Validated code action proposal returned by `code_action`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodeActionProposal {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default)]
    pub is_preferred: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_proposal: Option<WorkspaceEditProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// Sort edits bottom-to-top, collapse identical non-empty duplicates, reject snippet
/// edits (`insertTextFormat == 2`), and reject overlapping edit ranges
/// (faithful to upstream `sortAndValidateTextEdits` in `edits.ts`).
pub fn sort_and_validate_text_edits(edits: Vec<TextEdit>) -> Result<Vec<TextEdit>, LspError> {
    for edit in &edits {
        if edit.insert_text_format == Some(2) {
            return Err(LspError::InvalidWorkspaceEdit(
                "snippet-formatted LSP edits (insertTextFormat=2) are unsupported".to_owned(),
            ));
        }
        if edit.range.end < edit.range.start {
            return Err(LspError::InvalidWorkspaceEdit(format!(
                "inverted TextEdit range {:?}..{:?}",
                edit.range.start, edit.range.end
            )));
        }
    }

    let mut indexed: Vec<(usize, TextEdit)> = edits.into_iter().enumerate().collect();
    indexed.sort_by(|(index_a, left), (index_b, right)| {
        right
            .range
            .start
            .cmp(&left.range.start)
            .then_with(|| index_b.cmp(index_a))
    });

    let mut unique: Vec<TextEdit> = Vec::with_capacity(indexed.len());
    for (_, edit) in indexed {
        if let Some(prev) = unique.last() {
            if !edit.range.is_empty() && prev.range == edit.range && prev.new_text == edit.new_text
            {
                continue;
            }
        }
        unique.push(edit);
    }

    // In reverse-sorted order, each earlier edit (`unique[i + 1]`) must have `end <= later.start`.
    for (later, earlier) in unique.iter().zip(unique.iter().skip(1)) {
        if earlier.range.end > later.range.start {
            return Err(LspError::InvalidWorkspaceEdit(format!(
                "overlapping LSP edits: {}..{} conflicts with {}..{}",
                earlier.range.start.one_based(),
                earlier.range.end.one_based(),
                later.range.start.one_based(),
                later.range.end.one_based(),
            )));
        }
    }

    Ok(unique)
}

/// LSP `FormattingOptions` passed to `textDocument/formatting`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormattingOptions {
    pub tab_size: u32,
    pub insert_spaces: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trim_trailing_whitespace: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert_final_newline: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trim_final_newlines: Option<bool>,
}

impl Default for FormattingOptions {
    fn default() -> Self {
        Self {
            tab_size: 4,
            insert_spaces: true,
            trim_trailing_whitespace: None,
            insert_final_newline: None,
            trim_final_newlines: None,
        }
    }
}

/// Immutable file-rename proposal returned by `rename_file` (`workspace/willRenameFiles`
/// edits combined with the validated file move operation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRenameProposal {
    pub old_uri: String,
    pub old_relative_path: String,
    pub new_uri: String,
    pub new_relative_path: String,
    pub will_rename_supported: bool,
    pub proposal: WorkspaceEditProposal,
}

/// Well-known LSP 3.17 server capability features summarized by `capabilities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LspCapabilityFeature {
    Hover,
    Definition,
    TypeDefinition,
    Implementation,
    References,
    DocumentSymbol,
    WorkspaceSymbol,
    CodeAction,
    Rename,
    Formatting,
    WillRenameFiles,
    PullDiagnostics,
    WorkspaceDiagnostics,
}

/// Structured capability summary returned by `capabilities`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LspCapabilitiesSummary {
    pub server_name: Option<String>,
    pub server_version: Option<String>,
    pub supported_features: Vec<LspCapabilityFeature>,
    pub raw_capabilities: serde_json::Value,
}

impl LspCapabilitiesSummary {
    /// Extract a structured capability summary from raw LSP `ServerCapabilities` JSON.
    pub fn from_initialize(
        server_name: Option<String>,
        server_version: Option<String>,
        raw_capabilities: serde_json::Value,
    ) -> Self {
        let mut features = Vec::new();
        let checks = [
            ("hoverProvider", LspCapabilityFeature::Hover),
            ("definitionProvider", LspCapabilityFeature::Definition),
            (
                "typeDefinitionProvider",
                LspCapabilityFeature::TypeDefinition,
            ),
            (
                "implementationProvider",
                LspCapabilityFeature::Implementation,
            ),
            ("referencesProvider", LspCapabilityFeature::References),
            (
                "documentSymbolProvider",
                LspCapabilityFeature::DocumentSymbol,
            ),
            (
                "workspaceSymbolProvider",
                LspCapabilityFeature::WorkspaceSymbol,
            ),
            ("codeActionProvider", LspCapabilityFeature::CodeAction),
            ("renameProvider", LspCapabilityFeature::Rename),
            (
                "documentFormattingProvider",
                LspCapabilityFeature::Formatting,
            ),
            ("diagnosticProvider", LspCapabilityFeature::PullDiagnostics),
        ];
        for (key, feature) in checks {
            if is_capability_enabled(raw_capabilities.get(key)) {
                features.push(feature);
            }
        }
        if is_capability_enabled(raw_capabilities.pointer("/workspace/fileOperations/willRename")) {
            features.push(LspCapabilityFeature::WillRenameFiles);
        }
        if raw_capabilities
            .pointer("/diagnosticProvider/workspaceDiagnostics")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            features.push(LspCapabilityFeature::WorkspaceDiagnostics);
        }
        Self {
            server_name,
            server_version,
            supported_features: features,
            raw_capabilities,
        }
    }

    /// Returns `true` if `feature` is advertised by the language server.
    pub fn supports(&self, feature: LspCapabilityFeature) -> bool {
        self.supported_features.contains(&feature)
    }
}

fn is_capability_enabled(value: Option<&serde_json::Value>) -> bool {
    match value {
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        Some(serde_json::Value::Object(_)) => true,
        _ => false,
    }
}

/// Lifecycle state of an [`crate::LspMuxClient`] reported by `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LspClientState {
    NotInitialized,
    Ready,
    Interrupted,
    ShutDown,
    Revoked,
    Disconnected,
}

/// Point-in-time status snapshot for one [`crate::LspMuxClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspClientStatus {
    pub state: LspClientState,
    pub server_name: Option<String>,
    pub server_version: Option<String>,
    pub pid: Option<u32>,
    pub open_document_count: usize,
    pub tracked_diagnostic_files: usize,
    pub total_errors: usize,
    pub total_warnings: usize,
}

/// Outcome of reconciling one workspace document from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReconcileOutcome {
    /// Previously unopened disk file was opened via `textDocument/didOpen`.
    Opened { version: i64 },
    /// Previously open file changed externally on disk and was synced via `textDocument/didChange`.
    Changed { version: i64 },
    /// Previously open disk file was removed from disk and closed via `textDocument/didClose`.
    Closed,
    /// Open document already matches current disk state (or intentional in-memory overlay).
    Unchanged,
    /// Unopened target does not exist on disk.
    NotOnDisk,
}

/// Summary of reconciling all open documents against disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileSummary {
    pub updated_count: usize,
    pub closed_count: usize,
    pub unchanged_count: usize,
}

/// Outcome of reloading a language server configuration & open document overlays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspReloadResult {
    pub server_name: Option<String>,
    pub method: String,
    pub restarted: bool,
    pub reconciled: ReconcileSummary,
}
