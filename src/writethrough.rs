//! Post-edit LSP writethrough service (`LspWritethroughService::format_and_diagnose_file`)
//! for edit-tool formatting and diagnostics integration.
//!
//! Coordinates optional formatting (dedicated CLI formatter or LSP `textDocument/formatting`),
//! versioned `didOpen`/`didChange` + `didSave` synchronization, and bounded fresh diagnostics
//! collection without mutating workspace files directly.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    edits::apply_text_edits_to_string,
    error::LspError,
    linters::CliLinterAdapter,
    mux::LspMuxClient,
    types::{Diagnostic, DiagnosticSeverity, FormattingOptions, LspCapabilityFeature},
};

/// Default wait window for fresh post-edit diagnostics (2 seconds).
pub const DEFAULT_WRITETHROUGH_DIAGNOSTICS_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum diagnostic lines returned in a single [`WritethroughOutcome`].
pub const MAX_WRITETHROUGH_DIAGNOSTICS: usize = 100;

/// Outcome of the formatting stage in [`LspWritethroughService::format_and_diagnose_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum FormatStatus {
    Formatted,
    Unchanged,
    Unsupported,
    Skipped,
    Failed(String),
}

/// Per-call or default options for [`LspWritethroughService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspWritethroughOptions {
    pub enable_format: bool,
    pub enable_diagnostics: bool,
    pub diagnostics_timeout: Duration,
    pub formatting_options: FormattingOptions,
    pub language_id: Option<String>,
}

impl Default for LspWritethroughOptions {
    fn default() -> Self {
        Self {
            enable_format: true,
            enable_diagnostics: true,
            diagnostics_timeout: DEFAULT_WRITETHROUGH_DIAGNOSTICS_TIMEOUT,
            formatting_options: FormattingOptions::default(),
            language_id: None,
        }
    }
}

/// Structured result of [`LspWritethroughService::format_and_diagnose_file`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WritethroughOutcome {
    pub uri: String,
    pub relative_path: String,
    pub final_content: String,
    pub format_status: FormatStatus,
    pub document_version: Option<i64>,
    pub diagnostics: Vec<Diagnostic>,
    pub fresh_messages: Vec<String>,
    pub error_count: usize,
    pub warning_count: usize,
    pub diagnostics_verified: bool,
    pub server_name: Option<String>,
    pub summary: String,
}

impl WritethroughOutcome {
    /// Returns `true` when formatting modified the supplied file text.
    pub const fn formatted(&self) -> bool {
        matches!(self.format_status, FormatStatus::Formatted)
    }
}

/// Post-edit LSP writethrough helper orchestrating formatting and fresh diagnostics collection.
pub struct LspWritethroughService {
    client: Arc<LspMuxClient>,
    default_options: LspWritethroughOptions,
    cli_linters: Vec<CliLinterAdapter>,
}

impl LspWritethroughService {
    /// Create a writethrough service backed by `client`.
    pub fn new(client: Arc<LspMuxClient>) -> Self {
        Self {
            client,
            default_options: LspWritethroughOptions::default(),
            cli_linters: Vec::new(),
        }
    }

    /// Override default [`LspWritethroughOptions`].
    pub fn with_default_options(mut self, options: LspWritethroughOptions) -> Self {
        self.default_options = options;
        self
    }

    /// Attach a CLI linter/formatter adapter (e.g. Biome or `SwiftLint`) to participate in
    /// formatting and post-edit linting for matching file types.
    pub fn with_cli_linter(mut self, adapter: CliLinterAdapter) -> Self {
        self.cli_linters.push(adapter);
        self
    }

    /// Borrow the underlying [`LspMuxClient`].
    pub fn client(&self) -> &Arc<LspMuxClient> {
        &self.client
    }

    /// Sync `content` for `uri_or_path`, optionally format it, send `textDocument/didSave`,
    /// and collect fresh diagnostics without mutating workspace files on disk.
    pub async fn format_and_diagnose_file(
        &self,
        uri_or_path: &str,
        content: &str,
        options: Option<LspWritethroughOptions>,
    ) -> Result<WritethroughOutcome, LspError> {
        let opts = options.unwrap_or_else(|| self.default_options.clone());
        let workspace = self.client.workspace();
        let contained = workspace.resolve_contained(uri_or_path)?;
        let caps = self.client.capabilities().await?;

        // 1. Sync initial post-edit content to the language server.
        let mut doc = self
            .sync_document(&contained.uri, content, opts.language_id.as_deref())
            .await?;
        let mut final_content = content.to_owned();

        // 2. Optional formatting (prefer dedicated CLI formatter when attached, else LSP).
        let format_status = if opts.enable_format {
            let (formatted_text, status) = self
                .try_format(
                    &contained.uri,
                    &contained.abs_path,
                    content,
                    &opts.formatting_options,
                    caps.supports(LspCapabilityFeature::Formatting),
                )
                .await;
            if let Some(updated) = formatted_text {
                if updated != content {
                    doc = self
                        .client
                        .did_change(&contained.uri, updated.clone(), None)
                        .await?;
                    final_content = updated;
                }
            }
            status
        } else {
            FormatStatus::Skipped
        };

        // 3. Notify saved so servers that trigger analysis on save run immediately.
        self.client
            .did_save(&contained.uri, Some(final_content.clone()))
            .await?;

        // 4. Collect fresh diagnostics (LSP + any matching CLI linters).
        let mut diagnostics = Vec::new();
        let mut fresh_messages = Vec::new();
        let mut diagnostics_verified = !opts.enable_diagnostics;

        if opts.enable_diagnostics {
            let lsp_snapshot = if caps.supports(LspCapabilityFeature::PullDiagnostics) {
                self.client
                    .diagnostics(Some(&contained.uri))
                    .await?
                    .into_iter()
                    .next()
            } else {
                self.client
                    .wait_for_diagnostics(
                        &contained.uri,
                        Some(doc.version),
                        opts.diagnostics_timeout,
                    )
                    .await?
            };

            if let Some(snap) = lsp_snapshot {
                let stale = self.client.newer_version(&snap).await.is_some();
                diagnostics_verified = !stale;
                diagnostics.extend(snap.diagnostics);
                fresh_messages.extend(snap.fresh_messages);
            } else {
                diagnostics_verified = false;
            }

            for linter in &self.cli_linters {
                if !linter.handles_file(&contained.abs_path) {
                    continue;
                }
                match linter
                    .lint_content(workspace, &contained.uri, &final_content)
                    .await
                {
                    Ok(outcome) => {
                        if outcome.incomplete || outcome.timed_out {
                            diagnostics_verified = false;
                        }
                        for diag in outcome.diagnostics {
                            fresh_messages.push(diag.format_line(&contained.relative_path));
                            diagnostics.push(diag);
                        }
                    }
                    Err(_) => {
                        diagnostics_verified = false;
                    }
                }
            }
        }

        let diagnostics = deduplicate_diagnostics(diagnostics, MAX_WRITETHROUGH_DIAGNOSTICS);
        let fresh_messages = deduplicate_messages(fresh_messages, MAX_WRITETHROUGH_DIAGNOSTICS);
        let mut error_count: usize = 0;
        let mut warning_count: usize = 0;
        for diag in &diagnostics {
            match diag.severity.unwrap_or(DiagnosticSeverity::Error) {
                DiagnosticSeverity::Error => error_count = error_count.saturating_add(1),
                DiagnosticSeverity::Warning => warning_count = warning_count.saturating_add(1),
                DiagnosticSeverity::Information | DiagnosticSeverity::Hint => {}
            }
        }

        let summary = build_summary(
            opts.enable_diagnostics,
            diagnostics_verified,
            error_count,
            warning_count,
            diagnostics.len(),
        );

        Ok(WritethroughOutcome {
            uri: contained.uri,
            relative_path: contained.relative_path,
            final_content,
            format_status,
            document_version: Some(doc.version),
            diagnostics,
            fresh_messages,
            error_count,
            warning_count,
            diagnostics_verified,
            server_name: caps.server_name,
            summary,
        })
    }

    async fn sync_document(
        &self,
        uri: &str,
        content: &str,
        language_id: Option<&str>,
    ) -> Result<crate::mux::OpenDocumentState, LspError> {
        if self.client.document_version(uri).await?.is_some() {
            self.client.did_change(uri, content.to_owned(), None).await
        } else {
            self.client
                .did_open(uri, language_id, content.to_owned())
                .await
        }
    }

    async fn try_format(
        &self,
        uri: &str,
        abs_path: &std::path::Path,
        content: &str,
        formatting_options: &FormattingOptions,
        server_supports_formatting: bool,
    ) -> (Option<String>, FormatStatus) {
        let workspace = self.client.workspace();
        for linter in &self.cli_linters {
            if !linter.handles_file(abs_path) {
                continue;
            }
            match linter.format_content(workspace, uri, content).await {
                Ok(Some(formatted)) => {
                    let status = if formatted == content {
                        FormatStatus::Unchanged
                    } else {
                        FormatStatus::Formatted
                    };
                    return (Some(formatted), status);
                }
                Ok(None) => {}
                Err(error) => return (None, FormatStatus::Failed(error.to_string())),
            }
        }

        if !server_supports_formatting {
            return (None, FormatStatus::Unsupported);
        }

        match self.client.format_document(uri, formatting_options).await {
            Ok(edits) if edits.is_empty() => (None, FormatStatus::Unchanged),
            Ok(edits) => match apply_text_edits_to_string(content, &edits) {
                Ok(formatted) => {
                    let status = if formatted == content {
                        FormatStatus::Unchanged
                    } else {
                        FormatStatus::Formatted
                    };
                    (Some(formatted), status)
                }
                Err(error) => (None, FormatStatus::Failed(error.to_string())),
            },
            Err(error) => (None, FormatStatus::Failed(error.to_string())),
        }
    }
}

fn deduplicate_diagnostics(diagnostics: Vec<Diagnostic>, limit: usize) -> Vec<Diagnostic> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(diagnostics.len().min(limit));
    for diag in diagnostics {
        let key = format!(
            "{}:{}-{}:{}:{}",
            diag.range.start.line,
            diag.range.start.character,
            diag.range.end.line,
            diag.range.end.character,
            diag.message
        );
        if seen.insert(key) {
            out.push(diag);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn deduplicate_messages(messages: Vec<String>, limit: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(messages.len().min(limit));
    for message in messages {
        if seen.insert(message.clone()) {
            out.push(message);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn build_summary(
    diagnostics_enabled: bool,
    verified: bool,
    errors: usize,
    warnings: usize,
    total: usize,
) -> String {
    if !diagnostics_enabled {
        return "Diagnostics skipped".to_owned();
    }
    if total == 0 {
        return if verified {
            "OK".to_owned()
        } else {
            "Unverified: language server has not reported diagnostics yet".to_owned()
        };
    }
    let mut parts = Vec::new();
    if errors > 0 {
        parts.push(format!("{errors} error(s)"));
    }
    if warnings > 0 {
        parts.push(format!("{warnings} warning(s)"));
    }
    if parts.is_empty() {
        parts.push(format!("{total} diagnostic(s)"));
    }
    if !verified {
        parts.push("partial/unverified".to_owned());
    }
    parts.join(", ")
}
