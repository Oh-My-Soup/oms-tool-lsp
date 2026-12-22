//! Carries out each operation of the LSP tool and renders its result.

use oms_contracts::{ContentBlock, ToolOutput};
use oms_sdk::SdkError;
use serde_json::json;

use super::input::{LspOp, LspToolInput};
use crate::{
    error::LspError,
    mux::{DocumentSymbolsResult, LspMuxClient},
};

/// Run a call that was authorized on its running server.
pub(super) async fn run_operation(
    client: &LspMuxClient,
    input: LspToolInput,
) -> Result<ToolOutput, SdkError> {
    match input.op {
        LspOp::Initialize => {
            let info = client.initialize().await?;
            let server_label = info
                .server_name
                .clone()
                .unwrap_or_else(|| "unknown-lsp-server".to_owned());
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Initialized LSP server `{server_label}`."),
                }],
                details_json: json!({
                    "op": "initialize",
                    "server_name": info.server_name,
                    "server_version": info.server_version,
                    "supports_pull_diagnostics": info.supports_pull_diagnostics,
                    "capabilities": info.capabilities,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::DidOpen => {
            let target = input.target_uri_or_file("did_open")?;
            let text = input.text.clone().unwrap_or_default();
            let doc = client
                .did_open(target, input.language_id.as_deref(), text)
                .await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Opened `{}` (language={}, version={}).",
                        doc.relative_path, doc.language_id, doc.version
                    ),
                }],
                details_json: json!({
                    "op": "did_open",
                    "uri": doc.uri,
                    "relative_path": doc.relative_path,
                    "language_id": doc.language_id,
                    "version": doc.version,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::DidChange => {
            let target = input.target_uri_or_file("did_change")?;
            let text = input.text.clone().ok_or_else(|| {
                LspError::InvalidArgument("LSP `did_change` requires `text`".to_owned())
            })?;
            let doc = client.did_change(target, text, input.version).await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Updated `{}` to version {}.",
                        doc.relative_path, doc.version
                    ),
                }],
                details_json: json!({
                    "op": "did_change",
                    "uri": doc.uri,
                    "relative_path": doc.relative_path,
                    "version": doc.version,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Diagnostics => {
            let target = input.uri.as_deref().or(input.file.as_deref());
            let snapshots = client.diagnostics(target).await?;
            let mut lines = Vec::new();
            let mut total_errors = 0usize;
            let mut total_warnings = 0usize;
            for snap in &snapshots {
                total_errors += snap.error_count;
                total_warnings += snap.warning_count;
                for diagnostic in &snap.diagnostics {
                    lines.push(diagnostic.format_line(&snap.relative_path));
                }
            }
            let text = if snapshots.is_empty() {
                "The language server has not reported diagnostics yet.".to_owned()
            } else if lines.is_empty() {
                "No diagnostics.".to_owned()
            } else {
                lines.join("\n")
            };
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: json!({
                    "op": "diagnostics",
                    "error_count": total_errors,
                    "warning_count": total_warnings,
                    "files": snapshots,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Hover => {
            let target = input.target_uri_or_file("hover")?;
            let pos = input.position("hover")?;
            let hover = client.hover(target, pos).await?;
            let text = hover
                .as_ref()
                .map(|info| info.markdown.clone())
                .filter(|markdown| !markdown.is_empty())
                .unwrap_or_else(|| "No hover information.".to_owned());
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: json!({
                    "op": "hover",
                    "hover": hover,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Definition => {
            let target = input.target_uri_or_file("definition")?;
            let pos = input.position("definition")?;
            let locations = client.definition(target, pos).await?;
            let text = if locations.is_empty() {
                "No definition found.".to_owned()
            } else {
                locations
                    .iter()
                    .map(|location| {
                        format!(
                            "{}:{}:{}",
                            location.uri,
                            location.range.start.line + 1,
                            location.range.start.character + 1
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: json!({
                    "op": "definition",
                    "locations": locations,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::References => {
            let target = input.target_uri_or_file("references")?;
            let pos = input.position("references")?;
            let include_decl = input.include_declaration.unwrap_or(true);
            let locations = client.references(target, pos, include_decl).await?;
            let text = if locations.is_empty() {
                "No references found.".to_owned()
            } else {
                locations
                    .iter()
                    .map(|location| {
                        format!(
                            "{}:{}:{}",
                            location.uri,
                            location.range.start.line + 1,
                            location.range.start.character + 1
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: json!({
                    "op": "references",
                    "locations": locations,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::DocumentSymbols => {
            let target = input.target_uri_or_file("document_symbols")?;
            let symbols = client.document_symbols(target).await?;
            let count = match &symbols {
                DocumentSymbolsResult::Hierarchical(items) => items.len(),
                DocumentSymbolsResult::Flat(items) => items.len(),
            };
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Found {count} document symbol(s)."),
                }],
                details_json: json!({
                    "op": "document_symbols",
                    "count": count,
                    "symbols": symbols,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::WorkspaceSymbols => {
            let query = input.query.as_deref().unwrap_or("");
            let symbols = client.workspace_symbols(query).await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Found {} workspace symbol(s).", symbols.len()),
                }],
                details_json: json!({
                    "op": "workspace_symbols",
                    "count": symbols.len(),
                    "symbols": symbols,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::CodeAction => {
            let target = input.target_uri_or_file("code_action")?.to_owned();
            let range = input.range("code_action")?;
            let proposals = client.code_action(&target, range, input.only).await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Found {} validated code action proposal(s).",
                        proposals.len()
                    ),
                }],
                details_json: json!({
                    "op": "code_action",
                    "proposals": proposals,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Rename => {
            let target = input.target_uri_or_file("rename")?;
            let pos = input.position("rename")?;
            let new_name = input.new_name.as_deref().ok_or_else(|| {
                LspError::InvalidArgument("LSP `rename` requires `new_name`".to_owned())
            })?;
            let proposal = client.rename(target, pos, new_name).await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Validated immutable WorkspaceEditProposal touching {} file(s) ({} text edit(s)).",
                        proposal.touched_files.len(),
                        proposal.total_text_edits
                    ),
                }],
                details_json: json!({
                    "op": "rename",
                    "proposal": proposal,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Shutdown => Err(SdkError::Internal(
            "LSP `shutdown` reached client dispatch".to_owned(),
        )),
    }
}
