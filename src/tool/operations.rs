//! Carries out each operation of the LSP tool and renders its result.

use oms_contracts::{ContentBlock, ToolOutput};
use oms_sdk::SdkError;
use serde_json::{Value, json};

use super::input::{LspOp, LspToolInput};
use crate::{
    error::LspError,
    mux::{DocumentSymbolsResult, LspMuxClient},
    types::Location,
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
                total_errors = total_errors.saturating_add(snap.error_count);
                total_warnings = total_warnings.saturating_add(snap.warning_count);
                if let Some(current) = client.newer_version(snap).await {
                    lines.push(format!(
                        "The language server has not reported on version {current} of `{}` yet. Its last report is about an older text.",
                        snap.relative_path
                    ));
                }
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
            let pos = input.resolve_position(client, target, "hover").await?;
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
                    "position": pos,
                    "hover": hover,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Definition => {
            let target = input.target_uri_or_file("definition")?;
            let pos = input.resolve_position(client, target, "definition").await?;
            let locations = client.definition(target, pos).await?;
            Ok(location_output(
                "definition",
                "No definition found.",
                &locations,
            ))
        }

        LspOp::TypeDefinition => {
            let target = input.target_uri_or_file("type_definition")?;
            let pos = input
                .resolve_position(client, target, "type_definition")
                .await?;
            let locations = client.type_definition(target, pos).await?;
            Ok(location_output(
                "type_definition",
                "No type definition found.",
                &locations,
            ))
        }

        LspOp::Implementation => {
            let target = input.target_uri_or_file("implementation")?;
            let pos = input
                .resolve_position(client, target, "implementation")
                .await?;
            let locations = client.implementation(target, pos).await?;
            Ok(location_output(
                "implementation",
                "No implementation found.",
                &locations,
            ))
        }

        LspOp::References => {
            let target = input.target_uri_or_file("references")?;
            let pos = input.resolve_position(client, target, "references").await?;
            let include_decl = input.include_declaration.unwrap_or(true);
            let locations = client.references(target, pos, include_decl).await?;
            Ok(location_output(
                "references",
                "No references found.",
                &locations,
            ))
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
            let range = input.resolve_range(client, &target, "code_action").await?;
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
            let pos = input.resolve_position(client, target, "rename").await?;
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

        LspOp::RenameFile => {
            let source = input.target_uri_or_file("rename_file")?;
            let source_contained = client.workspace().resolve_contained(source)?;
            let destination = input.rename_file_destination(&source_contained.relative_path)?;
            let renamed = client
                .rename_file(&source_contained.uri, &destination)
                .await?;
            let support_note = if renamed.will_rename_supported {
                format!(
                    "{} text edit(s) across {} file(s)",
                    renamed.proposal.total_text_edits,
                    renamed.proposal.touched_files.len()
                )
            } else {
                "move-only (server does not implement workspace/willRenameFiles)".to_owned()
            };
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Validated immutable file rename proposal `{}` -> `{}` ({support_note}).",
                        renamed.old_relative_path, renamed.new_relative_path
                    ),
                }],
                details_json: json!({
                    "op": "rename_file",
                    "old_uri": renamed.old_uri,
                    "old_relative_path": renamed.old_relative_path,
                    "new_uri": renamed.new_uri,
                    "new_relative_path": renamed.new_relative_path,
                    "will_rename_supported": renamed.will_rename_supported,
                    "proposal": renamed.proposal,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Reload => {
            let reloaded = client.reload(input.params).await?;
            let label = reloaded
                .server_name
                .as_deref()
                .unwrap_or("unknown-lsp-server");
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Reloaded LSP server `{label}` via `{}` (reconciled {} updated, {} closed).",
                        reloaded.method,
                        reloaded.reconciled.updated_count,
                        reloaded.reconciled.closed_count
                    ),
                }],
                details_json: json!({
                    "op": "reload",
                    "reload": reloaded,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Capabilities => {
            let caps = client.capabilities().await?;
            let label = caps.server_name.as_deref().unwrap_or("unknown-lsp-server");
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Capabilities for `{label}`: {} advertised feature(s).",
                        caps.supported_features.len()
                    ),
                }],
                details_json: json!({
                    "op": "capabilities",
                    "server_name": caps.server_name,
                    "server_version": caps.server_version,
                    "supported_features": caps.supported_features,
                    "capabilities": caps.raw_capabilities,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Request => {
            let method = input.raw_method()?.to_owned();
            let params = build_raw_request_params(client, &input).await?;
            let response = client.raw_request(&method, params).await?;
            let rendered =
                serde_json::to_string_pretty(&response).unwrap_or_else(|_| "null".to_owned());
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("LSP `{method}` response:\n{rendered}"),
                }],
                details_json: json!({
                    "op": "request",
                    "method": method,
                    "result": response,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }

        LspOp::Status | LspOp::Shutdown => Err(SdkError::Internal(
            "LSP lifecycle/status op reached client dispatch".to_owned(),
        )),
    }
}

fn location_output(op: &str, empty_message: &str, locations: &[Location]) -> ToolOutput {
    let text = if locations.is_empty() {
        empty_message.to_owned()
    } else {
        locations
            .iter()
            .map(|location| format!("{}:{}", location.uri, location.range.start.one_based()))
            .collect::<Vec<_>>()
            .join("\n")
    };
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json: json!({
            "op": op,
            "locations": locations,
        }),
        is_error: false,
        artifacts: Vec::new(),
    }
}

async fn build_raw_request_params(
    client: &LspMuxClient,
    input: &LspToolInput,
) -> Result<Value, LspError> {
    if input.params.is_some() && input.payload.is_some() {
        return Err(LspError::InvalidArgument(
            "LSP `request` cannot specify both `params` and `payload`".to_owned(),
        ));
    }
    if (input.params.is_some() || input.payload.is_some()) && input.target().is_some() {
        return Err(LspError::InvalidArgument(
            "LSP `request` cannot combine `file`/`uri` with explicit `params` or `payload`"
                .to_owned(),
        ));
    }
    if let Some(ref explicit_params) = input.params {
        return Ok(explicit_params.clone());
    }
    if let Some(ref raw_payload) = input.payload {
        return serde_json::from_str::<Value>(raw_payload).map_err(|error| {
            LspError::InvalidArgument(format!("invalid JSON in `payload`: {error}"))
        });
    }
    if let Some(target) = input.target() {
        client.reconcile_file_from_disk(target).await?;
        let contained = client.workspace().resolve_contained(target)?;
        if input.line.is_some() || input.symbol.is_some() || input.character.is_some() {
            let pos = input.resolve_position(client, target, "request").await?;
            return Ok(json!({
                "textDocument": { "uri": contained.uri },
                "position": pos,
            }));
        }
        return Ok(json!({
            "textDocument": { "uri": contained.uri }
        }));
    }
    Ok(json!({}))
}
