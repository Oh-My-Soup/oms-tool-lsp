//! `oms-tool-lsp` — Confined LSP 3.17 `Content-Length` JSON-RPC 2.0 multiplexer tool
//! with transitive capability attenuation, live [`DiagnosticsLedger`], and immutable
//! [`WorkspaceEditProposal`] validation for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, Phase 3).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Pre-allocation `Content-Length` cap (`DEFAULT_MAX_FRAME_BYTES` = 16 MiB) preventing OOM.
//! - Transitive capability attenuation via [`oms_kernel::delegate_capabilities`] (`LspServerPrincipal`)
//!   with sanitized child environment and whole-tree termination (`ConfinedChild::kill_tree`).
//! - Strict lexical + canonical `file://` URI containment rejecting `..`, non-`file://` schemes,
//!   outside-workspace targets (`file:///etc/passwd`, `~/.bashrc`), and protected `.git/` edits.
//! - `rename` and `code_action` return validated immutable [`WorkspaceEditProposal`]s and never
//!   mutate workspace files directly.

#![forbid(unsafe_code)]

pub mod authority;
pub mod error;
pub mod framing;
pub mod mux;
pub mod tool;
pub mod types;
pub mod uri;

pub use authority::{
    admit_lsp_capabilities, capability_set_from_specs, required_lsp_server_capabilities,
    LspServerPrincipal, LSP_SERVER_PROGRAM_HANDLE, WORKSPACE_ROOT_HANDLE,
};
pub use error::LspError;
pub use framing::{
    encode_lsp_frame, parse_content_length, read_lsp_frame, write_lsp_frame,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES,
};
pub use mux::{
    default_sanitized_lsp_env, DocumentSymbolsResult, LspClientConfig, LspInitializeResult,
    LspMuxClient, OpenDocumentState, DEFAULT_LSP_REQUEST_TIMEOUT,
};
pub use oms_sdk::Tool as ToolExecutor;
pub use tool::{LspExecutionMode, LspTool, LspToolConfig, LSP_TOOL_ID};
pub use types::{
     sort_and_validate_text_edits, CodeActionProposal, Diagnostic, DiagnosticSeverity,
    DiagnosticsLedger, DocumentSymbol, FileDiagnosticsSnapshot, HoverInfo, Location, LocationLink,
    Position, ProposedFileOperation, PublishDiagnosticsParams, Range, RawWorkspaceEdit,
    SymbolInformation, TextEdit, WorkspaceEditProposal,
};
pub use uri::{file_uri_to_path, infer_language_id, path_to_file_uri, ContainedUri, WorkspaceRoot};

use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
use oms_sdk::{default_handshake_info, RpcToolServer, SdkError};
use oms_wire::proto::HandshakeInfo;
use oms_wire::WireLimits;
use std::sync::Arc;

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-lsp";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-lsp`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-lsp`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`LspTool`] for `config`.
pub fn build_rpc_server(config: LspToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(LspTool::new(config)))
}

/// Serve [`LspTool`] over process stdin/stdout using the OMS Protobuf RPC protocol.
pub async fn serve_tool_stdio(
    config: LspToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
