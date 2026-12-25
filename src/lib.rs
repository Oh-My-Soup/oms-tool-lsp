//! `oms-tool-lsp` — Confined LSP 3.17 `Content-Length` JSON-RPC 2.0 multiplexer tool
//! with transitive capability attenuation, live [`DiagnosticsLedger`], immutable
//! [`WorkspaceEditProposal`] validation, transactional confined edit application,
//! workspace toolchain diagnostics, built-in server auto-discovery, CLI linter adapters,
//! and post-edit writethrough for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Pre-allocation `Content-Length` cap (`DEFAULT_MAX_FRAME_BYTES` = 16 MiB) preventing OOM.
//! - Transitive capability attenuation via [`oms_kernel::delegate_capabilities`] (`LspServerPrincipal`)
//!   with sanitized child environment and termination of the whole process tree on shutdown and on
//!   revocation ([`LspTool::revoke_session`]).
//! - Servers run in the OS sandbox unless [`LspExecutionMode::CleanEnvProcess`] is chosen. If the
//!   system cannot confine a server, it is not started.
//! - Strict lexical + canonical `file://` URI containment rejecting `..`, non-`file://` schemes,
//!   outside-workspace targets (`file:///etc/passwd`, `~/.bashrc`), and protected `.git`/`.oms`
//!   reserved metadata edits.
//! - `rename`, `rename_file`, and `code_action` return validated immutable [`WorkspaceEditProposal`]s
//!   and never mutate workspace files directly inside [`LspTool`].

#![forbid(unsafe_code)]

pub mod authority;
pub mod catalog;
pub mod edits;
pub mod error;
pub mod framing;
pub mod linters;
pub mod mux;
pub mod position;
pub mod tool;
pub mod types;
pub mod uri;
pub mod workspace_diagnostics;
pub mod writethrough;

use std::sync::Arc;

pub use authority::{
    LSP_SERVER_PROGRAM_HANDLE, LspServerPrincipal, WORKSPACE_ROOT_HANDLE, admit_lsp_capabilities,
    capability_set_from_specs, required_lsp_server_capabilities,
};
pub use catalog::{
    BUILTIN_LSP_SERVERS, BuiltinServerSpec, DiscoveredServer, MAX_DISCOVERY_ROOT_ENTRIES,
    ServerDiscoveryOptions, builtin_servers_for_file, discover_workspace_servers,
    discover_workspace_servers_with_options, lookup_builtin_server,
};
pub use edits::{
    AppliedFileOperation, AppliedWorkspaceEditReport, MAX_EDIT_FILE_BYTES, MAX_PROPOSAL_OPERATIONS,
    MAX_PROPOSAL_TOTAL_BYTES, PatchedFileKind, PatchedFilePreview, WorkspaceEditPreview,
    apply_text_edits_to_string, apply_workspace_edit_proposal, preview_workspace_edit_proposal,
};
pub use error::LspError;
pub use framing::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, encode_lsp_frame, parse_content_length,
    read_lsp_frame, write_lsp_frame,
};
pub use linters::{
    BiomeAdapter, CliLintOutcome, CliLinterAdapter, CliLinterConfig, CliLinterKind,
    DEFAULT_CLI_LINTER_MAX_OUTPUT_BYTES, DEFAULT_CLI_LINTER_TIMEOUT, MAX_CLI_LINTER_DIAGNOSTICS,
    SwiftLintAdapter, detect_workspace_cli_linters, parse_biome_diagnostics_json,
    parse_swiftlint_diagnostics_json,
};
pub use mux::{
    DEFAULT_ALLOWED_RAW_LSP_METHODS, DEFAULT_LSP_REQUEST_TIMEOUT, DENIED_RAW_LSP_METHODS,
    DocumentSymbolsResult, LspClientConfig, LspInitializeResult, LspMuxClient, MAX_RAW_METHOD_LEN,
    MAX_RAW_REQUEST_PAYLOAD_BYTES, OpenDocumentState, default_sanitized_lsp_env,
    is_allowed_raw_lsp_method, validate_raw_lsp_method,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use position::{
    MAX_SYMBOL_SPEC_BYTES, SymbolSpec, byte_offset_for_utf16_col,
    first_non_whitespace_utf16_column, parse_symbol_spec, resolve_symbol_column_in_line,
    resolve_symbol_position_in_text, utf16_col_for_byte_offset,
};
pub use tool::{
    ConfiguredServerStatus, LSP_TOOL_ID, LanguageServer, LspExecutionMode, LspTool, LspToolConfig,
    LspToolStatus,
};
pub use types::{
    CodeActionProposal, Diagnostic, DiagnosticSeverity, DiagnosticsLedger, DocumentSymbol,
    FileDiagnosticsSnapshot, FileRenameProposal, FormattingOptions, HoverInfo, Location,
    LocationLink, LspCapabilitiesSummary, LspCapabilityFeature, LspClientState, LspClientStatus,
    LspReloadResult, Position, ProposedFileOperation, PublishDiagnosticsParams, Range,
    RawWorkspaceEdit, ReconcileOutcome, ReconcileSummary, SymbolInformation, TextEdit,
    WorkspaceEditProposal, sort_and_validate_text_edits,
};
pub use uri::{ContainedUri, WorkspaceRoot, file_uri_to_path, infer_language_id, path_to_file_uri};
pub use workspace_diagnostics::{
    DEFAULT_MAX_DIAGNOSTICS_PER_TOOLCHAIN, DEFAULT_WORKSPACE_DIAGNOSTICS_MAX_OUTPUT_BYTES,
    DEFAULT_WORKSPACE_DIAGNOSTICS_TIMEOUT, DetectedToolchain, ToolchainCheckReport,
    ToolchainDiagnostic, ToolchainKind, WorkspaceDiagnosticsConfig, WorkspaceDiagnosticsReport,
    WorkspaceDiagnosticsRunner, parse_cargo_json_diagnostics, parse_go_diagnostics,
    parse_pyright_json_diagnostics, parse_tsc_diagnostics,
};
pub use writethrough::{
    DEFAULT_WRITETHROUGH_DIAGNOSTICS_TIMEOUT, FormatStatus, LspWritethroughOptions,
    LspWritethroughService, MAX_WRITETHROUGH_DIAGNOSTICS, WritethroughOutcome,
};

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
