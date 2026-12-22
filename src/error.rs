//! Typed error definitions for `oms-tool-lsp` (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, Phase 3).

use oms_confinement::ConfinementError;
use oms_contracts::SessionId;
use oms_sdk::SdkError;
use thiserror::Error;

/// Unified error surface for LSP 3.17 framing, URI containment, capability attenuation,
/// confined process supervision, and `WorkspaceEditProposal` validation.
#[derive(Debug, Error)]
pub enum LspError {
    /// Child language server requested broader capabilities than the parent session holds.
    #[error("authority amplification denied for LSP server `{server_id}`: {reason}")]
    AuthorityAmplification { server_id: String, reason: String },

    /// Parent session lacks `Delegate` permission required to attenuate authority to LSP child.
    #[error("delegation denied for LSP server `{server_id}`: {reason}")]
    DelegationDenied { server_id: String, reason: String },

    /// Required capability (such as `ProcessSpawn` or `FsRead`) was not granted.
    #[error("capability denied for LSP operation `{op}`: {reason}")]
    CapabilityDenied { op: String, reason: String },

    /// Parent authority for this LSP server was revoked; child tree killed and calls fail closed.
    #[error("LSP server `{server_id}` in {session_id} has been revoked")]
    Revoked {
        server_id: String,
        session_id: SessionId,
    },

    /// Cross-session access violation.
    #[error("LSP session mismatch: expected {expected}, got {actual}")]
    SessionMismatch {
        expected: SessionId,
        actual: SessionId,
    },

    /// Confinement policy violates zero-ambient-authority invariant.
    #[error("invalid confinement policy for LSP server `{server_id}`: {reason}")]
    InvalidPolicy { server_id: String, reason: String },

    /// Underlying Linux OS confinement error (`oms-confinement`).
    #[error("OS confinement error: {0}")]
    Confinement(#[from] ConfinementError),

    /// Target `file://` URI or path escapes the authorized workspace root (or uses `..`).
    #[error("URI or path `{target}` rejected: outside authorized workspace ({reason})")]
    OutsideWorkspace { target: String, reason: String },

    /// Target URI inside a `WorkspaceEdit` touches a protected workspace path (e.g. `.git/config`).
    #[error("workspace edit target `{target}` rejected: protected path ({reason})")]
    ProtectedWorkspacePath { target: String, reason: String },

    /// Invalid or overlapping `WorkspaceEdit` returned by language server.
    #[error("invalid WorkspaceEdit proposal: {0}")]
    InvalidWorkspaceEdit(String),

    /// `Content-Length` frame body exceeded configured `max_frame_bytes` (checked pre-allocation).
    #[error(
        "LSP frame Content-Length ({content_length} bytes) exceeds max_frame_bytes ({max_frame_bytes} bytes)"
    )]
    FrameTooLarge {
        content_length: u64,
        max_frame_bytes: usize,
    },

    /// Header block exceeded configured `max_header_bytes` before `\r\n\r\n`.
    #[error("LSP header block exceeds max_header_bytes ({max_header_bytes} bytes)")]
    HeaderTooLarge { max_header_bytes: usize },

    /// Malformed `Content-Length` framing or invalid JSON-RPC 2.0 wire payload.
    #[error("LSP protocol framing error: {0}")]
    Framing(String),

    /// JSON-RPC 2.0 protocol or schema violation.
    #[error("LSP JSON-RPC protocol error: {0}")]
    Protocol(String),

    /// Language server returned a JSON-RPC 2.0 error response.
    #[error("LSP server error {code}: {message}")]
    ServerRpc {
        code: i64,
        message: String,
        data: Option<serde_json::Value>,
    },

    /// Request exceeded bounded timeout.
    #[error("LSP request `{method}` timed out after {timeout_ms}ms")]
    Timeout { method: String, timeout_ms: u64 },

    /// Invalid caller argument or document version state.
    #[error("invalid LSP argument: {0}")]
    InvalidArgument(String),

    /// Underlying stdio transport closed.
    #[error("LSP stdio transport closed: {0}")]
    TransportClosed(String),

    /// OS I/O error.
    #[error("LSP I/O error: {0}")]
    Io(String),
}

impl From<LspError> for SdkError {
    fn from(err: LspError) -> Self {
        match err {
            LspError::AuthorityAmplification { .. }
            | LspError::DelegationDenied { .. }
            | LspError::CapabilityDenied { .. }
            | LspError::Revoked { .. }
            | LspError::SessionMismatch { .. }
            | LspError::InvalidPolicy { .. }
            | LspError::Confinement(_)
            | LspError::OutsideWorkspace { .. }
            | LspError::ProtectedWorkspacePath { .. } => Self::CapabilityDenied(err.to_string()),
            LspError::InvalidArgument(_) => Self::InvalidArgument(err.to_string()),
            other => Self::Internal(other.to_string()),
        }
    }
}
