//! Allowlist and fail-closed payload validation for bounded raw LSP `request` invocations.

use serde_json::Value;

use crate::{
    error::LspError,
    uri::{WorkspaceRoot, has_file_scheme},
};

/// Maximum length of an LSP JSON-RPC method name accepted by `request`.
pub const MAX_RAW_METHOD_LEN: usize = 128;

/// Hard upper bound on serialized JSON params for a raw LSP `request` (256 KiB).
pub const MAX_RAW_REQUEST_PAYLOAD_BYTES: usize = 256 * 1024;

/// Maximum JSON nesting depth inspected when validating URIs inside raw `request` params.
const MAX_JSON_INSPECTION_DEPTH: usize = 32;

/// Lifecycle and mutating LSP methods that are ALWAYS forbidden via raw `request`, even if
/// included in `extra_allowed_raw_methods`.
pub const DENIED_RAW_LSP_METHODS: &[&str] = &[
    "initialize",
    "initialized",
    "shutdown",
    "exit",
    "$/cancelRequest",
    "workspace/executeCommand",
    "workspace/applyEdit",
    "workspace/didChangeConfiguration",
    "workspace/didChangeWatchedFiles",
    "workspace/didCreateFiles",
    "workspace/didRenameFiles",
    "workspace/didDeleteFiles",
    "textDocument/didOpen",
    "textDocument/didChange",
    "textDocument/didClose",
    "textDocument/didSave",
    "client/registerCapability",
    "client/unregisterCapability",
];

/// Default safe allowlist of read-only LSP 3.17 and well-known server extension query methods
/// permitted by `request`.
pub const DEFAULT_ALLOWED_RAW_LSP_METHODS: &[&str] = &[
    "textDocument/hover",
    "textDocument/definition",
    "textDocument/declaration",
    "textDocument/typeDefinition",
    "textDocument/implementation",
    "textDocument/references",
    "textDocument/documentHighlight",
    "textDocument/documentSymbol",
    "textDocument/codeLens",
    "textDocument/foldingRange",
    "textDocument/selectionRange",
    "textDocument/prepareCallHierarchy",
    "callHierarchy/incomingCalls",
    "callHierarchy/outgoingCalls",
    "textDocument/prepareTypeHierarchy",
    "typeHierarchy/supertypes",
    "typeHierarchy/subtypes",
    "textDocument/semanticTokens/full",
    "textDocument/semanticTokens/range",
    "textDocument/inlayHint",
    "textDocument/signatureHelp",
    "textDocument/completion",
    "textDocument/diagnostic",
    "textDocument/prepareRename",
    "textDocument/formatting",
    "textDocument/rangeFormatting",
    "textDocument/switchSourceHeader",
    "workspace/symbol",
    "workspace/diagnostic",
    "rust-analyzer/expandMacro",
    "rust-analyzer/analyzerStatus",
    "rust-analyzer/syntaxTree",
    "rust-analyzer/viewHir",
    "rust-analyzer/viewMir",
    "rust-analyzer/viewItemTree",
    "rust-analyzer/viewCrateGraph",
    "rust-analyzer/relatedTests",
    "rust-analyzer/runnables",
    "rust-analyzer/parentModule",
    "rust-analyzer/externalDocs",
    "rust-analyzer/matchingBrace",
    "rust-analyzer/openCargoToml",
    "clangd/switchSourceHeader",
    "experimental/serverStatus",
    "experimental/externalDocs",
    "experimental/parentModule",
    "experimental/runnables",
    "experimental/ssr",
];

/// Returns `true` if `method` is permitted for raw LSP `request` under the default allowlist
/// plus `extra_allowed` (always respecting [`DENIED_RAW_LSP_METHODS`] and syntax validation).
pub fn is_allowed_raw_lsp_method(method: &str, extra_allowed: &[String]) -> bool {
    validate_raw_lsp_method(method, extra_allowed).is_ok()
}

/// Validate `method` syntax, enforce [`DENIED_RAW_LSP_METHODS`], and verify membership in
/// [`DEFAULT_ALLOWED_RAW_LSP_METHODS`] or `extra_allowed`.
pub fn validate_raw_lsp_method(method: &str, extra_allowed: &[String]) -> Result<(), LspError> {
    if method.is_empty() || method.len() > MAX_RAW_METHOD_LEN {
        return Err(LspError::InvalidArgument(format!(
            "raw LSP method must be 1..={MAX_RAW_METHOD_LEN} ASCII bytes"
        )));
    }
    if !is_valid_method_syntax(method) {
        return Err(LspError::InvalidArgument(format!(
            "raw LSP method `{method}` contains invalid characters"
        )));
    }
    if DENIED_RAW_LSP_METHODS.contains(&method) {
        return Err(LspError::CapabilityDenied {
            op: "lsp_raw_request".to_owned(),
            reason: format!(
                "LSP method `{method}` is forbidden through raw `request`; use dedicated operations"
            ),
        });
    }
    let in_default = DEFAULT_ALLOWED_RAW_LSP_METHODS.contains(&method);
    let in_extra = extra_allowed.iter().any(|allowed| allowed == method);
    if !in_default && !in_extra {
        return Err(LspError::CapabilityDenied {
            op: "lsp_raw_request".to_owned(),
            reason: format!("LSP method `{method}` is not in the safe raw-request allowlist"),
        });
    }
    Ok(())
}

/// Bound serialized payload size and verify that every `file:` URI or URI/path-named field inside
/// `params` stays strictly contained within `workspace`.
pub(crate) fn validate_raw_request_params(
    workspace: &WorkspaceRoot,
    params: &Value,
    max_bytes: usize,
) -> Result<(), LspError> {
    let encoded = serde_json::to_vec(params).map_err(|error| {
        LspError::InvalidArgument(format!("failed serializing raw LSP params: {error}"))
    })?;
    if encoded.len() > max_bytes {
        return Err(LspError::InvalidArgument(format!(
            "raw LSP request params ({} bytes) exceed limit ({max_bytes} bytes)",
            encoded.len()
        )));
    }
    inspect_value_uris(workspace, params, false, 0)
}

fn is_valid_method_syntax(method: &str) -> bool {
    if method.starts_with('/') || method.ends_with('/') || method.contains("//") {
        return false;
    }
    method.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'-' | b'.' | b'$')
    })
}

fn is_uri_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "uri"
        || lower == "uris"
        || lower.ends_with("uri")
        || lower.ends_with("uris")
        || matches!(
            lower.as_str(),
            "path"
                | "paths"
                | "filepath"
                | "filepaths"
                | "file_path"
                | "file_paths"
                | "rootpath"
                | "root_path"
                | "sourcepath"
                | "source_path"
                | "targetpath"
                | "target_path"
                | "oldpath"
                | "old_path"
                | "newpath"
                | "new_path"
        )
}

fn inspect_value_uris(
    workspace: &WorkspaceRoot,
    value: &Value,
    inside_uri_field: bool,
    depth: usize,
) -> Result<(), LspError> {
    if depth > MAX_JSON_INSPECTION_DEPTH {
        return Err(LspError::InvalidArgument(format!(
            "raw LSP request params exceed maximum nesting depth ({MAX_JSON_INSPECTION_DEPTH})"
        )));
    }
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            let stripped = text.trim_matches(|ch: char| ch.is_whitespace() || ch.is_control());
            if inside_uri_field || has_file_scheme(trimmed) || has_file_scheme(stripped) {
                workspace.resolve_contained(text)?;
                if stripped != trimmed {
                    workspace.resolve_contained(stripped)?;
                }
            }
        }
        Value::Array(items) => {
            let next_depth = depth.saturating_add(1);
            for item in items {
                inspect_value_uris(workspace, item, inside_uri_field, next_depth)?;
            }
        }
        Value::Object(map) => {
            let next_depth = depth.saturating_add(1);
            for (key, entry) in map {
                let key_stripped =
                    key.trim_matches(|ch: char| ch.is_whitespace() || ch.is_control());
                if has_file_scheme(key.trim()) || has_file_scheme(key_stripped) {
                    workspace.resolve_contained(key)?;
                    if key_stripped != key.trim() {
                        workspace.resolve_contained(key_stripped)?;
                    }
                }
                inspect_value_uris(workspace, entry, is_uri_key(key), next_depth)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::uri::path_to_file_uri;

    #[test]
    fn raw_request_params_rejects_case_whitespace_single_slash_and_broad_uri_keys() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");
        let valid_uri = path_to_file_uri(&tmp.path().join("src/lib.rs"));

        // Valid workspace-contained payload passes.
        let valid = json!({
            "textDocument": { "uri": valid_uri },
            "uris": [valid_uri],
            "fileUri": valid_uri,
            "document_uri": valid_uri,
            "path": "src/lib.rs"
        });
        validate_raw_request_params(&ws, &valid, MAX_RAW_REQUEST_PAYLOAD_BYTES)
            .expect("contained params pass");

        let bypass_cases = [
            json!({ "textDocument": { "uri": "FILE:///etc/passwd" } }),
            json!({ "extra": "FILE:///etc/passwd" }),
            json!({ "extra": "File:///etc/passwd" }),
            json!({ "extra": " file:///etc/passwd" }),
            json!({ "extra": "\tfile:///etc/passwd\n" }),
            json!({ "extra": "file:/etc/passwd" }),
            json!({ "extra": "FILE:/etc/passwd" }),
            json!({ "uris": [valid_uri, "file:///etc/passwd"] }),
            json!({ "uris": ["/etc/passwd"] }),
            json!({ "fileUri": "../escape.rs" }),
            json!({ "sourceUri": "/etc/passwd" }),
            json!({ "document_uri": "file:///etc/passwd" }),
            json!({ "document_uri": "/etc/passwd" }),
            json!({ "path": "/etc/passwd" }),
            json!({ "path": "../escape.rs" }),
            json!({ "path": "file:/etc/passwd" }),
            json!({ "rootPath": "/etc" }),
            json!({ "file:///etc/passwd": [] }),
        ];

        for payload in bypass_cases {
            let err = validate_raw_request_params(&ws, &payload, MAX_RAW_REQUEST_PAYLOAD_BYTES)
                .expect_err(&format!("bypass payload must be rejected: {payload}"));
            assert!(
                matches!(err, LspError::OutsideWorkspace { .. }),
                "expected OutsideWorkspace for {payload}, got {err:?}"
            );
        }
    }
}
