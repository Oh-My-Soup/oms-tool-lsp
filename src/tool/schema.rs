//! JSON Schema definition for [`super::LspTool`] input arguments.

use serde_json::{Value, json};

pub(super) fn lsp_tool_input_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "op": {
                "type": "string",
                "enum": [
                    "initialize",
                    "did_open",
                    "did_change",
                    "diagnostics",
                    "hover",
                    "definition",
                    "type_definition",
                    "implementation",
                    "references",
                    "document_symbols",
                    "workspace_symbols",
                    "code_action",
                    "rename",
                    "rename_file",
                    "status",
                    "reload",
                    "capabilities",
                    "request",
                    "shutdown"
                ],
                "description": "LSP multiplexer operation to perform."
            },
            "uri": {
                "type": "string",
                "description": "Workspace-contained `file://` URI."
            },
            "file": {
                "type": "string",
                "description": "Workspace-relative file path (alternative to `uri`)."
            },
            "language_id": {
                "type": "string",
                "description": "LSP languageId for `did_open`. Also selects the server, by default from the file extension. Needed for calls without a file if several servers are configured."
            },
            "text": {
                "type": "string",
                "description": "Full document text for `did_open` or `did_change`."
            },
            "version": {
                "type": "integer",
                "minimum": 1,
                "description": "Optional explicit monotonic document version for `did_change`."
            },
            "line": {
                "type": "integer",
                "minimum": 0,
                "description": "0-based line number when `symbol` is omitted, or 1-based line number (>= 1) when resolving `symbol` / `symbol#N`."
            },
            "character": {
                "type": "integer",
                "minimum": 0,
                "description": "0-based UTF-16 character column (mutually exclusive with `symbol`)."
            },
            "symbol": {
                "type": "string",
                "description": "Identifier or `symbol#N` occurrence spec resolved in UTF-16 code units on 1-based `line` (or across the file when `line` is omitted)."
            },
            "end_line": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional 0-based end line for `code_action` range."
            },
            "end_character": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional 0-based end character for `code_action` range."
            },
            "include_declaration": {
                "type": "boolean",
                "description": "Include declaration in `references` results (default true)."
            },
            "query": {
                "type": "string",
                "description": "Search query string for `workspace_symbols`, or fallback LSP method name for `request`."
            },
            "new_name": {
                "type": "string",
                "description": "Replacement identifier for `rename`, or destination filename/path for `rename_file`."
            },
            "only": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional CodeActionKind filter list for `code_action`."
            },
            "method": {
                "type": "string",
                "description": "Allowlisted LSP JSON-RPC method name for `request`."
            },
            "params": {
                "description": "Optional JSON params for `request`, or configuration settings object for `reload`."
            },
            "payload": {
                "type": "string",
                "description": "Optional JSON-encoded params string for `request` (alternative to `params`)."
            },
            "restart": {
                "type": "boolean",
                "description": "When true on `reload`, shuts down and respawns the selected language server."
            }
        },
        "required": ["op"]
    })
}
