//! Arguments of a call of the LSP tool.

use oms_sdk::SdkError;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    error::LspError,
    mux::LspMuxClient,
    types::{Position, Range},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum LspOp {
    Initialize,
    DidOpen,
    DidChange,
    Diagnostics,
    Hover,
    Definition,
    TypeDefinition,
    Implementation,
    References,
    DocumentSymbols,
    WorkspaceSymbols,
    CodeAction,
    Rename,
    RenameFile,
    Status,
    Reload,
    Capabilities,
    Request,
    Shutdown,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LspToolInput {
    pub(super) op: LspOp,
    #[serde(default)]
    pub(super) uri: Option<String>,
    #[serde(default)]
    pub(super) file: Option<String>,
    #[serde(default)]
    pub(super) language_id: Option<String>,
    #[serde(default)]
    pub(super) text: Option<String>,
    #[serde(default)]
    pub(super) version: Option<i64>,
    #[serde(default)]
    pub(super) line: Option<u32>,
    #[serde(default)]
    pub(super) character: Option<u32>,
    #[serde(default)]
    pub(super) symbol: Option<String>,
    #[serde(default)]
    pub(super) end_line: Option<u32>,
    #[serde(default)]
    pub(super) end_character: Option<u32>,
    #[serde(default)]
    pub(super) include_declaration: Option<bool>,
    #[serde(default)]
    pub(super) query: Option<String>,
    #[serde(default)]
    pub(super) new_name: Option<String>,
    #[serde(default)]
    pub(super) only: Option<Vec<String>>,
    #[serde(default)]
    pub(super) method: Option<String>,
    #[serde(default)]
    pub(super) params: Option<Value>,
    #[serde(default)]
    pub(super) payload: Option<String>,
    #[serde(default)]
    pub(super) restart: Option<bool>,
}

impl LspToolInput {
    pub(super) fn parse(arguments: &Value) -> Result<Self, SdkError> {
        Self::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid LSP tool arguments: {error}"))
        })
    }

    pub(super) fn target(&self) -> Option<&str> {
        self.uri.as_deref().or(self.file.as_deref())
    }

    pub(super) fn target_uri_or_file(&self, op_name: &str) -> Result<&str, LspError> {
        self.target().ok_or_else(|| {
            LspError::InvalidArgument(format!("LSP `{op_name}` requires `uri` or `file`"))
        })
    }

    pub(super) fn position(&self, op_name: &str) -> Result<Position, LspError> {
        let line = self.line.ok_or_else(|| {
            LspError::InvalidArgument(format!(
                "LSP `{op_name}` requires 0-based `line` (or `symbol` with optional 1-based `line`)"
            ))
        })?;
        let character = self.character.unwrap_or(0);
        Ok(Position { line, character })
    }

    /// Resolve a 0-based LSP [`Position`] from either explicit coordinates (`line` + `character`)
    /// or a symbol locator (`symbol#N` with optional 1-based `line`, resolved in UTF-16 code
    /// units).
    pub(super) async fn resolve_position(
        &self,
        client: &LspMuxClient,
        target: &str,
        op_name: &str,
    ) -> Result<Position, LspError> {
        if let Some(symbol_spec) = self.symbol.as_deref() {
            if self.character.is_some() {
                return Err(LspError::InvalidArgument(format!(
                    "LSP `{op_name}` cannot combine explicit `character` with `symbol`"
                )));
            }
            return client
                .resolve_symbol_position(target, self.line, symbol_spec)
                .await;
        }
        self.position(op_name)
    }

    pub(super) async fn resolve_range(
        &self,
        client: &LspMuxClient,
        target: &str,
        op_name: &str,
    ) -> Result<Range, LspError> {
        let start = self.resolve_position(client, target, op_name).await?;
        let end = Position {
            line: self.end_line.unwrap_or(start.line),
            character: self.end_character.unwrap_or(start.character),
        };
        Ok(Range { start, end })
    }

    pub(super) fn raw_method(&self) -> Result<&str, LspError> {
        self.method
            .as_deref()
            .or(self.query.as_deref())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                LspError::InvalidArgument(
                    "LSP `request` requires `method` (or `query`) naming the LSP JSON-RPC method"
                        .to_owned(),
                )
            })
    }

    /// Resolve the destination path/URI for `rename_file`. Bare names (without `/` or `\`)
    /// stay in the same directory as `source_relative_path`.
    pub(super) fn rename_file_destination(
        &self,
        source_relative_path: &str,
    ) -> Result<String, LspError> {
        let raw_dest = self
            .new_name
            .as_deref()
            .map(str::trim)
            .filter(|dest| !dest.is_empty())
            .ok_or_else(|| {
                LspError::InvalidArgument(
                    "LSP `rename_file` requires `new_name` (destination filename or workspace path)"
                        .to_owned(),
                )
            })?;

        if crate::uri::has_file_scheme(raw_dest)
            || raw_dest.contains('/')
            || raw_dest.contains('\\')
            || raw_dest.contains("://")
        {
            return Ok(raw_dest.to_owned());
        }

        if let Some((parent, _)) = source_relative_path.rsplit_once(['/', '\\']) {
            if !parent.is_empty() {
                return Ok(format!("{parent}/{raw_dest}"));
            }
        }
        Ok(raw_dest.to_owned())
    }
}
