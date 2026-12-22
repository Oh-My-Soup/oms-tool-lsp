//! Arguments of a call of the LSP tool.

use oms_sdk::SdkError;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    error::LspError,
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
    References,
    DocumentSymbols,
    WorkspaceSymbols,
    CodeAction,
    Rename,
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
            LspError::InvalidArgument(format!("LSP `{op_name}` requires 0-based `line`"))
        })?;
        let character = self.character.unwrap_or(0);
        Ok(Position { line, character })
    }

    pub(super) fn range(&self, op_name: &str) -> Result<Range, LspError> {
        let start = self.position(op_name)?;
        let end = Position {
            line: self.end_line.unwrap_or(start.line),
            character: self.end_character.unwrap_or(start.character),
        };
        Ok(Range { start, end })
    }
}
