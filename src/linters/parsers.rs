//! JSON output parsers for Biome and `SwiftLint` CLI diagnostic adapters.

use serde::Deserialize;
use serde_json::{Value, json};

use super::MAX_CLI_LINTER_DIAGNOSTICS;
use crate::{
    error::LspError,
    types::{Diagnostic, DiagnosticSeverity, Position, Range},
    uri::WorkspaceRoot,
};

#[derive(Debug, Deserialize)]
struct BiomeReport {
    diagnostics: Option<Vec<BiomeDiagnosticItem>>,
}

#[derive(Debug, Deserialize)]
struct BiomeDiagnosticItem {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    message: Option<Value>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    location: Option<BiomeLocation>,
}

#[derive(Debug, Deserialize)]
struct BiomeLocation {
    #[serde(default)]
    path: Option<Value>,
    #[serde(default)]
    start: Option<BiomePos>,
    #[serde(default)]
    end: Option<BiomePos>,
}

#[derive(Debug, Deserialize)]
struct BiomePos {
    line: u32,
    column: u32,
}

/// Parse Biome `--reporter=json` stdout into LSP [`Diagnostic`]s for `target_relative_path`.
///
/// Returns `(diagnostics, incomplete)` where `incomplete` is `true` when the JSON schema is
/// partial, diagnostics were skipped, or the cap was reached (faithful to `biome-client.ts`).
pub fn parse_biome_diagnostics_json(
    workspace: &WorkspaceRoot,
    target_relative_path: &str,
    json_output: &str,
) -> Result<(Vec<Diagnostic>, bool), LspError> {
    let target = workspace.resolve_contained(target_relative_path)?;
    let report: BiomeReport = serde_json::from_str(json_output).map_err(|error| {
        LspError::Protocol(format!("failed parsing Biome JSON diagnostics: {error}"))
    })?;
    let Some(items) = report.diagnostics else {
        return Ok((Vec::new(), true));
    };

    let mut diagnostics = Vec::new();
    let mut incomplete = false;
    for item in items {
        let Some(location) = item.location else {
            incomplete = true;
            continue;
        };
        let Some(raw_path) = extract_biome_path(location.path.as_ref()) else {
            incomplete = true;
            continue;
        };
        let Ok(contained) = workspace.resolve_contained(raw_path) else {
            incomplete = true;
            continue;
        };
        if contained.relative_path != target.relative_path {
            incomplete = true;
            continue;
        }
        if diagnostics.len() >= MAX_CLI_LINTER_DIAGNOSTICS {
            incomplete = true;
            break;
        }

        let start = location.start.as_ref().map_or(
            Position {
                line: 0,
                character: 0,
            },
            |pos| Position {
                line: pos.line.saturating_sub(1),
                character: pos.column.saturating_sub(1),
            },
        );
        let end = location.end.as_ref().map_or(start, |pos| Position {
            line: pos.line.saturating_sub(1),
            character: pos.column.saturating_sub(1),
        });
        let severity = match item
            .severity
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("error" | "fatal") => DiagnosticSeverity::Error,
            Some("info" | "information") => DiagnosticSeverity::Information,
            Some("hint") => DiagnosticSeverity::Hint,
            _ => DiagnosticSeverity::Warning,
        };
        let message = extract_biome_message(item.message.as_ref(), item.description.as_deref());
        diagnostics.push(Diagnostic {
            range: Range { start, end },
            severity: Some(severity),
            code: item.category.map(|cat| json!(cat)),
            source: Some("biome".to_owned()),
            message,
        });
    }

    Ok((diagnostics, incomplete))
}

fn extract_biome_path(path_value: Option<&Value>) -> Option<&str> {
    let val = path_value?;
    if let Some(text) = val.as_str() {
        return Some(text);
    }
    val.get("file").and_then(Value::as_str)
}

fn extract_biome_message(message: Option<&Value>, description: Option<&str>) -> String {
    if let Some(val) = message {
        if let Some(text) = val.as_str() {
            if !text.is_empty() {
                return text.to_owned();
            }
        }
        if let Some(arr) = val.as_array() {
            let joined: String = arr
                .iter()
                .filter_map(|node| node.get("content").and_then(Value::as_str))
                .collect();
            if !joined.is_empty() {
                return joined;
            }
        }
    }
    description.unwrap_or("Biome diagnostic").to_owned()
}

#[derive(Debug, Deserialize)]
struct SwiftLintViolation {
    line: u32,
    #[serde(default)]
    character: Option<u32>,
    reason: String,
    rule_id: String,
    severity: String,
}

/// Parse `swiftlint lint --quiet --reporter json` stdout into LSP [`Diagnostic`]s.
///
/// Returns `(diagnostics, incomplete)`.
pub fn parse_swiftlint_diagnostics_json(
    json_output: &str,
) -> Result<(Vec<Diagnostic>, bool), LspError> {
    let violations: Vec<SwiftLintViolation> =
        serde_json::from_str(json_output).map_err(|error| {
            LspError::Protocol(format!(
                "failed parsing SwiftLint JSON diagnostics: {error}"
            ))
        })?;
    let mut diagnostics = Vec::with_capacity(violations.len().min(MAX_CLI_LINTER_DIAGNOSTICS));
    let mut incomplete = false;
    for violation in violations {
        if diagnostics.len() >= MAX_CLI_LINTER_DIAGNOSTICS {
            incomplete = true;
            break;
        }
        let pos = Position {
            line: violation.line.saturating_sub(1),
            character: violation.character.unwrap_or(1).saturating_sub(1),
        };
        let severity = if violation.severity.eq_ignore_ascii_case("error") {
            DiagnosticSeverity::Error
        } else {
            DiagnosticSeverity::Warning
        };
        diagnostics.push(Diagnostic {
            range: Range {
                start: pos,
                end: pos,
            },
            severity: Some(severity),
            code: Some(json!(violation.rule_id)),
            source: Some("swiftlint".to_owned()),
            message: violation.reason,
        });
    }
    Ok((diagnostics, incomplete))
}
