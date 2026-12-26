//! Deterministic structured diagnostic parsers for `cargo check --message-format=json`,
//! `tsc --noEmit`, `go build`/`go vet`, and `pyright --outputjson`.

use serde::Deserialize;
use serde_json::json;

use super::{ToolchainDiagnostic, ToolchainKind, contain_reported_path};
use crate::{
    types::{Diagnostic, DiagnosticSeverity, Position, Range},
    uri::WorkspaceRoot,
};

#[derive(Debug, Deserialize)]
struct CargoMessageEnvelope {
    reason: String,
    #[serde(default)]
    message: Option<CargoCompilerMessage>,
}

#[derive(Debug, Deserialize)]
struct CargoCompilerMessage {
    message: String,
    #[serde(default)]
    code: Option<CargoErrorCode>,
    #[serde(default)]
    level: String,
    #[serde(default)]
    spans: Vec<CargoSpan>,
}

#[derive(Debug, Deserialize)]
struct CargoErrorCode {
    code: String,
}

#[derive(Debug, Deserialize)]
struct CargoSpan {
    file_name: String,
    line_start: u32,
    line_end: u32,
    column_start: u32,
    column_end: u32,
    #[serde(default)]
    is_primary: bool,
}

/// Parse newline-delimited JSON output from `cargo check --message-format=json`.
pub fn parse_cargo_json_diagnostics(
    workspace: &WorkspaceRoot,
    stdout: &str,
) -> Vec<ToolchainDiagnostic> {
    let mut diagnostics = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(envelope) = serde_json::from_str::<CargoMessageEnvelope>(line) else {
            continue;
        };
        if envelope.reason != "compiler-message" {
            continue;
        }
        let Some(msg) = envelope.message else {
            continue;
        };
        let severity = match msg.level.as_str() {
            "error" | "error: internal compiler error" => DiagnosticSeverity::Error,
            "warning" => DiagnosticSeverity::Warning,
            "note" | "help" => DiagnosticSeverity::Information,
            _ => continue,
        };
        // Skip aggregate summary lines like "aborting due to 1 previous error".
        if msg.spans.is_empty() && msg.code.is_none() && msg.message.starts_with("aborting due to")
        {
            continue;
        }

        let primary_span = msg
            .spans
            .iter()
            .find(|span| span.is_primary)
            .or_else(|| msg.spans.first());

        let (relative_path, uri, range) = match primary_span {
            Some(span) => {
                let (rel, uri) = contain_reported_path(workspace, &span.file_name);
                let range = Range {
                    start: Position {
                        line: span.line_start.saturating_sub(1),
                        character: span.column_start.saturating_sub(1),
                    },
                    end: Position {
                        line: span.line_end.saturating_sub(1),
                        character: span.column_end.saturating_sub(1),
                    },
                };
                (rel, uri, range)
            }
            None => (
                None,
                None,
                Range {
                    start: Position {
                        line: 0,
                        character: 0,
                    },
                    end: Position {
                        line: 0,
                        character: 0,
                    },
                },
            ),
        };

        diagnostics.push(ToolchainDiagnostic {
            toolchain: ToolchainKind::Cargo,
            relative_path,
            uri,
            diagnostic: Diagnostic {
                range,
                severity: Some(severity),
                code: msg.code.map(|code| json!(code.code)),
                source: Some("cargo".to_owned()),
                message: msg.message,
            },
        });
    }
    diagnostics
}

/// Parse `tsc --noEmit` diagnostics in both `file(line,col): error TSXXXX: msg` and
/// `file:line:col - error TSXXXX: msg` formats.
pub fn parse_tsc_diagnostics(workspace: &WorkspaceRoot, output: &str) -> Vec<ToolchainDiagnostic> {
    let mut diagnostics = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if let Some(parsed) =
            parse_tsc_paren_line(workspace, line).or_else(|| parse_tsc_colon_line(workspace, line))
        {
            diagnostics.push(parsed);
        }
    }
    diagnostics
}

fn parse_tsc_paren_line(workspace: &WorkspaceRoot, line: &str) -> Option<ToolchainDiagnostic> {
    let (file_and_loc, rest) = line.split_once("): ")?;
    let (file_part, coords) = file_and_loc.rsplit_once('(')?;
    let (line_str, col_str) = coords.split_once(',')?;
    let line_num = line_str.trim().parse::<u32>().ok()?;
    let col_num = col_str.trim().parse::<u32>().ok()?;
    let (severity, code, message) = parse_tsc_severity_code_msg(rest)?;
    let (relative_path, uri) = contain_reported_path(workspace, file_part);
    let pos = Position {
        line: line_num.saturating_sub(1),
        character: col_num.saturating_sub(1),
    };
    Some(ToolchainDiagnostic {
        toolchain: ToolchainKind::TypeScript,
        relative_path,
        uri,
        diagnostic: Diagnostic {
            range: Range {
                start: pos,
                end: pos,
            },
            severity: Some(severity),
            code: Some(json!(code)),
            source: Some("tsc".to_owned()),
            message: message.to_owned(),
        },
    })
}

fn parse_tsc_colon_line(workspace: &WorkspaceRoot, line: &str) -> Option<ToolchainDiagnostic> {
    let (left, rest) = line.split_once(" - ")?;
    let (file_and_line, col_str) = left.rsplit_once(':')?;
    let (file_part, line_str) = file_and_line.rsplit_once(':')?;
    let line_num = line_str.trim().parse::<u32>().ok()?;
    let col_num = col_str.trim().parse::<u32>().ok()?;
    let (severity, code, message) = parse_tsc_severity_code_msg(rest)?;
    let (relative_path, uri) = contain_reported_path(workspace, file_part);
    let pos = Position {
        line: line_num.saturating_sub(1),
        character: col_num.saturating_sub(1),
    };
    Some(ToolchainDiagnostic {
        toolchain: ToolchainKind::TypeScript,
        relative_path,
        uri,
        diagnostic: Diagnostic {
            range: Range {
                start: pos,
                end: pos,
            },
            severity: Some(severity),
            code: Some(json!(code)),
            source: Some("tsc".to_owned()),
            message: message.to_owned(),
        },
    })
}

fn parse_tsc_severity_code_msg(rest: &str) -> Option<(DiagnosticSeverity, &str, &str)> {
    let (header, message) = rest.split_once(':')?;
    let mut parts = header.split_whitespace();
    let sev_str = parts.next()?;
    let code = parts.next()?;
    let severity = match sev_str {
        "error" => DiagnosticSeverity::Error,
        "warning" => DiagnosticSeverity::Warning,
        "message" => DiagnosticSeverity::Information,
        _ => return None,
    };
    Some((severity, code, message.trim()))
}

/// Parse `go build` or `go vet` diagnostic lines (`path/file.go:line:col: message` or
/// `path/file.go:line: message`).
pub fn parse_go_diagnostics(
    workspace: &WorkspaceRoot,
    output: &str,
    is_vet: bool,
) -> Vec<ToolchainDiagnostic> {
    let toolchain = if is_vet {
        ToolchainKind::GoVet
    } else {
        ToolchainKind::Go
    };
    let source = if is_vet { "go vet" } else { "go build" };
    let default_severity = if is_vet {
        DiagnosticSeverity::Warning
    } else {
        DiagnosticSeverity::Error
    };
    let mut diagnostics = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("vet:") {
            continue;
        }
        let Some((file_part, line_num, col_num, message)) = split_go_diagnostic_line(line) else {
            continue;
        };
        let (relative_path, uri) = contain_reported_path(workspace, file_part);
        let pos = Position {
            line: line_num.saturating_sub(1),
            character: col_num.saturating_sub(1),
        };
        diagnostics.push(ToolchainDiagnostic {
            toolchain,
            relative_path,
            uri,
            diagnostic: Diagnostic {
                range: Range {
                    start: pos,
                    end: pos,
                },
                severity: Some(default_severity),
                code: None,
                source: Some(source.to_owned()),
                message: message.to_owned(),
            },
        });
    }

    diagnostics
}

fn split_go_diagnostic_line(line: &str) -> Option<(&str, u32, u32, &str)> {
    // Handle optional Windows drive prefix like `C:\...` by scanning colons after index 2.
    let search_start = if line.as_bytes().get(1) == Some(&b':') {
        2
    } else {
        0
    };
    let tail = line.get(search_start..)?;
    let first_rel = tail.find(':')?;
    let first_colon = search_start.saturating_add(first_rel);
    let file_part = line.get(..first_colon)?;
    let after_file = line.get(first_colon.saturating_add(1)..)?;

    let (line_str, rest_after_line) = after_file.split_once(':')?;
    let line_num = line_str.trim().parse::<u32>().ok()?;

    // Either `col: message` or directly ` message`.
    if let Some((col_candidate, msg_after_col)) = rest_after_line.split_once(':') {
        if !col_candidate.is_empty() && col_candidate.bytes().all(|byte| byte.is_ascii_digit()) {
            let col_num = col_candidate.parse::<u32>().ok()?;
            return Some((file_part, line_num, col_num, msg_after_col.trim()));
        }
    }

    let message = rest_after_line.trim();
    if message.is_empty() {
        return None;
    }
    Some((file_part, line_num, 1, message))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PyrightReport {
    #[serde(default)]
    general_diagnostics: Vec<PyrightDiagnosticItem>,
}

#[derive(Debug, Deserialize)]
struct PyrightDiagnosticItem {
    file: String,
    severity: String,
    message: String,
    #[serde(default)]
    rule: Option<String>,
    range: Range,
}

/// Parse `pyright --outputjson` stdout into LSP [`Diagnostic`]s.
///
/// Pyright JSON ranges are already 0-based LSP line/character positions.
pub fn parse_pyright_json_diagnostics(
    workspace: &WorkspaceRoot,
    stdout: &str,
) -> Vec<ToolchainDiagnostic> {
    let Ok(report) = serde_json::from_str::<PyrightReport>(stdout.trim()) else {
        return Vec::new();
    };
    let mut diagnostics = Vec::with_capacity(report.general_diagnostics.len());
    for item in report.general_diagnostics {
        let severity = match item.severity.to_ascii_lowercase().as_str() {
            "error" => DiagnosticSeverity::Error,
            "warning" => DiagnosticSeverity::Warning,
            "information" | "info" => DiagnosticSeverity::Information,
            _ => DiagnosticSeverity::Hint,
        };
        let (relative_path, uri) = contain_reported_path(workspace, &item.file);
        diagnostics.push(ToolchainDiagnostic {
            toolchain: ToolchainKind::Pyright,
            relative_path,
            uri,
            diagnostic: Diagnostic {
                range: item.range,
                severity: Some(severity),
                code: item.rule.map(|rule| json!(rule)),
                source: Some("pyright".to_owned()),
                message: item.message,
            },
        });
    }
    diagnostics
}
