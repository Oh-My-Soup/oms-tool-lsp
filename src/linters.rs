//! Biome and `SwiftLint` CLI diagnostic adapters
//! (faithful to upstream `src/lsp/clients/biome-client.ts` and `swiftlint-client.ts`).
//!
//! Runs Biome and `SwiftLint` as bounded, workspace-confined subprocesses and parses their JSON
//! output into standard LSP 3.17 [`Diagnostic`]s.

use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
    time::Duration,
};

use oms_confinement::{
    CaptureEnd, CapturedOutput, ConfinementPolicy, ProcessTree, StdioConfig, StdioMode,
    capture_output, spawn_clean_env, spawn_confined_with_stdio,
};
use oms_platform_fs_safe::ConfinedRoot;
use oms_platform_user::canonicalize;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use crate::{
    catalog::{MAX_DISCOVERY_ROOT_ENTRIES, resolve_command_in_dirs},
    error::LspError,
    mux::default_sanitized_lsp_env,
    tool::LspExecutionMode,
    types::{Diagnostic, DiagnosticSeverity, Position, Range},
    uri::WorkspaceRoot,
};

/// Default timeout for a single CLI linter invocation (15 seconds).
pub const DEFAULT_CLI_LINTER_TIMEOUT: Duration = Duration::from_secs(15);

/// Default bounded output cap for CLI linter stdout + stderr (2 MiB).
pub const DEFAULT_CLI_LINTER_MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum diagnostics parsed from a single CLI linter invocation.
pub const MAX_CLI_LINTER_DIAGNOSTICS: usize = 500;

/// Supported CLI linter adapter kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliLinterKind {
    Biome,
    SwiftLint,
}

impl CliLinterKind {
    /// Canonical lowercase name for this CLI linter.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Biome => "biome",
            Self::SwiftLint => "swiftlint",
        }
    }

    /// File extensions handled by this CLI linter.
    pub const fn file_extensions(self) -> &'static [&'static str] {
        match self {
            Self::Biome => &[
                "ts", "tsx", "js", "jsx", "mjs", "cjs", "json", "jsonc", "css",
            ],
            Self::SwiftLint => &["swift"],
        }
    }

    /// Workspace root marker files indicating this CLI linter applies.
    pub const fn root_markers(self) -> &'static [&'static str] {
        match self {
            Self::Biome => &["biome.json", "biome.jsonc"],
            Self::SwiftLint => &[".swiftlint.yml", ".swiftlint.yaml"],
        }
    }

    /// Whether this CLI linter handles the extension of `path`.
    pub fn handles_file(self, path: &Path) -> bool {
        let Some(ext) = path.extension().and_then(|value| value.to_str()) else {
            return false;
        };
        self.file_extensions()
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(ext))
    }
}

/// Configuration for running a CLI diagnostic adapter ([`BiomeAdapter`] / [`SwiftLintAdapter`]).
#[derive(Debug, Clone)]
pub struct CliLinterConfig {
    pub kind: CliLinterKind,
    pub program: PathBuf,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub execution_mode: LspExecutionMode,
    pub allowed_env: Vec<(String, String)>,
    pub extra_executable_paths: Vec<PathBuf>,
}

impl CliLinterConfig {
    /// Construct default configuration for `kind` anchored at `workspace_dir`.
    pub fn for_workspace(kind: CliLinterKind, workspace_dir: &Path) -> Self {
        Self {
            kind,
            program: PathBuf::from(kind.as_str()),
            timeout: DEFAULT_CLI_LINTER_TIMEOUT,
            max_output_bytes: DEFAULT_CLI_LINTER_MAX_OUTPUT_BYTES,
            execution_mode: LspExecutionMode::OsConfined,
            allowed_env: default_sanitized_lsp_env(workspace_dir),
            extra_executable_paths: Vec::new(),
        }
    }

    /// Override the executable path used to invoke the linter.
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    /// Override the per-invocation timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the bounded stdout+stderr byte cap.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes.max(1024);
        self
    }

    /// Override execution mode (`OsConfined` by default).
    pub fn with_execution_mode(mut self, mode: LspExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }

    /// Add an extra executable path (such as a script interpreter) for confined CLI runs.
    pub fn with_extra_executable_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_executable_paths.push(path.into());
        self
    }
}

/// Outcome of running a CLI diagnostic adapter against one workspace file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliLintOutcome {
    pub linter: CliLinterKind,
    pub relative_path: String,
    pub diagnostics: Vec<Diagnostic>,
    pub incomplete: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

/// Unified CLI linter adapter supporting Biome and `SwiftLint`.
#[derive(Debug, Clone)]
pub enum CliLinterAdapter {
    Biome(BiomeAdapter),
    SwiftLint(SwiftLintAdapter),
}

impl CliLinterAdapter {
    /// Linter kind served by this adapter.
    pub const fn kind(&self) -> CliLinterKind {
        match self {
            Self::Biome(_) => CliLinterKind::Biome,
            Self::SwiftLint(_) => CliLinterKind::SwiftLint,
        }
    }

    /// Whether this adapter handles `path`.
    pub fn handles_file(&self, path: &Path) -> bool {
        self.kind().handles_file(path)
    }

    /// Lint `uri_or_path` inside `workspace`.
    pub async fn lint_file(
        &self,
        workspace: &WorkspaceRoot,
        uri_or_path: &str,
    ) -> Result<CliLintOutcome, LspError> {
        match self {
            Self::Biome(adapter) => adapter.lint_file(workspace, uri_or_path).await,
            Self::SwiftLint(adapter) => adapter.lint_file(workspace, uri_or_path).await,
        }
    }

    /// Format `content` for `uri_or_path` when supported (Biome supports formatting; `SwiftLint`
    /// returns `Ok(None)`).
    pub async fn format_content(
        &self,
        workspace: &WorkspaceRoot,
        uri_or_path: &str,
        content: &str,
    ) -> Result<Option<String>, LspError> {
        match self {
            Self::Biome(adapter) => adapter
                .format_content(workspace, uri_or_path, content)
                .await
                .map(Some),
            Self::SwiftLint(_) => Ok(None),
        }
    }
}

/// Biome CLI diagnostic & formatting adapter (`biome lint --reporter=json`,
/// `biome format --stdin-file-path`).
#[derive(Debug, Clone)]
pub struct BiomeAdapter {
    config: CliLinterConfig,
}

impl BiomeAdapter {
    /// Construct a [`BiomeAdapter`] from `config`.
    pub fn new(mut config: CliLinterConfig) -> Self {
        config.kind = CliLinterKind::Biome;
        Self { config }
    }

    /// Run `biome lint --reporter=json` on `uri_or_path` inside `workspace`.
    pub async fn lint_file(
        &self,
        workspace: &WorkspaceRoot,
        uri_or_path: &str,
    ) -> Result<CliLintOutcome, LspError> {
        let contained = workspace.resolve_contained(uri_or_path)?;
        let args = [
            "lint".to_owned(),
            "--reporter=json".to_owned(),
            contained.relative_path.clone(),
        ];
        let run = run_cli_subprocess(workspace, &self.config, &args, None).await?;
        if run.timed_out {
            return Ok(CliLintOutcome {
                linter: CliLinterKind::Biome,
                relative_path: contained.relative_path,
                diagnostics: Vec::new(),
                incomplete: true,
                exit_code: None,
                timed_out: true,
            });
        }
        let stdout_text = String::from_utf8_lossy(&run.stdout);
        if run.exit_code != Some(0) && stdout_text.trim().is_empty() {
            return Ok(CliLintOutcome {
                linter: CliLinterKind::Biome,
                relative_path: contained.relative_path,
                diagnostics: Vec::new(),
                incomplete: true,
                exit_code: run.exit_code,
                timed_out: false,
            });
        }
        match parse_biome_diagnostics_json(workspace, &contained.relative_path, &stdout_text) {
            Ok((diagnostics, mut incomplete)) => {
                if run.truncated {
                    incomplete = true;
                }
                if run.exit_code != Some(0)
                    && !diagnostics
                        .iter()
                        .any(|diag| diag.severity == Some(DiagnosticSeverity::Error))
                {
                    incomplete = true;
                }
                Ok(CliLintOutcome {
                    linter: CliLinterKind::Biome,
                    relative_path: contained.relative_path,
                    diagnostics,
                    incomplete,
                    exit_code: run.exit_code,
                    timed_out: false,
                })
            }
            Err(_) => Ok(CliLintOutcome {
                linter: CliLinterKind::Biome,
                relative_path: contained.relative_path,
                diagnostics: Vec::new(),
                incomplete: true,
                exit_code: run.exit_code,
                timed_out: false,
            }),
        }
    }

    /// Format `content` via `biome format --stdin-file-path <relative_path>` without mutating disk.
    pub async fn format_content(
        &self,
        workspace: &WorkspaceRoot,
        uri_or_path: &str,
        content: &str,
    ) -> Result<String, LspError> {
        let contained = workspace.resolve_contained(uri_or_path)?;
        let args = [
            "format".to_owned(),
            "--stdin-file-path".to_owned(),
            contained.relative_path,
        ];
        let run =
            run_cli_subprocess(workspace, &self.config, &args, Some(content.as_bytes())).await?;
        if run.timed_out {
            return Err(LspError::Timeout {
                method: "biome format".to_owned(),
                timeout_ms: u64::try_from(self.config.timeout.as_millis()).unwrap_or(u64::MAX),
            });
        }
        if run.truncated {
            return Err(LspError::Protocol(format!(
                "biome format output exceeded max_output_bytes ({} bytes)",
                self.config.max_output_bytes
            )));
        }
        if run.exit_code != Some(0) {
            let detail = bounded_stderr_snippet(&run.stderr, 512);
            let reason = match (run.exit_code, detail.is_empty()) {
                (Some(code), false) => {
                    format!("biome format failed with exit code {code}: {detail}")
                }
                (Some(code), true) => format!("biome format failed with exit code {code}"),
                (None, false) => format!("biome format terminated without exit code: {detail}"),
                (None, true) => "biome format terminated without exit code".to_owned(),
            };
            return Err(LspError::Io(reason));
        }
        String::from_utf8(run.stdout).map_err(|error| {
            LspError::Protocol(format!("biome format produced non-UTF-8 output: {error}"))
        })
    }
}

/// `SwiftLint` CLI diagnostic adapter (`swiftlint lint --quiet --reporter json`).
#[derive(Debug, Clone)]
pub struct SwiftLintAdapter {
    config: CliLinterConfig,
}

impl SwiftLintAdapter {
    /// Construct a [`SwiftLintAdapter`] from `config`.
    pub fn new(mut config: CliLinterConfig) -> Self {
        config.kind = CliLinterKind::SwiftLint;
        Self { config }
    }

    /// Run `swiftlint lint --quiet --reporter json` on `uri_or_path` inside `workspace`.
    pub async fn lint_file(
        &self,
        workspace: &WorkspaceRoot,
        uri_or_path: &str,
    ) -> Result<CliLintOutcome, LspError> {
        let contained = workspace.resolve_contained(uri_or_path)?;
        let args = [
            "lint".to_owned(),
            "--quiet".to_owned(),
            "--reporter".to_owned(),
            "json".to_owned(),
            contained.relative_path.clone(),
        ];
        let run = run_cli_subprocess(workspace, &self.config, &args, None).await?;
        if run.timed_out {
            return Ok(CliLintOutcome {
                linter: CliLinterKind::SwiftLint,
                relative_path: contained.relative_path,
                diagnostics: Vec::new(),
                incomplete: true,
                exit_code: None,
                timed_out: true,
            });
        }
        let stdout_text = String::from_utf8_lossy(&run.stdout);
        if stdout_text.trim().is_empty() {
            return Ok(CliLintOutcome {
                linter: CliLinterKind::SwiftLint,
                relative_path: contained.relative_path,
                diagnostics: Vec::new(),
                incomplete: true,
                exit_code: run.exit_code,
                timed_out: false,
            });
        }
        match parse_swiftlint_diagnostics_json(&stdout_text) {
            Ok((diagnostics, mut incomplete)) => {
                if run.truncated {
                    incomplete = true;
                }
                if run.exit_code != Some(0)
                    && !diagnostics
                        .iter()
                        .any(|diag| diag.severity == Some(DiagnosticSeverity::Error))
                {
                    incomplete = true;
                }
                Ok(CliLintOutcome {
                    linter: CliLinterKind::SwiftLint,
                    relative_path: contained.relative_path,
                    diagnostics,
                    incomplete,
                    exit_code: run.exit_code,
                    timed_out: false,
                })
            }
            Err(_) => Ok(CliLintOutcome {
                linter: CliLinterKind::SwiftLint,
                relative_path: contained.relative_path,
                diagnostics: Vec::new(),
                incomplete: true,
                exit_code: run.exit_code,
                timed_out: false,
            }),
        }
    }
}

/// Detect which CLI linters (`Biome`, `SwiftLint`) have marker files in `workspace_dir`.
pub fn detect_workspace_cli_linters(workspace_dir: &Path) -> Result<Vec<CliLinterKind>, LspError> {
    let workspace = WorkspaceRoot::new(workspace_dir)?;
    let root = ConfinedRoot::open(workspace.as_path()).map_err(|error| {
        LspError::Io(format!(
            "failed opening workspace root `{}` for CLI linter discovery: {error}",
            workspace.as_path().display()
        ))
    })?;
    let listing = root
        .list_dir_page_bounded("", MAX_DISCOVERY_ROOT_ENTRIES)
        .map_err(|error| {
            LspError::Io(format!(
                "failed listing workspace root `{}` for CLI linter discovery: {error}",
                workspace.as_path().display()
            ))
        })?;
    let root_names: BTreeSet<String> = listing
        .entries
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    let mut found = Vec::new();
    for kind in [CliLinterKind::Biome, CliLinterKind::SwiftLint] {
        if kind
            .root_markers()
            .iter()
            .any(|&marker| root_names.contains(marker))
        {
            found.push(kind);
        }
    }
    Ok(found)
}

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

struct CliRunResult {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_code: Option<i32>,
    timed_out: bool,
    truncated: bool,
}

async fn run_cli_subprocess(
    workspace: &WorkspaceRoot,
    config: &CliLinterConfig,
    args: &[String],
    stdin_payload: Option<&[u8]>,
) -> Result<CliRunResult, LspError> {
    let program = resolve_cli_program(&config.program, &config.allowed_env)?;
    let canon_workspace =
        canonicalize(workspace.as_path()).unwrap_or_else(|_| workspace.as_path().to_path_buf());
    let stdio = StdioConfig::Custom {
        stdin: if stdin_payload.is_some() {
            StdioMode::Piped
        } else {
            StdioMode::Null
        },
        stdout: StdioMode::Piped,
        stderr: StdioMode::Piped,
    };

    let captured = match config.execution_mode {
        LspExecutionMode::OsConfined => {
            let mut policy = ConfinementPolicy::new(
                &program,
                format!("oms-tool-lsp-cli:{}", config.kind.as_str()),
            )
            .with_read_only_path(&canon_workspace)
            .with_working_dir(&canon_workspace)
            .with_allow_network(false)
            .with_allow_subprocess(false)
            .with_allowed_env(config.allowed_env.clone());
            if !config.extra_executable_paths.is_empty() {
                policy = policy.with_executable_paths(config.extra_executable_paths.clone());
            }
            let child = spawn_confined_with_stdio(&policy, args, stdio)?;
            capture_with_stdin(
                child,
                stdin_payload,
                config.timeout,
                config.max_output_bytes,
            )
            .await?
        }
        LspExecutionMode::CleanEnvProcess => {
            let child = spawn_clean_env(
                &program,
                args,
                Some(&canon_workspace),
                &config.allowed_env,
                stdio,
            )
            .map_err(|error| {
                LspError::Io(format!(
                    "failed spawning CLI linter `{}`: {error}",
                    program.display()
                ))
            })?;
            capture_with_stdin(
                child,
                stdin_payload,
                config.timeout,
                config.max_output_bytes,
            )
            .await?
        }
    };

    let (exit_code, timed_out) = match captured.end {
        CaptureEnd::Exited { status, .. } => (status.code(), false),
        CaptureEnd::TimedOut | CaptureEnd::Cancelled => (None, true),
    };

    Ok(CliRunResult {
        stdout: captured.stdout,
        stderr: captured.stderr,
        exit_code,
        timed_out,
        truncated: captured.truncated,
    })
}

async fn capture_with_stdin<Child>(
    mut child: Child,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<CapturedOutput, LspError>
where
    Child: AsMut<ProcessTree>,
{
    let stdin = child.as_mut().take_stdin();
    let capture_fut = capture_output(child, timeout, max_output_bytes, std::future::pending());
    match (stdin, stdin_payload) {
        (Some(mut stdin_pipe), Some(payload)) => {
            let write_fut = async move {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "capture_output enforces the same timeout deadline and reports TimedOut"
                )]
                let _ = tokio::time::timeout(
                    timeout,
                    write_stdin_best_effort(&mut stdin_pipe, payload),
                )
                .await;
                drop(stdin_pipe);
            };
            tokio::pin!(capture_fut);
            tokio::pin!(write_fut);
            let mut write_done = false;
            loop {
                tokio::select! {
                    biased;
                    captured = &mut capture_fut => {
                        return captured.map_err(|error| {
                            LspError::Io(format!("CLI linter capture failed: {error}"))
                        });
                    }
                    () = &mut write_fut, if !write_done => {
                        write_done = true;
                    }
                }
            }
        }
        (maybe_stdin, _) => {
            drop(maybe_stdin);
            capture_fut
                .await
                .map_err(|error| LspError::Io(format!("CLI linter capture failed: {error}")))
        }
    }
}

async fn write_stdin_best_effort<W>(stdin: &mut W, payload: &[u8])
where
    W: AsyncWriteExt + Unpin,
{
    #[expect(
        clippy::let_underscore_must_use,
        reason = "subprocess may exit early before consuming stdin; exit code and output report failure"
    )]
    let _ = stdin.write_all(payload).await;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort flush before closing stdin pipe"
    )]
    let _ = stdin.shutdown().await;
}

fn bounded_stderr_snippet(stderr: &[u8], max_bytes: usize) -> String {
    let text = String::from_utf8_lossy(stderr);
    let trimmed = text.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = trimmed.get(..end).unwrap_or("");
    format!("{prefix}...")
}

pub(crate) fn resolve_cli_program(
    program: &Path,
    allowed_env: &[(String, String)],
) -> Result<PathBuf, LspError> {
    if program.is_absolute() {
        return Ok(program.to_path_buf());
    }
    let Some(name) = program.to_str() else {
        return Err(LspError::InvalidArgument(
            "CLI program path must be valid UTF-8".to_owned(),
        ));
    };
    let mut dirs = Vec::new();
    let mut has_configured_path = false;
    for (key, value) in allowed_env {
        if key.eq_ignore_ascii_case("PATH") {
            has_configured_path = true;
            dirs.extend(env::split_paths(value));
        }
    }
    if !has_configured_path {
        if let Some(env_path) = env::var_os("PATH") {
            dirs.extend(env::split_paths(&env_path));
        }
    }
    resolve_command_in_dirs(name, &dirs).ok_or_else(|| {
        LspError::Io(format!(
            "CLI executable `{name}` was not found in configured PATH"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_cli_program_does_not_fall_back_to_ambient_path_when_allowed_env_specifies_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let empty_dir = tmp.path().join("empty-bin");
        std::fs::create_dir_all(&empty_dir).expect("mkdir empty-bin");

        // `sh` on Unix or `cmd` on Windows exists in ambient PATH, but allowed_env restricts PATH
        // to an empty directory, so resolution MUST NOT leak into ambient PATH.
        let ambient_cmd = if cfg!(windows) { "cmd" } else { "sh" };
        let restricted_env = vec![("PATH".to_owned(), empty_dir.to_string_lossy().into_owned())];
        assert!(
            resolve_cli_program(Path::new(ambient_cmd), &restricted_env).is_err(),
            "explicit PATH in allowed_env must not append ambient PATH"
        );

        let empty_path_env = vec![("PATH".to_owned(), String::new())];
        assert!(
            resolve_cli_program(Path::new(ambient_cmd), &empty_path_env).is_err(),
            "explicit empty PATH in allowed_env must not append ambient PATH"
        );

        // When allowed_env has no PATH key at all, ambient PATH is consulted.
        let no_path_env = vec![("LANG".to_owned(), "C".to_owned())];
        let resolved = resolve_cli_program(Path::new(ambient_cmd), &no_path_env)
            .expect("falls back to ambient PATH only when allowed_env omits PATH");
        assert!(resolved.is_absolute());
    }
}
