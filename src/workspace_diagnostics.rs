//! Structured workspace toolchain diagnostics runner (`WorkspaceDiagnosticsRunner`)
//! supporting `cargo check --message-format=json`, `tsc --noEmit`, `go build`/`go vet`,
//! and `pyright --outputjson` strictly confined inside the workspace root with bounded output.

mod parsers;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Duration,
};

use oms_confinement::{
    CaptureEnd, ConfinementPolicy, StdioConfig, StdioMode, capture_output, spawn_clean_env,
    spawn_confined_with_stdio,
};
use oms_platform_fs_safe::ConfinedRoot;
use oms_platform_user::canonicalize;
use serde::{Deserialize, Serialize};

pub use self::parsers::{
    parse_cargo_json_diagnostics, parse_go_diagnostics, parse_pyright_json_diagnostics,
    parse_tsc_diagnostics,
};
use crate::{
    catalog::MAX_DISCOVERY_ROOT_ENTRIES,
    error::LspError,
    linters::resolve_cli_program,
    mux::default_sanitized_lsp_env,
    tool::LspExecutionMode,
    types::{Diagnostic, DiagnosticSeverity},
    uri::WorkspaceRoot,
};

/// Default per-toolchain timeout (60 seconds).
pub const DEFAULT_WORKSPACE_DIAGNOSTICS_TIMEOUT: Duration = Duration::from_secs(60);

/// Default hard cap on captured stdout + stderr bytes per toolchain invocation (4 MiB).
pub const DEFAULT_WORKSPACE_DIAGNOSTICS_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum parsed diagnostics kept per toolchain invocation.
pub const DEFAULT_MAX_DIAGNOSTICS_PER_TOOLCHAIN: usize = 250;

/// Maximum bytes kept in `raw_summary` for unparsed failure output.
const MAX_RAW_SUMMARY_BYTES: usize = 4096;

/// Supported workspace-wide compiler/type-checker toolchains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainKind {
    Cargo,
    TypeScript,
    Go,
    GoVet,
    Pyright,
}

impl ToolchainKind {
    /// Canonical lowercase identifier for this toolchain.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::TypeScript => "typescript",
            Self::Go => "go",
            Self::GoVet => "go_vet",
            Self::Pyright => "pyright",
        }
    }

    /// Default executable name for this toolchain.
    pub const fn default_program(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::TypeScript => "tsc",
            Self::Go | Self::GoVet => "go",
            Self::Pyright => "pyright",
        }
    }
}

/// One detected workspace toolchain ready to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedToolchain {
    pub kind: ToolchainKind,
    pub description: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub root_marker: String,
}

/// Configuration for [`WorkspaceDiagnosticsRunner`].
#[derive(Debug, Clone)]
pub struct WorkspaceDiagnosticsConfig {
    pub workspace_dir: PathBuf,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub max_diagnostics_per_toolchain: usize,
    pub execution_mode: LspExecutionMode,
    pub allowed_env: Vec<(String, String)>,
    pub include_go_vet: bool,
    pub program_overrides: BTreeMap<ToolchainKind, PathBuf>,
    pub extra_read_only_paths: Vec<PathBuf>,
    pub extra_executable_paths: Vec<PathBuf>,
    pub extra_read_write_paths: Vec<PathBuf>,
}

impl WorkspaceDiagnosticsConfig {
    /// Create a default configuration anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        let workspace_dir = workspace_dir.into();
        let allowed_env = default_sanitized_lsp_env(&workspace_dir);
        Self {
            workspace_dir,
            timeout: DEFAULT_WORKSPACE_DIAGNOSTICS_TIMEOUT,
            max_output_bytes: DEFAULT_WORKSPACE_DIAGNOSTICS_MAX_OUTPUT_BYTES,
            max_diagnostics_per_toolchain: DEFAULT_MAX_DIAGNOSTICS_PER_TOOLCHAIN,
            execution_mode: LspExecutionMode::OsConfined,
            allowed_env,
            include_go_vet: false,
            program_overrides: BTreeMap::new(),
            extra_read_only_paths: Vec::new(),
            extra_executable_paths: Vec::new(),
            extra_read_write_paths: Vec::new(),
        }
    }

    /// Override per-toolchain timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override bounded stdout + stderr output cap in bytes.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes.max(1024);
        self
    }

    /// Override maximum diagnostics retained per toolchain.
    pub fn with_max_diagnostics_per_toolchain(mut self, max_diagnostics: usize) -> Self {
        self.max_diagnostics_per_toolchain = max_diagnostics.max(1);
        self
    }

    /// Set execution mode (`OsConfined` by default).
    pub fn with_execution_mode(mut self, mode: LspExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }

    /// Enable running `go vet ./...` in addition to `go build ./...` for Go workspaces.
    pub fn with_go_vet(mut self, include_go_vet: bool) -> Self {
        self.include_go_vet = include_go_vet;
        self
    }

    /// Override the executable path used for a specific [`ToolchainKind`].
    pub fn with_program_override(
        mut self,
        kind: ToolchainKind,
        program: impl Into<PathBuf>,
    ) -> Self {
        self.program_overrides.insert(kind, program.into());
        self
    }

    /// Add an extra read-only path visible to confined toolchain subprocesses.
    pub fn with_extra_read_only_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_read_only_paths.push(path.into());
        self
    }

    /// Add an extra executable path (such as a toolchain interpreter or compiler directory)
    /// visible to confined toolchain subprocesses.
    pub fn with_extra_executable_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_executable_paths.push(path.into());
        self
    }

    /// Add an extra read-write path visible to confined toolchain subprocesses (e.g. build cache).
    pub fn with_extra_read_write_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_read_write_paths.push(path.into());
        self
    }
}

/// One workspace-contained diagnostic emitted by a compiler or type-checker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolchainDiagnostic {
    pub toolchain: ToolchainKind,
    pub relative_path: Option<String>,
    pub uri: Option<String>,
    pub diagnostic: Diagnostic,
}

/// Structured output for one toolchain check invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolchainCheckReport {
    pub toolchain: ToolchainKind,
    pub description: String,
    pub command: Vec<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub diagnostics: Vec<ToolchainDiagnostic>,
    pub error_count: usize,
    pub warning_count: usize,
    pub raw_summary: String,
}

/// Aggregated report returned by [`WorkspaceDiagnosticsRunner::run`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceDiagnosticsReport {
    pub workspace_root: String,
    pub detected_toolchains: Vec<DetectedToolchain>,
    pub reports: Vec<ToolchainCheckReport>,
    pub total_errors: usize,
    pub total_warnings: usize,
    pub all_passed: bool,
}

/// Runner that detects project toolchains inside a workspace and executes them with bounded
/// output capture and strict workspace containment.
#[derive(Debug, Clone)]
pub struct WorkspaceDiagnosticsRunner {
    config: WorkspaceDiagnosticsConfig,
    workspace: WorkspaceRoot,
}

impl WorkspaceDiagnosticsRunner {
    /// Construct a new [`WorkspaceDiagnosticsRunner`] validating `config.workspace_dir`.
    pub fn new(config: WorkspaceDiagnosticsConfig) -> Result<Self, LspError> {
        let workspace = WorkspaceRoot::new(&config.workspace_dir)?;
        Ok(Self { config, workspace })
    }

    /// Borrow the validated [`WorkspaceRoot`].
    pub fn workspace(&self) -> &WorkspaceRoot {
        &self.workspace
    }

    /// Borrow the runner configuration.
    pub fn config(&self) -> &WorkspaceDiagnosticsConfig {
        &self.config
    }

    /// Detect all supported workspace toolchains at the workspace root without following symlinks.
    pub fn detect_toolchains(&self) -> Result<Vec<DetectedToolchain>, LspError> {
        let root = ConfinedRoot::open(self.workspace.as_path()).map_err(|error| {
            LspError::Io(format!(
                "failed opening workspace root `{}`: {error}",
                self.workspace.as_path().display()
            ))
        })?;
        let listing = root
            .list_dir_page_bounded("", MAX_DISCOVERY_ROOT_ENTRIES)
            .map_err(|error| {
                LspError::Io(format!(
                    "failed listing workspace root `{}`: {error}",
                    self.workspace.as_path().display()
                ))
            })?;
        let names: BTreeSet<String> = listing
            .entries
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        let mut detected = Vec::new();

        if names.contains("Cargo.toml") {
            detected.push(DetectedToolchain {
                kind: ToolchainKind::Cargo,
                description: "Rust (cargo check --message-format=json)".to_owned(),
                program: self.program_for(ToolchainKind::Cargo),
                args: vec!["check".to_owned(), "--message-format=json".to_owned()],
                root_marker: "Cargo.toml".to_owned(),
            });
        }

        if names.contains("tsconfig.json") {
            detected.push(DetectedToolchain {
                kind: ToolchainKind::TypeScript,
                description: "TypeScript (tsc --noEmit)".to_owned(),
                program: self.program_for(ToolchainKind::TypeScript),
                args: vec![
                    "--noEmit".to_owned(),
                    "--pretty".to_owned(),
                    "false".to_owned(),
                ],
                root_marker: "tsconfig.json".to_owned(),
            });
        }

        if names.contains("go.work") || names.contains("go.mod") {
            let marker = if names.contains("go.work") {
                "go.work"
            } else {
                "go.mod"
            };
            detected.push(DetectedToolchain {
                kind: ToolchainKind::Go,
                description: "Go (go build ./...)".to_owned(),
                program: self.program_for(ToolchainKind::Go),
                args: vec!["build".to_owned(), "./...".to_owned()],
                root_marker: marker.to_owned(),
            });
            if self.config.include_go_vet {
                detected.push(DetectedToolchain {
                    kind: ToolchainKind::GoVet,
                    description: "Go (go vet ./...)".to_owned(),
                    program: self.program_for(ToolchainKind::GoVet),
                    args: vec!["vet".to_owned(), "./...".to_owned()],
                    root_marker: marker.to_owned(),
                });
            }
        }

        if names.contains("pyproject.toml") || names.contains("pyrightconfig.json") {
            let marker = if names.contains("pyrightconfig.json") {
                "pyrightconfig.json"
            } else {
                "pyproject.toml"
            };
            detected.push(DetectedToolchain {
                kind: ToolchainKind::Pyright,
                description: "Python (pyright --outputjson)".to_owned(),
                program: self.program_for(ToolchainKind::Pyright),
                args: vec!["--outputjson".to_owned()],
                root_marker: marker.to_owned(),
            });
        }

        Ok(detected)
    }

    /// Detect and run every applicable workspace toolchain, returning an aggregated report.
    pub async fn run(&self) -> Result<WorkspaceDiagnosticsReport, LspError> {
        let detected = self.detect_toolchains()?;
        let mut reports = Vec::with_capacity(detected.len());
        let mut total_errors: usize = 0;
        let mut total_warnings: usize = 0;
        let mut all_passed = !detected.is_empty();

        for toolchain in &detected {
            let report = self.run_toolchain(toolchain).await?;
            total_errors = total_errors.saturating_add(report.error_count);
            total_warnings = total_warnings.saturating_add(report.warning_count);
            if report.timed_out || report.exit_code != Some(0) || report.error_count > 0 {
                all_passed = false;
            }
            reports.push(report);
        }

        Ok(WorkspaceDiagnosticsReport {
            workspace_root: self.workspace.root_uri(),
            detected_toolchains: detected,
            reports,
            total_errors,
            total_warnings,
            all_passed,
        })
    }

    /// Run a single [`DetectedToolchain`] confined to the workspace with bounded output capture.
    pub async fn run_toolchain(
        &self,
        toolchain: &DetectedToolchain,
    ) -> Result<ToolchainCheckReport, LspError> {
        let resolved_program = resolve_cli_program(&toolchain.program, &self.config.allowed_env)?;
        let canon_workspace = canonicalize(self.workspace.as_path())
            .unwrap_or_else(|_| self.workspace.as_path().to_path_buf());
        let stdio = StdioConfig::Custom {
            stdin: StdioMode::Null,
            stdout: StdioMode::Piped,
            stderr: StdioMode::Piped,
        };

        let captured = match self.config.execution_mode {
            LspExecutionMode::OsConfined => {
                let mut policy = ConfinementPolicy::new(
                    &resolved_program,
                    format!("oms-tool-lsp-diag:{}", toolchain.kind.as_str()),
                )
                .with_read_only_path(&canon_workspace)
                .with_working_dir(&canon_workspace)
                .with_allow_network(false)
                .with_allow_subprocess(true)
                .with_allowed_env(self.config.allowed_env.clone());
                for extra_ro in &self.config.extra_read_only_paths {
                    policy = policy.with_read_only_path(extra_ro);
                }
                if !self.config.extra_executable_paths.is_empty() {
                    policy =
                        policy.with_executable_paths(self.config.extra_executable_paths.clone());
                }
                for extra_rw in &self.config.extra_read_write_paths {
                    policy = policy.with_read_write_path(extra_rw);
                }
                let child = spawn_confined_with_stdio(&policy, &toolchain.args, stdio)?;
                capture_output(
                    child,
                    self.config.timeout,
                    self.config.max_output_bytes,
                    std::future::pending(),
                )
                .await
                .map_err(|error| {
                    LspError::Io(format!("toolchain output capture failed: {error}"))
                })?
            }
            LspExecutionMode::CleanEnvProcess => {
                let child = spawn_clean_env(
                    &resolved_program,
                    &toolchain.args,
                    Some(&canon_workspace),
                    &self.config.allowed_env,
                    stdio,
                )
                .map_err(|error| {
                    LspError::Io(format!(
                        "failed spawning toolchain `{}`: {error}",
                        resolved_program.display()
                    ))
                })?;
                capture_output(
                    child,
                    self.config.timeout,
                    self.config.max_output_bytes,
                    std::future::pending(),
                )
                .await
                .map_err(|error| {
                    LspError::Io(format!("toolchain output capture failed: {error}"))
                })?
            }
        };

        let (exit_code, timed_out) = match captured.end {
            CaptureEnd::Exited { status, .. } => (status.code(), false),
            CaptureEnd::TimedOut | CaptureEnd::Cancelled => (None, true),
        };

        let stdout_text = String::from_utf8_lossy(&captured.stdout);
        let stderr_text = String::from_utf8_lossy(&captured.stderr);
        let combined = if stderr_text.is_empty() {
            stdout_text.to_string()
        } else if stdout_text.is_empty() {
            stderr_text.to_string()
        } else {
            format!("{stdout_text}\n{stderr_text}")
        };

        let mut diagnostics = match toolchain.kind {
            ToolchainKind::Cargo => parse_cargo_json_diagnostics(&self.workspace, &stdout_text),
            ToolchainKind::TypeScript => parse_tsc_diagnostics(&self.workspace, &combined),
            ToolchainKind::Go => parse_go_diagnostics(&self.workspace, &combined, false),
            ToolchainKind::GoVet => parse_go_diagnostics(&self.workspace, &combined, true),
            ToolchainKind::Pyright => parse_pyright_json_diagnostics(&self.workspace, &stdout_text),
        };

        let mut truncated = captured.truncated;
        if diagnostics.len() > self.config.max_diagnostics_per_toolchain {
            diagnostics.truncate(self.config.max_diagnostics_per_toolchain);
            truncated = true;
        }

        let mut error_count: usize = 0;
        let mut warning_count: usize = 0;
        for item in &diagnostics {
            match item
                .diagnostic
                .severity
                .unwrap_or(DiagnosticSeverity::Error)
            {
                DiagnosticSeverity::Error => error_count = error_count.saturating_add(1),
                DiagnosticSeverity::Warning => warning_count = warning_count.saturating_add(1),
                DiagnosticSeverity::Information | DiagnosticSeverity::Hint => {}
            }
        }

        let mut command = Vec::with_capacity(toolchain.args.len().saturating_add(1));
        command.push(toolchain.program.to_string_lossy().into_owned());
        command.extend(toolchain.args.iter().cloned());

        let raw_summary = build_raw_summary(
            &combined,
            exit_code,
            timed_out,
            diagnostics.len(),
            &toolchain.description,
        );

        Ok(ToolchainCheckReport {
            toolchain: toolchain.kind,
            description: toolchain.description.clone(),
            command,
            exit_code,
            timed_out,
            truncated,
            diagnostics,
            error_count,
            warning_count,
            raw_summary,
        })
    }

    fn program_for(&self, kind: ToolchainKind) -> PathBuf {
        self.config
            .program_overrides
            .get(&kind)
            .cloned()
            .unwrap_or_else(|| PathBuf::from(kind.default_program()))
    }
}

fn build_raw_summary(
    combined: &str,
    exit_code: Option<i32>,
    timed_out: bool,
    parsed_count: usize,
    description: &str,
) -> String {
    if timed_out {
        return format!("{description}: timed out");
    }
    if parsed_count == 0 && exit_code == Some(0) {
        return "No issues found".to_owned();
    }
    let trimmed = combined.trim();
    if trimmed.is_empty() {
        return match exit_code {
            Some(code) => format!("{description} exited with code {code} without output"),
            None => format!("{description} terminated without exit code"),
        };
    }
    truncate_utf8(trimmed, MAX_RAW_SUMMARY_BYTES)
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let prefix = text.get(..end).unwrap_or("");
    format!("{prefix}...")
}

/// Resolve a compiler-reported path strictly within `workspace`, returning `(relative_path, uri)`
/// only if contained inside the workspace root.
pub(crate) fn contain_reported_path(
    workspace: &WorkspaceRoot,
    raw_path: &str,
) -> (Option<String>, Option<String>) {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    let normalized = trimmed.replace('\\', "/");
    let candidate = normalized.strip_prefix("./").unwrap_or(&normalized);
    if let Ok(contained) = workspace.resolve_contained(candidate) {
        return (Some(contained.relative_path), Some(contained.uri));
    }
    if Path::new(trimmed).is_absolute() {
        if let Ok(contained) = workspace.resolve_contained(trimmed) {
            return (Some(contained.relative_path), Some(contained.uri));
        }
    }
    (None, None)
}
