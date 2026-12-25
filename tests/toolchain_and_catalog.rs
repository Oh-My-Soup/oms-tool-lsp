//! Unit and integration tests for built-in server auto-discovery, toolchain diagnostic parsers,
//! confined `WorkspaceDiagnosticsRunner`, Biome/`SwiftLint` CLI adapters, and transactional
//! `WorkspaceEditProposal` application.

#![forbid(unsafe_code)]

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use oms_tool_lsp::{
    BUILTIN_LSP_SERVERS, BiomeAdapter, CliLinterConfig, CliLinterKind, DiagnosticSeverity,
    LspError, LspExecutionMode, LspToolConfig, PatchedFileKind, Position, ProposedFileOperation,
    Range, SwiftLintAdapter, TextEdit, ToolchainKind, WorkspaceDiagnosticsConfig,
    WorkspaceDiagnosticsRunner, WorkspaceEditProposal, WorkspaceRoot, apply_text_edits_to_string,
    apply_workspace_edit_proposal, builtin_servers_for_file, detect_workspace_cli_linters,
    discover_workspace_servers, lookup_builtin_server, parse_biome_diagnostics_json,
    parse_cargo_json_diagnostics, parse_go_diagnostics, parse_pyright_json_diagnostics,
    parse_swiftlint_diagnostics_json, parse_tsc_diagnostics, path_to_file_uri,
    preview_workspace_edit_proposal,
};
use serde_json::json;

const CLI_MODE: LspExecutionMode = if cfg!(windows) {
    LspExecutionMode::CleanEnvProcess
} else {
    LspExecutionMode::OsConfined
};

fn mock_lsp_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_lsp_server"))
}

#[test]
fn builtin_catalog_contains_all_default_servers_and_matches_file_extensions() {
    let required_ids = [
        "rust-analyzer",
        "typescript-language-server",
        "gopls",
        "pyright-langserver",
        "clangd",
        "zls",
        "lua-language-server",
        "nil",
        "marksman",
        "taplo",
        "yaml-language-server",
        "vscode-json-language-server",
        "sourcekit-lsp",
        "jdtls",
        "ruby-lsp",
        "elixir-ls",
    ];
    assert_eq!(BUILTIN_LSP_SERVERS.len(), required_ids.len());
    for id in required_ids {
        let spec = lookup_builtin_server(id).unwrap_or_else(|| panic!("missing builtin `{id}`"));
        assert_eq!(spec.id, id);
        assert_ne!(spec.root_markers, [] as [&str; 0]);
        assert_ne!(spec.file_extensions, [] as [&str; 0]);
    }

    assert_eq!(
        builtin_servers_for_file(Path::new("src/main.rs"))[0].id,
        "rust-analyzer"
    );
    assert_eq!(
        builtin_servers_for_file(Path::new("src/app.tsx"))[0].id,
        "typescript-language-server"
    );
    assert_eq!(
        builtin_servers_for_file(Path::new("flake.nix"))[0].id,
        "nil"
    );
    assert_eq!(
        builtin_servers_for_file(Path::new("lib/worker.ex"))[0].id,
        "elixir-ls"
    );
}

#[test]
fn root_marker_discovery_detects_polyglot_projects_and_glob_markers() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .expect("cargo");
    std::fs::write(tmp.path().join("tsconfig.json"), "{}").expect("tsconfig");
    std::fs::write(tmp.path().join("go.mod"), "module demo\n").expect("gomod");
    std::fs::write(tmp.path().join("flake.nix"), "{}").expect("flake");
    std::fs::write(tmp.path().join("mix.exs"), "").expect("mix");
    std::fs::create_dir(tmp.path().join("DemoApp.xcodeproj")).expect("xcodeproj");

    // Pass empty search_paths so discovery is deterministic and independent of host PATH.
    let discovered = discover_workspace_servers(tmp.path(), Some(&[])).expect("discover");
    let ids: Vec<&str> = discovered.iter().map(|entry| entry.id.as_str()).collect();

    for expected in [
        "rust-analyzer",
        "typescript-language-server",
        "gopls",
        "nil",
        "taplo",
        "vscode-json-language-server",
        "sourcekit-lsp",
        "elixir-ls",
    ] {
        assert!(ids.contains(&expected), "expected `{expected}` in {ids:?}");
    }
    assert!(!ids.contains(&"ruby-lsp"));
    assert!(!ids.contains(&"zls"));

    let sourcekit = discovered
        .iter()
        .find(|entry| entry.id == "sourcekit-lsp")
        .expect("sourcekit-lsp");
    assert_eq!(sourcekit.matched_markers, vec!["DemoApp.xcodeproj"]);
}

#[test]
fn root_marker_discovery_resolves_executables_from_explicit_search_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_bin = tmp.path().join("fake-bin");
    let ws = tmp.path().join("project");
    std::fs::create_dir_all(&fake_bin).expect("mkdir fake-bin");
    std::fs::create_dir_all(&ws).expect("mkdir project");
    std::fs::write(ws.join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("write Cargo.toml");

    let exe_name = if cfg!(windows) {
        "rust-analyzer.exe"
    } else {
        "rust-analyzer"
    };
    let fake_ra = fake_bin.join(exe_name);
    std::fs::write(&fake_ra, "#!/bin/sh\n").expect("write fake rust-analyzer");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_ra, std::fs::Permissions::from_mode(0o755))
            .expect("chmod +x");
    }

    let discovered = discover_workspace_servers(&ws, Some(&[fake_bin])).expect("discover");
    let ra = discovered
        .iter()
        .find(|entry| entry.id == "rust-analyzer")
        .expect("rust-analyzer discovered");
    assert_eq!(ra.resolved_program.as_deref(), Some(fake_ra.as_path()));

    let config = LspToolConfig::new(&ws).with_discovered_servers(&discovered);
    assert_eq!(config.language_servers.len(), 1);
    assert_eq!(config.language_servers[0].program, fake_ra);
    assert!(
        config.language_servers[0]
            .languages
            .contains(&"rust".to_owned())
    );
    assert!(
        config.language_servers[0]
            .languages
            .contains(&"rs".to_owned())
    );
}

#[test]
fn cargo_json_parser_extracts_primary_spans_and_contains_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");

    let stdout = [
        json!({ "reason": "compiler-artifact", "target": { "name": "demo" } }).to_string(),
        json!({
            "reason": "compiler-message",
            "message": {
                "message": "mismatched types",
                "code": { "code": "E0308" },
                "level": "error",
                "spans": [
                    {
                        "file_name": "src/lib.rs",
                        "line_start": 4,
                        "line_end": 4,
                        "column_start": 10,
                        "column_end": 18,
                        "is_primary": false
                    },
                    {
                        "file_name": "src/lib.rs",
                        "line_start": 7,
                        "line_end": 7,
                        "column_start": 5,
                        "column_end": 12,
                        "is_primary": true
                    }
                ]
            }
        })
        .to_string(),
        json!({
            "reason": "compiler-message",
            "message": {
                "message": "function `unused` is never used",
                "code": { "code": "dead_code" },
                "level": "warning",
                "spans": [{
                    "file_name": "../outside.rs",
                    "line_start": 1,
                    "line_end": 1,
                    "column_start": 1,
                    "column_end": 5,
                    "is_primary": true
                }]
            }
        })
        .to_string(),
        json!({
            "reason": "compiler-message",
            "message": {
                "message": "aborting due to 1 previous error",
                "code": null,
                "level": "error",
                "spans": []
            }
        })
        .to_string(),
    ]
    .join("\n");

    let parsed = parse_cargo_json_diagnostics(&ws, &stdout);
    assert_eq!(parsed.len(), 2);

    assert_eq!(parsed[0].toolchain, ToolchainKind::Cargo);
    assert_eq!(parsed[0].relative_path.as_deref(), Some("src/lib.rs"));
    assert_eq!(
        parsed[0].diagnostic.severity,
        Some(DiagnosticSeverity::Error)
    );
    assert_eq!(parsed[0].diagnostic.code, Some(json!("E0308")));
    assert_eq!(parsed[0].diagnostic.range.start.line, 6);
    assert_eq!(parsed[0].diagnostic.range.start.character, 4);

    // Escaping path is never surfaced as a workspace URI.
    assert_eq!(parsed[1].relative_path, None);
    assert_eq!(parsed[1].uri, None);
    assert_eq!(
        parsed[1].diagnostic.severity,
        Some(DiagnosticSeverity::Warning)
    );
}

#[test]
fn tsc_parser_handles_parenthesized_and_colon_diagnostic_formats() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");

    let output = "\
src/index.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.\n\
./src/util.ts:3:9 - warning TS6133: 'unused' is declared but its value is never read.\n\
not a diagnostic line\n";

    let parsed = parse_tsc_diagnostics(&ws, output);
    assert_eq!(parsed.len(), 2);

    assert_eq!(parsed[0].toolchain, ToolchainKind::TypeScript);
    assert_eq!(parsed[0].relative_path.as_deref(), Some("src/index.ts"));
    assert_eq!(
        parsed[0].diagnostic.severity,
        Some(DiagnosticSeverity::Error)
    );
    assert_eq!(parsed[0].diagnostic.code, Some(json!("TS2322")));
    assert_eq!(parsed[0].diagnostic.range.start.line, 11);
    assert_eq!(parsed[0].diagnostic.range.start.character, 4);

    assert_eq!(parsed[1].relative_path.as_deref(), Some("src/util.ts"));
    assert_eq!(
        parsed[1].diagnostic.severity,
        Some(DiagnosticSeverity::Warning)
    );
    assert_eq!(parsed[1].diagnostic.code, Some(json!("TS6133")));
    assert_eq!(parsed[1].diagnostic.range.start.line, 2);
    assert_eq!(parsed[1].diagnostic.range.start.character, 8);
}

#[test]
fn go_parser_handles_build_errors_and_vet_warnings_with_and_without_columns() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");

    let build_out = "\
# example.com/demo/cmd\n\
./cmd/main.go:14:9: undefined: missingFunc\n";
    let build_diags = parse_go_diagnostics(&ws, build_out, false);
    assert_eq!(build_diags.len(), 1);
    assert_eq!(build_diags[0].toolchain, ToolchainKind::Go);
    assert_eq!(build_diags[0].relative_path.as_deref(), Some("cmd/main.go"));
    assert_eq!(
        build_diags[0].diagnostic.severity,
        Some(DiagnosticSeverity::Error)
    );
    assert_eq!(build_diags[0].diagnostic.range.start.line, 13);
    assert_eq!(build_diags[0].diagnostic.range.start.character, 8);
    assert_eq!(build_diags[0].diagnostic.message, "undefined: missingFunc");

    let vet_out = "pkg/util.go:22: fmt.Printf format %d has arg s of wrong type string\n";
    let vet_diags = parse_go_diagnostics(&ws, vet_out, true);
    assert_eq!(vet_diags.len(), 1);
    assert_eq!(vet_diags[0].toolchain, ToolchainKind::GoVet);
    assert_eq!(vet_diags[0].relative_path.as_deref(), Some("pkg/util.go"));
    assert_eq!(
        vet_diags[0].diagnostic.severity,
        Some(DiagnosticSeverity::Warning)
    );
    assert_eq!(vet_diags[0].diagnostic.range.start.line, 21);
    assert_eq!(vet_diags[0].diagnostic.range.start.character, 0);
}

#[test]
fn pyright_json_parser_preserves_zero_based_ranges_and_severities() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");
    let target = tmp.path().join("app/main.py");

    let json_out = json!({
        "generalDiagnostics": [
            {
                "file": target.to_string_lossy(),
                "severity": "error",
                "message": "Argument of type \"str\" cannot be assigned to parameter \"count\" of type \"int\"",
                "rule": "reportArgumentType",
                "range": {
                    "start": { "line": 5, "character": 12 },
                    "end": { "line": 5, "character": 17 }
                }
            },
            {
                "file": "app/helper.py",
                "severity": "warning",
                "message": "Import \"os\" is not accessed",
                "rule": "reportUnusedImport",
                "range": {
                    "start": { "line": 0, "character": 7 },
                    "end": { "line": 0, "character": 9 }
                }
            }
        ]
    })
    .to_string();

    let parsed = parse_pyright_json_diagnostics(&ws, &json_out);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].toolchain, ToolchainKind::Pyright);
    assert_eq!(parsed[0].relative_path.as_deref(), Some("app/main.py"));
    assert_eq!(parsed[0].diagnostic.range.start.line, 5);
    assert_eq!(parsed[0].diagnostic.range.start.character, 12);
    assert_eq!(parsed[0].diagnostic.code, Some(json!("reportArgumentType")));
    assert_eq!(
        parsed[1].diagnostic.severity,
        Some(DiagnosticSeverity::Warning)
    );
}

#[test]
fn biome_json_parser_filters_target_file_and_tracks_incomplete_coverage() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");

    let clean_json = json!({
        "diagnostics": [
            {
                "category": "lint/correctness/noUnusedVariables",
                "severity": "error",
                "message": "This variable is unused.",
                "location": {
                    "path": "src/app.ts",
                    "start": { "line": 3, "column": 7 },
                    "end": { "line": 3, "column": 12 }
                }
            }
        ]
    })
    .to_string();

    let (diags, incomplete) =
        parse_biome_diagnostics_json(&ws, "src/app.ts", &clean_json).expect("parse biome");
    assert!(!incomplete);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].severity, Some(DiagnosticSeverity::Error));
    assert_eq!(
        diags[0].range.start,
        Position {
            line: 2,
            character: 6
        }
    );
    assert_eq!(
        diags[0].range.end,
        Position {
            line: 2,
            character: 11
        }
    );
    assert_eq!(diags[0].source.as_deref(), Some("biome"));
    assert_eq!(
        diags[0].code,
        Some(json!("lint/correctness/noUnusedVariables"))
    );

    // Diagnostics for another file mark coverage incomplete and do not leak into target.
    let mixed_json = json!({
        "diagnostics": [
            {
                "category": "lint/style/noVar",
                "severity": "warning",
                "message": [{ "content": "Use " }, { "content": "let or const" }],
                "location": {
                    "path": { "file": "src/app.ts" },
                    "start": { "line": 1, "column": 1 }
                }
            },
            {
                "category": "lint/style/noVar",
                "severity": "warning",
                "message": "other file",
                "location": {
                    "path": "src/other.ts",
                    "start": { "line": 1, "column": 1 }
                }
            }
        ]
    })
    .to_string();
    let (filtered, mixed_incomplete) =
        parse_biome_diagnostics_json(&ws, "src/app.ts", &mixed_json).expect("parse mixed biome");
    assert!(mixed_incomplete);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].message, "Use let or const");
}

#[test]
fn swiftlint_json_parser_handles_optional_columns_and_severities() {
    let payload = json!([
        {
            "line": 10,
            "character": 5,
            "reason": "Force unwrapping should be avoided.",
            "rule_id": "force_unwrapping",
            "severity": "Error"
        },
        {
            "line": 20,
            "character": null,
            "reason": "Line should be 120 characters or less.",
            "rule_id": "line_length",
            "severity": "Warning"
        }
    ])
    .to_string();

    let (diags, incomplete) = parse_swiftlint_diagnostics_json(&payload).expect("parse swiftlint");
    assert!(!incomplete);
    assert_eq!(diags.len(), 2);
    assert_eq!(diags[0].severity, Some(DiagnosticSeverity::Error));
    assert_eq!(
        diags[0].range.start,
        Position {
            line: 9,
            character: 4
        }
    );
    assert_eq!(diags[0].code, Some(json!("force_unwrapping")));
    assert_eq!(diags[0].source.as_deref(), Some("swiftlint"));

    assert_eq!(diags[1].severity, Some(DiagnosticSeverity::Warning));
    assert_eq!(
        diags[1].range.start,
        Position {
            line: 19,
            character: 0
        }
    );
    assert_eq!(diags[1].code, Some(json!("line_length")));
}

#[tokio::test]
async fn workspace_diagnostics_runner_detects_polyglot_toolchains() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .expect("cargo");
    std::fs::write(tmp.path().join("tsconfig.json"), "{}").expect("tsc");
    std::fs::write(tmp.path().join("go.mod"), "module demo\n").expect("go");
    std::fs::write(
        tmp.path().join("pyproject.toml"),
        "[project]\nname = \"demo\"\n",
    )
    .expect("pyright");

    let runner = WorkspaceDiagnosticsRunner::new(
        WorkspaceDiagnosticsConfig::new(tmp.path()).with_go_vet(true),
    )
    .expect("runner");
    let detected = runner.detect_toolchains().expect("detect");
    let kinds: Vec<ToolchainKind> = detected.iter().map(|entry| entry.kind).collect();
    assert_eq!(
        kinds,
        vec![
            ToolchainKind::Cargo,
            ToolchainKind::TypeScript,
            ToolchainKind::Go,
            ToolchainKind::GoVet,
            ToolchainKind::Pyright,
        ]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn workspace_diagnostics_runner_executes_confined_checker_with_bounded_output() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::write(ws.join("tsconfig.json"), "{}").expect("write tsconfig.json");

    let escape_marker = ws.join("must-not-be-written");
    let mut cfg = WorkspaceDiagnosticsConfig::new(&ws)
        .with_execution_mode(LspExecutionMode::OsConfined)
        .with_program_override(ToolchainKind::TypeScript, mock_lsp_server_bin())
        .with_max_output_bytes(4096);
    cfg.allowed_env.push((
        "OMS_MOCK_CLI_MODE".to_owned(),
        "tsc_confined_escape".to_owned(),
    ));
    cfg.allowed_env.push((
        "OMS_MOCK_ESCAPE_PATH".to_owned(),
        escape_marker.to_string_lossy().into_owned(),
    ));

    let runner = WorkspaceDiagnosticsRunner::new(cfg).expect("runner");

    let report = runner
        .run()
        .await
        .expect("run confined workspace diagnostics");
    assert!(!report.all_passed);
    assert_eq!(report.total_errors, 1);
    assert_eq!(report.reports.len(), 1);
    assert_eq!(report.reports[0].exit_code, Some(1));
    assert_eq!(
        report.reports[0].diagnostics[0].relative_path.as_deref(),
        Some("src/app.ts")
    );
    assert!(
        !escape_marker.exists(),
        "confined workspace diagnostics subprocess must not write to workspace"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cli_linter_adapters_detect_markers_and_run_biome_and_swiftlint_confined() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(ws.join("src")).expect("mkdir src");
    std::fs::write(ws.join("biome.json"), "{}").expect("biome.json");
    std::fs::write(ws.join(".swiftlint.yml"), "").expect(".swiftlint.yml");
    std::fs::write(ws.join("src/index.ts"), "var x = 1;\n").expect("index.ts");
    std::fs::write(ws.join("src/App.swift"), "let x = foo!\n").expect("App.swift");

    let detected = detect_workspace_cli_linters(&ws).expect("detect cli linters");
    assert_eq!(
        detected,
        vec![CliLinterKind::Biome, CliLinterKind::SwiftLint]
    );

    let root = WorkspaceRoot::new(&ws).expect("workspace root");

    let mut biome_cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, &ws)
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(LspExecutionMode::OsConfined);
    biome_cfg
        .allowed_env
        .push(("OMS_MOCK_CLI_MODE".to_owned(), "biome".to_owned()));
    let biome = BiomeAdapter::new(biome_cfg);
    let biome_lint = biome
        .lint_file(&root, "src/index.ts")
        .await
        .expect("biome lint");
    assert!(!biome_lint.incomplete);
    assert_eq!(biome_lint.diagnostics.len(), 1);
    assert_eq!(biome_lint.diagnostics[0].message, "Unexpected var");

    let formatted = biome
        .format_content(&root, "src/index.ts", "var x = 1;\n")
        .await
        .expect("biome format");
    assert_eq!(formatted, "const x = 1;\n");

    let mut swift_cfg = CliLinterConfig::for_workspace(CliLinterKind::SwiftLint, &ws)
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(LspExecutionMode::OsConfined);
    swift_cfg
        .allowed_env
        .push(("OMS_MOCK_CLI_MODE".to_owned(), "swiftlint".to_owned()));
    let swiftlint = SwiftLintAdapter::new(swift_cfg);
    let swift_outcome = swiftlint
        .lint_file(&root, "src/App.swift")
        .await
        .expect("swiftlint lint");
    assert!(!swift_outcome.incomplete);
    assert_eq!(swift_outcome.diagnostics.len(), 1);
    assert_eq!(
        swift_outcome.diagnostics[0].code,
        Some(json!("force_unwrapping"))
    );
}

#[tokio::test]
async fn biome_format_streams_large_stdin_concurrently_without_pipe_deadlock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = WorkspaceRoot::new(tmp.path()).expect("workspace root");

    // 256 KiB payload exceeds OS pipe buffers on Linux, macOS, and Windows.
    let payload = "a".repeat(256 * 1024);
    let expected = "A".repeat(256 * 1024);

    let mut cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(CLI_MODE)
        .with_timeout(Duration::from_secs(10))
        .with_max_output_bytes(512 * 1024);
    cfg.allowed_env.push((
        "OMS_MOCK_CLI_MODE".to_owned(),
        "biome_streaming_format".to_owned(),
    ));

    let biome = BiomeAdapter::new(cfg);
    let formatted = biome
        .format_content(&root, "src/large.ts", &payload)
        .await
        .expect("streaming formatter must complete without full-pipe deadlock");
    assert_eq!(formatted.len(), expected.len());
    assert_eq!(formatted, expected);
}

#[tokio::test]
async fn biome_format_times_out_when_child_stalls_on_large_stdin() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = WorkspaceRoot::new(tmp.path()).expect("workspace root");

    // Large payload blocks stdin write once OS pipe buffer fills; timeout must fire promptly.
    let payload = "a".repeat(256 * 1024);

    let mut cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(CLI_MODE)
        .with_timeout(Duration::from_millis(250));
    cfg.allowed_env
        .push(("OMS_MOCK_CLI_MODE".to_owned(), "biome_stall".to_owned()));

    let biome = BiomeAdapter::new(cfg);
    let err = biome
        .format_content(&root, "src/stalled.ts", &payload)
        .await
        .expect_err("stalled formatter must time out instead of hanging stdin write_all");
    assert!(
        matches!(err, LspError::Timeout { .. }),
        "expected Timeout error, got {err:?}"
    );
}

#[tokio::test]
async fn biome_format_reports_errors_on_nonzero_exit_and_truncated_output() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = WorkspaceRoot::new(tmp.path()).expect("workspace root");

    let mut fail_cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(CLI_MODE);
    fail_cfg.allowed_env.push((
        "OMS_MOCK_CLI_MODE".to_owned(),
        "biome_format_fail".to_owned(),
    ));
    let failing = BiomeAdapter::new(fail_cfg);
    let fail_err = failing
        .format_content(&root, "src/bad.ts", "var x = ;\n")
        .await
        .expect_err("non-zero biome format exit must return Err");
    assert!(
        matches!(fail_err, LspError::Io(ref msg) if msg.contains("exit code 1") && msg.contains("syntax error")),
        "expected exit code and stderr detail, got {fail_err:?}"
    );

    let mut trunc_cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(CLI_MODE)
        .with_max_output_bytes(1024);
    trunc_cfg.allowed_env.push((
        "OMS_MOCK_CLI_MODE".to_owned(),
        "biome_format_oversize".to_owned(),
    ));
    let truncating = BiomeAdapter::new(trunc_cfg);
    let trunc_err = truncating
        .format_content(&root, "src/big.ts", "var x = 1;\n")
        .await
        .expect_err("truncated biome format stdout must return Err");
    assert!(
        matches!(trunc_err, LspError::Protocol(ref msg) if msg.contains("max_output_bytes")),
        "expected Protocol truncation error, got {trunc_err:?}"
    );
}

#[test]
fn apply_text_edits_handles_utf_sixteen_surrogate_pairs_crlf_and_rejects_overlaps() {
    let source = "let 🦀 = old_name;\r\nlet second = old_name;\r\n";
    let edits = vec![
        TextEdit {
            range: Range {
                start: Position {
                    line: 0,
                    character: 9,
                },
                end: Position {
                    line: 0,
                    character: 17,
                },
            },
            new_text: "new_name".to_owned(),
            insert_text_format: None,
        },
        TextEdit {
            range: Range {
                start: Position {
                    line: 1,
                    character: 13,
                },
                end: Position {
                    line: 1,
                    character: 21,
                },
            },
            new_text: "new_name".to_owned(),
            insert_text_format: None,
        },
    ];

    let patched = apply_text_edits_to_string(source, &edits).expect("apply utf16 edits");
    assert_eq!(patched, "let 🦀 = new_name;\r\nlet second = new_name;\r\n");

    let overlapping = vec![
        TextEdit {
            range: Range {
                start: Position {
                    line: 0,
                    character: 0,
                },
                end: Position {
                    line: 0,
                    character: 5,
                },
            },
            new_text: "a".to_owned(),
            insert_text_format: None,
        },
        TextEdit {
            range: Range {
                start: Position {
                    line: 0,
                    character: 4,
                },
                end: Position {
                    line: 0,
                    character: 8,
                },
            },
            new_text: "b".to_owned(),
            insert_text_format: None,
        },
    ];
    assert!(matches!(
        apply_text_edits_to_string(source, &overlapping),
        Err(LspError::InvalidWorkspaceEdit(_))
    ));
}

#[test]
fn apply_workspace_edit_proposal_commits_creates_edits_renames_and_deletes_transactionally() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("old.rs"), "pub fn old() {}\n").expect("write old.rs");
    std::fs::write(src.join("obsolete.rs"), "// delete me\n").expect("write obsolete.rs");

    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace root");
    let old_uri = path_to_file_uri(&src.join("old.rs"));
    let renamed_uri = path_to_file_uri(&src.join("renamed.rs"));
    let created_uri = path_to_file_uri(&src.join("fresh.rs"));
    let obsolete_uri = path_to_file_uri(&src.join("obsolete.rs"));

    let proposal = WorkspaceEditProposal {
        operations: vec![
            ProposedFileOperation::CreateFile {
                uri: created_uri.clone(),
                relative_path: "src/fresh.rs".to_owned(),
                overwrite: false,
                ignore_if_exists: false,
            },
            ProposedFileOperation::TextEdits {
                uri: created_uri.clone(),
                relative_path: "src/fresh.rs".to_owned(),
                version: None,
                edits: vec![TextEdit {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 0,
                        },
                        end: Position {
                            line: 0,
                            character: 0,
                        },
                    },
                    new_text: "pub const FRESH: u32 = 1;\n".to_owned(),
                    insert_text_format: None,
                }],
            },
            ProposedFileOperation::TextEdits {
                uri: old_uri.clone(),
                relative_path: "src/old.rs".to_owned(),
                version: None,
                edits: vec![TextEdit {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 7,
                        },
                        end: Position {
                            line: 0,
                            character: 10,
                        },
                    },
                    new_text: "renamed".to_owned(),
                    insert_text_format: None,
                }],
            },
            ProposedFileOperation::RenameFile {
                old_uri,
                old_relative_path: "src/old.rs".to_owned(),
                new_uri: renamed_uri,
                new_relative_path: "src/renamed.rs".to_owned(),
                overwrite: false,
                ignore_if_exists: false,
            },
            ProposedFileOperation::DeleteFile {
                uri: obsolete_uri,
                relative_path: "src/obsolete.rs".to_owned(),
                recursive: false,
                ignore_if_not_exists: false,
            },
        ],
        touched_files: vec![
            "src/fresh.rs".to_owned(),
            "src/obsolete.rs".to_owned(),
            "src/old.rs".to_owned(),
            "src/renamed.rs".to_owned(),
        ],
        total_text_edits: 2,
    };

    // Preview produces exact patched contents WITHOUT touching disk.
    let preview = preview_workspace_edit_proposal(&ws, &proposal).expect("preview");
    assert_eq!(preview.total_text_edits, 2);
    assert!(!src.join("fresh.rs").exists());
    assert!(src.join("old.rs").exists());
    assert!(src.join("obsolete.rs").exists());
    let fresh_preview = preview
        .patched_files
        .iter()
        .find(|file| file.relative_path == "src/fresh.rs")
        .expect("fresh preview");
    assert_eq!(fresh_preview.kind, PatchedFileKind::Created);
    assert_eq!(
        fresh_preview.patched_content.as_deref(),
        Some("pub const FRESH: u32 = 1;\n")
    );

    // Transactional apply commits all operations cleanly.
    let report = apply_workspace_edit_proposal(&ws, &proposal).expect("apply proposal");
    assert_eq!(report.total_text_edits, 2);
    assert_eq!(
        std::fs::read_to_string(src.join("fresh.rs")).expect("read fresh.rs"),
        "pub const FRESH: u32 = 1;\n"
    );
    assert!(!src.join("old.rs").exists());
    assert_eq!(
        std::fs::read_to_string(src.join("renamed.rs")).expect("read renamed.rs"),
        "pub fn renamed() {}\n"
    );
    assert!(!src.join("obsolete.rs").exists());
}

#[test]
fn apply_workspace_edit_proposal_previews_without_mutation_and_rejects_invalid_or_protected_targets()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("keep.rs"), "pub fn keep() {}\n").expect("write keep.rs");

    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace root");
    let keep_uri = path_to_file_uri(&src.join("keep.rs"));
    let git_uri = path_to_file_uri(&tmp.path().join(".git/config"));

    // Multi-op proposal where op 1 is valid and op 2 targets `.git/config` MUST leave op 1 untouched!
    let mixed_bad = WorkspaceEditProposal {
        operations: vec![
            ProposedFileOperation::TextEdits {
                uri: keep_uri.clone(),
                relative_path: "src/keep.rs".to_owned(),
                version: None,
                edits: vec![TextEdit {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 7,
                        },
                        end: Position {
                            line: 0,
                            character: 11,
                        },
                    },
                    new_text: "changed".to_owned(),
                    insert_text_format: None,
                }],
            },
            ProposedFileOperation::CreateFile {
                uri: git_uri,
                relative_path: ".git/config".to_owned(),
                overwrite: true,
                ignore_if_exists: false,
            },
        ],
        touched_files: vec![".git/config".to_owned(), "src/keep.rs".to_owned()],
        total_text_edits: 1,
    };

    let err = apply_workspace_edit_proposal(&ws, &mixed_bad)
        .expect_err("proposal touching .git/config must fail closed before writing");
    assert!(matches!(err, LspError::ProtectedWorkspacePath { .. }));
    assert_eq!(
        std::fs::read_to_string(src.join("keep.rs")).expect("read keep.rs"),
        "pub fn keep() {}\n",
        "earlier valid edits must not be written when a later operation is invalid"
    );

    // Precondition failure (CreateFile on existing file with overwrite=false) leaves earlier ops untouched!
    let conflicting_create = WorkspaceEditProposal {
        operations: vec![
            ProposedFileOperation::TextEdits {
                uri: keep_uri.clone(),
                relative_path: "src/keep.rs".to_owned(),
                version: None,
                edits: vec![TextEdit {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 7,
                        },
                        end: Position {
                            line: 0,
                            character: 11,
                        },
                    },
                    new_text: "changed".to_owned(),
                    insert_text_format: None,
                }],
            },
            ProposedFileOperation::CreateFile {
                uri: keep_uri,
                relative_path: "src/keep.rs".to_owned(),
                overwrite: false,
                ignore_if_exists: false,
            },
        ],
        touched_files: vec!["src/keep.rs".to_owned()],
        total_text_edits: 1,
    };
    let conflict_err = apply_workspace_edit_proposal(&ws, &conflicting_create)
        .expect_err("conflicting CreateFile must fail atomically");
    assert!(matches!(conflict_err, LspError::InvalidWorkspaceEdit(_)));
    assert_eq!(
        std::fs::read_to_string(src.join("keep.rs")).expect("read keep.rs"),
        "pub fn keep() {}\n"
    );
}
