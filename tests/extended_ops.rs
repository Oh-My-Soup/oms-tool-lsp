//! Integration and security tests for extended LSP 3.17 operations, disk reconciliation,
//! UTF-16 `symbol#N` column resolution, and post-edit LSP writethrough.

#![forbid(unsafe_code)]

use std::{collections::BTreeSet, path::PathBuf, sync::Arc, time::Duration};

use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, FsConstraints, HOST_FILESYSTEM_HANDLE, LogicalCallId,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_lsp::{
    BiomeAdapter, CliLinterAdapter, CliLinterConfig, CliLinterKind, FormatStatus, LSP_TOOL_ID,
    LspCapabilityFeature, LspClientConfig, LspClientState, LspError, LspExecutionMode,
    LspMuxClient, LspTool, LspToolConfig, LspWritethroughOptions, LspWritethroughService,
    MAX_WRITETHROUGH_DIAGNOSTICS, Position, ProposedFileOperation, ReconcileOutcome,
    SwiftLintAdapter, apply_workspace_edit_proposal, byte_offset_for_utf16_col,
    is_allowed_raw_lsp_method, parse_symbol_spec, path_to_file_uri, resolve_symbol_column_in_line,
    resolve_symbol_position_in_text, utf16_col_for_byte_offset, validate_raw_lsp_method,
};
use serde_json::{Value, json};

const SERVER_MODE: LspExecutionMode = if cfg!(windows) {
    LspExecutionMode::CleanEnvProcess
} else {
    LspExecutionMode::OsConfined
};

fn mock_lsp_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_lsp_server"))
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in extended lsp test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn make_invocation(
    call_id: u64,
    args: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: LSP_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

async fn call_with_own_capabilities(
    tool: &LspTool,
    args: Value,
) -> Result<oms_contracts::ToolOutput, SdkError> {
    let grants = tool.invocation_capabilities(&args)?;
    tool.execute(make_invocation(1, args, grants), make_ctx(1))
        .await
}

fn full_unconfined_grants() -> Vec<CapabilitySpec> {
    let workspace_handle = ResourceHandleId::new("workspace-root").unwrap();
    let host_handle = ResourceHandleId::new(HOST_FILESYSTEM_HANDLE).unwrap();
    let lsp_handle = ResourceHandleId::new("lsp-server").unwrap();
    let fs_read = CapabilitySpec::FsRead {
        root_handle: workspace_handle,
        subpath: None,
        constraints: FsConstraints::default(),
    };
    vec![
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![lsp_handle],
            allow_network: true,
        },
        fs_read.clone(),
        CapabilitySpec::Delegate {
            max_depth: 1,
            delegatable: vec![fs_read],
        },
        CapabilitySpec::FsWrite {
            root_handle: host_handle,
            subpath: None,
            max_write_bytes: None,
        },
    ]
}

fn read_only_grant() -> Vec<CapabilitySpec> {
    vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    }]
}

#[tokio::test]
async fn type_definition_and_implementation_return_workspace_locations() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(
        src.join("types.rs"),
        "pub struct Widget;\npub trait Render {}\nimpl Render for Widget {}\n",
    )
    .expect("write types.rs");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    let type_def = call_with_own_capabilities(
        &tool,
        json!({
            "op": "type_definition",
            "file": "src/types.rs",
            "line": 1,
            "symbol": "Widget"
        }),
    )
    .await
    .expect("type_definition succeeds");
    assert!(!type_def.is_error);
    assert_eq!(type_def.details_json["op"], "type_definition");
    let expected_uri = path_to_file_uri(&src.join("types.rs"));
    assert_eq!(type_def.details_json["locations"][0]["uri"], expected_uri);
    assert_eq!(
        type_def.details_json["locations"][0]["range"]["start"]["character"],
        7
    );

    let impl_out = call_with_own_capabilities(
        &tool,
        json!({
            "op": "implementation",
            "file": "src/types.rs",
            "line": 2,
            "symbol": "Render"
        }),
    )
    .await
    .expect("implementation succeeds");
    assert!(!impl_out.is_error);
    assert_eq!(impl_out.details_json["op"], "implementation");
    assert_eq!(impl_out.details_json["locations"][0]["uri"], expected_uri);
    assert_eq!(
        impl_out.details_json["locations"][0]["range"]["start"]["line"],
        2
    );

    tool.shutdown_all().await;
}

#[tokio::test]
async fn rename_file_combines_will_rename_edits_with_file_move_without_mutating_disk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("old_mod.rs"), "pub fn helper() {}\n").expect("write old_mod.rs");
    std::fs::write(
        src.join("lib.rs"),
        "mod old_mod;\npub fn run() { old_mod::helper(); }\n",
    )
    .expect("write lib.rs");

    let client = LspMuxClient::spawn_clean_env(
        tmp.path(),
        mock_lsp_server_bin(),
        std::iter::empty::<&str>(),
        None,
        LspClientConfig::for_workspace(tmp.path()),
    )
    .await
    .expect("spawn mock lsp");
    client.initialize().await.expect("initialize");

    // Reconcile both files into server overlays so mock server can compute import edits.
    client
        .reconcile_file_from_disk("src/old_mod.rs")
        .await
        .expect("reconcile old_mod.rs");
    client
        .reconcile_file_from_disk("src/lib.rs")
        .await
        .expect("reconcile lib.rs");

    let renamed = client
        .rename_file("src/old_mod.rs", "src/new_mod.rs")
        .await
        .expect("rename_file proposal");
    assert!(renamed.will_rename_supported);
    assert_eq!(renamed.old_relative_path, "src/old_mod.rs");
    assert_eq!(renamed.new_relative_path, "src/new_mod.rs");
    assert_eq!(renamed.proposal.total_text_edits, 2);
    assert!(
        renamed
            .proposal
            .operations
            .iter()
            .any(|op| matches!(op, ProposedFileOperation::RenameFile { old_relative_path, new_relative_path, .. } if old_relative_path == "src/old_mod.rs" && new_relative_path == "src/new_mod.rs"))
    );

    // Must NOT mutate disk before apply_workspace_edit_proposal is explicitly invoked!
    assert!(src.join("old_mod.rs").exists());
    assert!(!src.join("new_mod.rs").exists());
    assert_eq!(
        std::fs::read_to_string(src.join("lib.rs")).expect("read lib.rs"),
        "mod old_mod;\npub fn run() { old_mod::helper(); }\n"
    );

    // Applying the returned proposal updates imports and moves the file transactionally.
    let applied = apply_workspace_edit_proposal(client.workspace(), &renamed.proposal)
        .expect("apply rename proposal");
    assert_eq!(applied.total_text_edits, 2);
    assert!(!src.join("old_mod.rs").exists());
    assert!(src.join("new_mod.rs").exists());
    assert_eq!(
        std::fs::read_to_string(src.join("lib.rs")).expect("read patched lib.rs"),
        "mod new_mod;\npub fn run() { new_mod::helper(); }\n"
    );

    client
        .did_rename_files("src/old_mod.rs", "src/new_mod.rs")
        .await
        .expect("did_rename_files");
    client.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn rename_file_rejects_outside_workspace_and_git_targets_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("app.rs"), "pub fn run() {}\n").expect("write app.rs");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    // Destination outside workspace rejected before spawning server.
    let outside_err = tool
        .invocation_capabilities(&json!({
            "op": "rename_file",
            "file": "src/app.rs",
            "new_name": "../escape.rs"
        }))
        .expect_err("escaping destination must be rejected");
    assert!(matches!(outside_err, SdkError::CapabilityDenied(_)));

    // Bare destination resolves in-place inside `src/`, and server malicious edit is rejected!
    let malicious_etc = call_with_own_capabilities(
        &tool,
        json!({
            "op": "rename_file",
            "file": "src/app.rs",
            "new_name": "__malicious_etc_passwd__.rs"
        }),
    )
    .await
    .expect_err("server returning file:///etc/passwd in willRenameFiles must fail closed");
    assert!(matches!(malicious_etc, SdkError::CapabilityDenied(_)));

    let malicious_git = call_with_own_capabilities(
        &tool,
        json!({
            "op": "rename_file",
            "file": "src/app.rs",
            "new_name": "__malicious_git_config__.rs"
        }),
    )
    .await
    .expect_err("server returning .git/config in willRenameFiles must fail closed");
    assert!(matches!(malicious_git, SdkError::CapabilityDenied(_)));

    let direct_git_dest = call_with_own_capabilities(
        &tool,
        json!({
            "op": "rename_file",
            "file": "src/app.rs",
            "new_name": ".git/config"
        }),
    )
    .await
    .expect_err("renaming into .git/config must fail closed");
    assert!(matches!(direct_git_dest, SdkError::CapabilityDenied(_)));

    tool.shutdown_all().await;
}

#[tokio::test]
async fn status_reports_configured_and_running_servers_without_spawning_and_denies_revoked_sessions()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    // Status before start requires NO ProcessSpawn capability and starts zero processes.
    let status_caps = tool
        .invocation_capabilities(&json!({ "op": "status" }))
        .expect("status capabilities");
    assert!(
        !status_caps
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::ProcessSpawn { .. }))
    );

    let before = call_with_own_capabilities(&tool, json!({ "op": "status" }))
        .await
        .expect("status before start");
    assert_eq!(before.details_json["status"]["configured_server_count"], 1);
    assert_eq!(before.details_json["status"]["running_server_count"], 0);
    assert_eq!(
        before.details_json["status"]["servers"][0]["running"],
        false
    );

    // Initialize spawns the server; status now shows Ready state and PID.
    call_with_own_capabilities(&tool, json!({ "op": "initialize" }))
        .await
        .expect("initialize");
    let after = call_with_own_capabilities(&tool, json!({ "op": "status" }))
        .await
        .expect("status after start");
    assert_eq!(after.details_json["status"]["running_server_count"], 1);
    assert_eq!(after.details_json["status"]["servers"][0]["running"], true);
    assert_eq!(
        after.details_json["status"]["servers"][0]["client_status"]["state"],
        "ready"
    );

    // Revoked session is denied even on `status`.
    tool.revoke_session(SessionId::initial())
        .await
        .expect("revoke session");
    let revoked_err = call_with_own_capabilities(&tool, json!({ "op": "status" }))
        .await
        .expect_err("revoked session must be denied on status");
    assert!(matches!(
        revoked_err,
        SdkError::CapabilityDenied(ref reason) if reason.contains("revoked")
    ));
}

#[tokio::test]
async fn capabilities_summarizes_advertised_lsp_providers() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), ["--pull-diagnostics"])
            .with_execution_mode(SERVER_MODE),
    );

    let caps_out = call_with_own_capabilities(&tool, json!({ "op": "capabilities" }))
        .await
        .expect("capabilities op");
    assert_eq!(caps_out.details_json["server_name"], "oms-mock-lsp-server");
    let features: Vec<LspCapabilityFeature> =
        serde_json::from_value(caps_out.details_json["supported_features"].clone())
            .expect("parse supported_features");
    for expected in [
        LspCapabilityFeature::Hover,
        LspCapabilityFeature::Definition,
        LspCapabilityFeature::TypeDefinition,
        LspCapabilityFeature::Implementation,
        LspCapabilityFeature::References,
        LspCapabilityFeature::DocumentSymbol,
        LspCapabilityFeature::WorkspaceSymbol,
        LspCapabilityFeature::CodeAction,
        LspCapabilityFeature::Rename,
        LspCapabilityFeature::Formatting,
        LspCapabilityFeature::WillRenameFiles,
        LspCapabilityFeature::PullDiagnostics,
    ] {
        assert!(
            features.contains(&expected),
            "expected {expected:?} in {features:?}"
        );
    }

    tool.shutdown_all().await;
}

#[tokio::test]
async fn reload_sends_configuration_refresh_reconciles_disk_changes_and_supports_authorized_restart()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file_path = tmp.path().join("lib.rs");
    std::fs::write(&file_path, "pub fn first() {}\n").expect("write v1");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    // Open via auto-reconciliation on hover (v1).
    let hover_v1 = call_with_own_capabilities(
        &tool,
        json!({ "op": "hover", "file": "lib.rs", "line": 1, "symbol": "first" }),
    )
    .await
    .expect("hover v1");
    assert!(matches!(
        &hover_v1.content_blocks[0],
        ContentBlock::Text { text } if text.contains("doc v1")
    ));

    // Modify disk externally, then invoke soft `reload` -> sends didChangeConfiguration + bumps doc to v2!
    std::fs::write(&file_path, "pub fn second() {}\n").expect("write v2");
    let reloaded = call_with_own_capabilities(
        &tool,
        json!({
            "op": "reload",
            "params": { "checkOnSave": false }
        }),
    )
    .await
    .expect("soft reload");
    assert_eq!(reloaded.details_json["reload"]["restarted"], false);
    assert_eq!(
        reloaded.details_json["reload"]["method"],
        "workspace/didChangeConfiguration"
    );
    assert_eq!(
        reloaded.details_json["reload"]["reconciled"]["updated_count"],
        1
    );

    let pid_before = tool
        .session_status(SessionId::initial())
        .await
        .expect("status")
        .servers[0]
        .client_status
        .as_ref()
        .expect("client_status")
        .pid;

    // Hard restart (`restart: true`) requires ProcessSpawn and replaces the server PID.
    let restart_caps = tool
        .invocation_capabilities(&json!({ "op": "reload", "restart": true }))
        .expect("restart capabilities");
    assert!(
        restart_caps
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::ProcessSpawn { .. }))
    );

    let restarted = call_with_own_capabilities(&tool, json!({ "op": "reload", "restart": true }))
        .await
        .expect("hard restart");
    assert_eq!(restarted.details_json["reload"]["restarted"], true);
    let pid_after = tool
        .session_status(SessionId::initial())
        .await
        .expect("status after restart")
        .servers[0]
        .client_status
        .as_ref()
        .expect("client_status")
        .pid;
    assert_ne!(
        pid_before, pid_after,
        "restart must spawn a new server process"
    );

    tool.shutdown_all().await;
}

#[tokio::test]
async fn reload_restart_enforces_unconfined_grants_without_killing_running_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess),
    );

    tool.execute(
        make_invocation(1, json!({ "op": "initialize" }), full_unconfined_grants()),
        make_ctx(1),
    )
    .await
    .expect("unconfined start");
    let pid_before = tool
        .session_status(SessionId::initial())
        .await
        .expect("status")
        .servers[0]
        .client_status
        .as_ref()
        .expect("status")
        .pid;

    // Attempting `reload` with `restart: true` using read-only grant must fail closed AND keep
    // the existing running server intact!
    let denied = tool
        .execute(
            make_invocation(
                2,
                json!({ "op": "reload", "restart": true }),
                read_only_grant(),
            ),
            make_ctx(2),
        )
        .await
        .expect_err("unconfined restart without full grants must fail closed");
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));

    let status_after = tool
        .session_status(SessionId::initial())
        .await
        .expect("status after denied restart");
    assert_eq!(status_after.running_server_count, 1);
    assert_eq!(
        status_after.servers[0]
            .client_status
            .as_ref()
            .expect("client_status")
            .pid,
        pid_before
    );
    assert_eq!(
        status_after.servers[0]
            .client_status
            .as_ref()
            .expect("client_status")
            .state,
        LspClientState::Ready
    );

    tool.shutdown_all().await;
}

#[tokio::test]
async fn raw_request_allows_safe_methods_and_rejects_denied_unlisted_and_escaping_payloads() {
    // Static allowlist / denylist checks.
    assert!(is_allowed_raw_lsp_method("rust-analyzer/expandMacro", &[]));
    assert!(is_allowed_raw_lsp_method("textDocument/declaration", &[]));
    assert!(!is_allowed_raw_lsp_method("workspace/executeCommand", &[]));
    assert!(!is_allowed_raw_lsp_method("shutdown", &[]));
    assert!(!is_allowed_raw_lsp_method("evil/arbitrary", &[]));
    // Even if added to extra_allowed, denied lifecycle/mutation methods stay forbidden!
    let evil_extra = vec![
        "workspace/executeCommand".to_owned(),
        "shutdown".to_owned(),
        "custom/safeInspect".to_owned(),
    ];
    assert!(validate_raw_lsp_method("workspace/executeCommand", &evil_extra).is_err());
    assert!(validate_raw_lsp_method("shutdown", &evil_extra).is_err());
    assert!(validate_raw_lsp_method("custom/safeInspect", &evil_extra).is_ok());

    let tmp = tempfile::tempdir().expect("tempdir");
    let lib_rs = tmp.path().join("lib.rs");
    std::fs::write(&lib_rs, "macro_rules! m { () => {}; }\n").expect("write lib.rs");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    // 1. Allowlisted extension method (`rust-analyzer/expandMacro`) succeeds with synthesized params.
    let expanded = call_with_own_capabilities(
        &tool,
        json!({
            "op": "request",
            "method": "rust-analyzer/expandMacro",
            "file": "lib.rs",
            "line": 1,
            "symbol": "m"
        }),
    )
    .await
    .expect("allowlisted raw request");
    assert_eq!(expanded.details_json["result"]["name"], "mock_macro");

    // 2. Allowlisted standard method via `query` + JSON `payload` succeeds.
    let lib_uri = path_to_file_uri(&lib_rs);
    let decl = call_with_own_capabilities(
        &tool,
        json!({
            "op": "request",
            "query": "textDocument/declaration",
            "payload": serde_json::to_string(&json!({
                "textDocument": { "uri": lib_uri },
                "position": { "line": 0, "character": 0 }
            })).expect("serialize payload")
        }),
    )
    .await
    .expect("allowlisted payload request");
    assert_eq!(decl.details_json["result"]["uri"], lib_uri);

    // 3. Denied method fails closed with CapabilityDenied.
    let denied_exec = call_with_own_capabilities(
        &tool,
        json!({
            "op": "request",
            "method": "workspace/executeCommand",
            "params": { "command": "rm -rf /" }
        }),
    )
    .await
    .expect_err("workspace/executeCommand must be denied");
    assert!(matches!(denied_exec, SdkError::CapabilityDenied(_)));

    // 4. Unlisted method fails closed.
    let denied_unlisted = call_with_own_capabilities(
        &tool,
        json!({
            "op": "request",
            "method": "unknown/exfiltrate"
        }),
    )
    .await
    .expect_err("unlisted raw method must be denied");
    assert!(matches!(denied_unlisted, SdkError::CapabilityDenied(_)));

    // 5. Allowlisted method smuggling an outside-workspace URI inside `params` fails closed!
    let smuggled_uri = call_with_own_capabilities(
        &tool,
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": {
                "textDocument": { "uri": "file:///etc/passwd" },
                "position": { "line": 0, "character": 0 }
            }
        }),
    )
    .await
    .expect_err("smuggled outside-workspace URI in raw params must fail closed");
    assert!(matches!(smuggled_uri, SdkError::CapabilityDenied(_)));

    tool.shutdown_all().await;
}

#[tokio::test]
async fn auto_open_and_versioned_did_change_reconcile_disk_edits_and_deletions() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    let file_path = src.join("auto.rs");
    std::fs::write(&file_path, "pub fn alpha() { ERROR }\n").expect("write v1");

    let client = LspMuxClient::spawn_clean_env(
        tmp.path(),
        mock_lsp_server_bin(),
        std::iter::empty::<&str>(),
        None,
        LspClientConfig::for_workspace(tmp.path()),
    )
    .await
    .expect("spawn mock lsp");
    client.initialize().await.expect("initialize");

    // File is unopened: calling `hover` automatically sends `didOpen` (version 1).
    assert_eq!(client.document_version("src/auto.rs").await.unwrap(), None);
    let hover_v1 = client
        .hover(
            "src/auto.rs",
            Position {
                line: 0,
                character: 7,
            },
        )
        .await
        .expect("hover auto-opens")
        .expect("hover payload");
    assert!(hover_v1.markdown.contains("doc v1"));
    assert_eq!(
        client.document_version("src/auto.rs").await.unwrap(),
        Some(1)
    );

    // Unchanged disk -> no version bump on repeat query!
    let outcome_unchanged = client
        .reconcile_file_from_disk("src/auto.rs")
        .await
        .expect("reconcile unchanged");
    assert_eq!(outcome_unchanged, ReconcileOutcome::Unchanged);
    assert_eq!(
        client.document_version("src/auto.rs").await.unwrap(),
        Some(1)
    );

    // External disk modification -> automatically sends versioned `didChange` (version 2)!
    std::fs::write(&file_path, "pub fn alpha() { 42 }\n").expect("write v2");
    let hover_v2 = client
        .hover(
            "src/auto.rs",
            Position {
                line: 0,
                character: 7,
            },
        )
        .await
        .expect("hover reconciles v2")
        .expect("hover payload");
    assert!(hover_v2.markdown.contains("doc v2"));
    assert_eq!(
        client.document_version("src/auto.rs").await.unwrap(),
        Some(2)
    );

    // Wait for v2 diagnostics -> ERROR resolved!
    let snap = client
        .wait_for_diagnostics("src/auto.rs", Some(2), Duration::from_secs(3))
        .await
        .expect("wait diagnostics")
        .expect("snapshot");
    assert_eq!(snap.error_count, 0);

    // External disk deletion -> sends `didClose` and removes open tracking!
    std::fs::remove_file(&file_path).expect("delete auto.rs");
    let closed = client
        .reconcile_file_from_disk("src/auto.rs")
        .await
        .expect("reconcile deleted");
    assert_eq!(closed, ReconcileOutcome::Closed);
    assert_eq!(client.document_version("src/auto.rs").await.unwrap(), None);

    client.shutdown().await.expect("shutdown");
}

#[test]
fn utf_sixteen_symbol_occurrence_resolution_handles_emoji_word_boundaries_and_case_fallback() {
    // Parsing `symbol`, `symbol#N`, private `#field#N`, and invalid specs.
    let simple = parse_symbol_spec("compute").expect("simple spec");
    assert_eq!(simple.symbol, "compute");
    assert_eq!(simple.occurrence, 1);

    let nth = parse_symbol_spec("value#3").expect("nth spec");
    assert_eq!(nth.symbol, "value");
    assert_eq!(nth.occurrence, 3);

    let priv_field = parse_symbol_spec("#secret#2").expect("private field spec");
    assert_eq!(priv_field.symbol, "#secret");
    assert_eq!(priv_field.occurrence, 2);

    assert!(matches!(
        parse_symbol_spec("foo#0"),
        Err(LspError::InvalidArgument(_))
    ));
    assert!(matches!(
        parse_symbol_spec(""),
        Err(LspError::InvalidArgument(_))
    ));

    // UTF-16 code-unit math: `🦀` (4 UTF-8 bytes) = 2 UTF-16 code units, `é` (2 UTF-8 bytes) = 1 UTF-16 unit.
    let emoji_line = "let 🦀 = foo + foobar + é + foo;";
    // Prefix before 1st `foo`: "let 🦀 = " -> 4 + 2 + 3 = 9 UTF-16 code units.
    assert_eq!(
        resolve_symbol_column_in_line(emoji_line, "foo").expect("first foo"),
        9
    );
    // `foobar` must NOT match bare identifier `foo` (word-boundary enforcement)!
    // 2nd `foo` is after "let 🦀 = foo + foobar + é + ":
    // 9 ("let 🦀 = ") + 3 ("foo") + 3 (" + ") + 6 ("foobar") + 3 (" + ") + 1 ("é") + 3 (" + ") = 28.
    assert_eq!(
        resolve_symbol_column_in_line(emoji_line, "foo#2").expect("second foo"),
        28
    );
    assert!(resolve_symbol_column_in_line(emoji_line, "foo#3").is_err());

    // Round-trip UTF-16 <-> UTF-8 byte offsets around surrogate pairs.
    let byte_off = byte_offset_for_utf16_col(emoji_line, 9);
    assert_eq!(emoji_line.get(byte_off..byte_off + 3), Some("foo"));
    assert_eq!(utf16_col_for_byte_offset(emoji_line, byte_off), 9);

    // 1-based line resolution and whole-file search with CRLF & case-insensitive fallback.
    let doc = "fn first() {}\r\nlet 🦀 = alpha(Alpha, alpha);\r\n";
    let pos = resolve_symbol_position_in_text(doc, Some(2), "alpha#2").expect("2nd exact alpha");
    assert_eq!(pos.line, 1);
    // "let 🦀 = alpha(Alpha, " -> 4+2+3+5+1+5+2 = 22 UTF-16 units.
    assert_eq!(pos.character, 22);

    // Case-insensitive fallback when exact casing absent.
    let ci_pos = resolve_symbol_position_in_text(doc, Some(2), "ALPHA#2").expect("ci fallback");
    assert_eq!(ci_pos.line, 1);
    assert_eq!(ci_pos.character, 15); // "let 🦀 = alpha(" = 15

    // Line 0 rejected when symbol is specified (1-based line invariant).
    assert!(resolve_symbol_position_in_text(doc, Some(0), "first").is_err());

    // Whole-file search without line finds 1st occurrence on line 1 (0-based line 0).
    let whole_file = resolve_symbol_position_in_text(doc, None, "alpha#2").expect("whole file");
    assert_eq!(whole_file, pos);
}

#[tokio::test]
async fn tool_positional_ops_resolve_one_based_line_and_utf_sixteen_symbol_occurrence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_file = tmp.path().join("emoji.rs");
    std::fs::write(
        &src_file,
        "pub fn intro() {}\nlet 🦀 = target + target_other + target;\n",
    )
    .expect("write emoji.rs");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    // Mock server echoes the queried (line, character) in hover.range.start!
    let hover = call_with_own_capabilities(
        &tool,
        json!({
            "op": "hover",
            "file": "emoji.rs",
            "line": 2,
            "symbol": "target#2"
        }),
    )
    .await
    .expect("hover with 1-based line + symbol#2");

    // Line 2 -> 0-based line 1.
    // "let 🦀 = target + target_other + " -> 4 + 2 + 3 + 6 + 3 + 12 + 3 = 33 UTF-16 code units.
    assert_eq!(hover.details_json["position"]["line"], 1);
    assert_eq!(hover.details_json["position"]["character"], 33);
    assert_eq!(hover.details_json["hover"]["range"]["start"]["line"], 1);
    assert_eq!(
        hover.details_json["hover"]["range"]["start"]["character"],
        33
    );

    // Combining explicit `character` with `symbol` fails closed.
    let conflict = call_with_own_capabilities(
        &tool,
        json!({
            "op": "hover",
            "file": "emoji.rs",
            "line": 2,
            "character": 0,
            "symbol": "target"
        }),
    )
    .await
    .expect_err("combining character and symbol must fail");
    assert!(matches!(conflict, SdkError::InvalidArgument(_)));

    tool.shutdown_all().await;
}

#[tokio::test]
async fn writethrough_service_formats_syncs_and_collects_fresh_diagnostics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    let original_disk = "pub fn initial() {}\n";
    std::fs::write(src.join("demo.rs"), original_disk).expect("write demo.rs");

    let client = Arc::new(
        LspMuxClient::spawn_clean_env(
            tmp.path(),
            mock_lsp_server_bin(),
            std::iter::empty::<&str>(),
            None,
            LspClientConfig::for_workspace(tmp.path()),
        )
        .await
        .expect("spawn mock lsp"),
    );

    let service = LspWritethroughService::new(Arc::clone(&client));
    let edited_text = "pub fn demo() {\n    // TODO: clean up\n    let _ = FORMAT_ME;\n}\n";

    let outcome = service
        .format_and_diagnose_file(
            "src/demo.rs",
            edited_text,
            Some(LspWritethroughOptions {
                enable_format: true,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("writethrough format_and_diagnose_file");

    assert!(outcome.formatted());
    assert_eq!(outcome.format_status, FormatStatus::Formatted);
    assert!(outcome.final_content.contains("FORMATTED_OK"));
    assert!(!outcome.final_content.contains("FORMAT_ME"));
    assert!(outcome.diagnostics_verified);
    assert_eq!(outcome.error_count, 0);
    assert_eq!(outcome.warning_count, 1);
    assert_eq!(outcome.server_name.as_deref(), Some("oms-mock-lsp-server"));
    assert_eq!(outcome.document_version, Some(2)); // v1 initial sync + v2 formatted sync

    // Writethrough helper returns final_content without mutating disk directly!
    assert_eq!(
        std::fs::read_to_string(src.join("demo.rs")).expect("read demo.rs"),
        original_disk
    );

    // Clean content with formatting disabled produces verified "OK" summary.
    let clean_outcome = service
        .format_and_diagnose_file(
            "src/demo.rs",
            "pub fn clean() -> i32 { 42 }\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("clean writethrough");
    assert_eq!(clean_outcome.format_status, FormatStatus::Skipped);
    assert!(clean_outcome.diagnostics_verified);
    assert_eq!(clean_outcome.error_count, 0);
    assert_eq!(clean_outcome.warning_count, 0);
    assert_eq!(clean_outcome.summary, "OK");

    client.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn raw_request_enforces_capability_scope_and_validates_params_before_spawning_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("allowed.rs"), "pub fn a() {}\n").expect("write allowed.rs");
    std::fs::write(src.join("other.rs"), "pub fn b() {}\n").expect("write other.rs");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );
    let other_uri = path_to_file_uri(&src.join("other.rs"));

    // 1. Combining `file`/`uri` with explicit `params` or `payload` is rejected fail-closed.
    let combined_params = json!({
        "op": "request",
        "method": "textDocument/declaration",
        "file": "src/allowed.rs",
        "params": {
            "textDocument": { "uri": other_uri },
            "position": { "line": 0, "character": 0 }
        }
    });
    assert!(matches!(
        tool.invocation_capabilities(&combined_params),
        Err(SdkError::InvalidArgument(_))
    ));
    assert!(matches!(
        tool.execute(make_invocation(1, combined_params, Vec::new()), make_ctx(1))
            .await,
        Err(SdkError::InvalidArgument(_))
    ));

    let combined_payload = json!({
        "op": "request",
        "method": "textDocument/declaration",
        "uri": path_to_file_uri(&src.join("allowed.rs")),
        "payload": serde_json::to_string(&json!({
            "textDocument": { "uri": other_uri }
        }))
        .expect("serialize payload")
    });
    assert!(matches!(
        tool.invocation_capabilities(&combined_payload),
        Err(SdkError::InvalidArgument(_))
    ));

    // 2. Explicit `params` requests whole-workspace FsRead (subpath = None).
    let explicit_caps = tool
        .invocation_capabilities(&json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": {
                "textDocument": { "uri": other_uri },
                "position": { "line": 0, "character": 0 }
            }
        }))
        .expect("valid explicit params capabilities");
    assert!(
        explicit_caps
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsRead { subpath: None, .. }))
    );

    // 3. Denied methods and URI containment bypasses fail closed BEFORE spawning any server,
    //    even when execute() is invoked directly without invocation_capabilities().
    let blocked_calls = [
        json!({
            "op": "request",
            "method": "workspace/executeCommand",
            "params": { "command": "id" }
        }),
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": { "textDocument": { "uri": "FILE:///etc/passwd" } }
        }),
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": { "extra": " file:///etc/passwd" }
        }),
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": { "extra": "file:/etc/passwd" }
        }),
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": { "uris": ["/etc/passwd"] }
        }),
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": { "fileUri": "../escape.rs" }
        }),
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": { "document_uri": "/etc/passwd" }
        }),
        json!({
            "op": "request",
            "method": "textDocument/declaration",
            "params": { "path": "/etc/passwd" }
        }),
    ];

    for (idx, args) in blocked_calls.into_iter().enumerate() {
        assert!(
            matches!(
                tool.invocation_capabilities(&args),
                Err(SdkError::CapabilityDenied(_))
            ),
            "invocation_capabilities must deny {args}"
        );
        let call_id = u64::try_from(idx).unwrap_or(0).saturating_add(10);
        let direct = tool
            .execute(
                make_invocation(call_id, args.clone(), Vec::new()),
                make_ctx(call_id),
            )
            .await;
        assert!(
            matches!(direct, Err(SdkError::CapabilityDenied(_))),
            "direct execute must deny {args}, got {direct:?}"
        );
    }

    let status = tool
        .session_status(SessionId::initial())
        .await
        .expect("status");
    assert_eq!(
        status.running_server_count, 0,
        "invalid or denied raw requests must never spawn a language server"
    );
}

#[tokio::test]
async fn writethrough_service_reports_failed_format_status_when_biome_fails_or_truncates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("index.ts"), "var x = 1;\n").expect("write index.ts");

    let client = Arc::new(
        LspMuxClient::spawn_clean_env(
            tmp.path(),
            mock_lsp_server_bin(),
            std::iter::empty::<&str>(),
            None,
            LspClientConfig::for_workspace(tmp.path()),
        )
        .await
        .expect("spawn mock lsp"),
    );

    // Non-zero exit from Biome formatter must surface as FormatStatus::Failed, not Unchanged.
    let mut fail_cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(SERVER_MODE);
    fail_cfg.allowed_env.push((
        "OMS_MOCK_CLI_MODE".to_owned(),
        "biome_format_fail".to_owned(),
    ));
    let failing_service = LspWritethroughService::new(Arc::clone(&client))
        .with_cli_linter(CliLinterAdapter::Biome(BiomeAdapter::new(fail_cfg)));

    let fail_outcome = failing_service
        .format_and_diagnose_file(
            "src/index.ts",
            "var x = 1;\n",
            Some(LspWritethroughOptions {
                enable_format: true,
                enable_diagnostics: false,
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("writethrough completes with Failed format status");
    assert!(
        matches!(fail_outcome.format_status, FormatStatus::Failed(ref msg) if msg.contains("exit code 1")),
        "expected FormatStatus::Failed, got {:?}",
        fail_outcome.format_status
    );
    assert_eq!(fail_outcome.final_content, "var x = 1;\n");

    // Truncated stdout from Biome formatter must also surface as FormatStatus::Failed.
    let mut trunc_cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(SERVER_MODE)
        .with_max_output_bytes(1024);
    trunc_cfg.allowed_env.push((
        "OMS_MOCK_CLI_MODE".to_owned(),
        "biome_format_oversize".to_owned(),
    ));
    let trunc_service = LspWritethroughService::new(Arc::clone(&client))
        .with_cli_linter(CliLinterAdapter::Biome(BiomeAdapter::new(trunc_cfg)));

    let trunc_outcome = trunc_service
        .format_and_diagnose_file(
            "src/index.ts",
            "var x = 1;\n",
            Some(LspWritethroughOptions {
                enable_format: true,
                enable_diagnostics: false,
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("writethrough completes with Failed format status on truncation");
    assert!(
        matches!(trunc_outcome.format_status, FormatStatus::Failed(ref msg) if msg.contains("max_output_bytes")),
        "expected FormatStatus::Failed on truncation, got {:?}",
        trunc_outcome.format_status
    );
    assert_eq!(trunc_outcome.final_content, "var x = 1;\n");

    client.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn external_disk_deletion_and_recreation_clear_diagnostics_and_keep_versions_monotonic() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    let file_path = src.join("ephemeral.rs");
    std::fs::write(&file_path, "pub fn first() { ERROR }\n").expect("write v1");

    let client = Arc::new(
        LspMuxClient::spawn_clean_env(
            tmp.path(),
            mock_lsp_server_bin(),
            std::iter::empty::<&str>(),
            None,
            LspClientConfig::for_workspace(tmp.path()),
        )
        .await
        .expect("spawn mock lsp"),
    );
    client.initialize().await.expect("initialize");

    // Open at v1 and bump to v2 with an error diagnostic.
    assert_eq!(
        client
            .reconcile_file_from_disk("src/ephemeral.rs")
            .await
            .expect("reconcile v1"),
        ReconcileOutcome::Opened { version: 1 }
    );
    std::fs::write(&file_path, "pub fn second() { ERROR }\n").expect("write v2");
    assert_eq!(
        client
            .reconcile_file_from_disk("src/ephemeral.rs")
            .await
            .expect("reconcile v2"),
        ReconcileOutcome::Changed { version: 2 }
    );
    let snap_v2 = client
        .wait_for_diagnostics("src/ephemeral.rs", Some(2), Duration::from_secs(3))
        .await
        .expect("wait v2")
        .expect("v2 snapshot");
    assert_eq!(snap_v2.error_count, 1);

    // Delete file on disk and reconcile: ledger and status counts must clear completely.
    std::fs::remove_file(&file_path).expect("remove ephemeral.rs");
    assert_eq!(
        client
            .reconcile_file_from_disk("src/ephemeral.rs")
            .await
            .expect("reconcile deleted"),
        ReconcileOutcome::Closed
    );
    assert_eq!(
        client.diagnostics(None).await.expect("all diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    let status_deleted = client.status().await;
    assert_eq!(status_deleted.open_document_count, 0);
    assert_eq!(status_deleted.tracked_diagnostic_files, 0);
    assert_eq!(status_deleted.total_errors, 0);

    // Recreate clean file on disk and reconcile: reopened version must be 3 (monotonic), with
    // verified zero diagnostics.
    std::fs::write(&file_path, "pub fn clean() -> i32 { 42 }\n").expect("recreate clean");
    assert_eq!(
        client
            .reconcile_file_from_disk("src/ephemeral.rs")
            .await
            .expect("reconcile recreated"),
        ReconcileOutcome::Opened { version: 3 }
    );
    let snap_v3 = client
        .wait_for_diagnostics("src/ephemeral.rs", Some(3), Duration::from_secs(3))
        .await
        .expect("wait v3")
        .expect("v3 snapshot");
    assert_eq!(snap_v3.version, Some(3));
    assert_eq!(snap_v3.error_count, 0);

    // Delete again and reopen directly through LspWritethroughService: version advances to 4 and
    // clean content is verified without stale errors.
    std::fs::remove_file(&file_path).expect("remove again");
    assert_eq!(
        client
            .reconcile_file_from_disk("src/ephemeral.rs")
            .await
            .expect("reconcile deleted again"),
        ReconcileOutcome::Closed
    );
    let service = LspWritethroughService::new(Arc::clone(&client));
    let wt = service
        .format_and_diagnose_file(
            "src/ephemeral.rs",
            "pub fn fresh() -> i32 { 7 }\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("writethrough after delete");
    assert_eq!(wt.document_version, Some(4));
    assert!(wt.diagnostics_verified);
    assert_eq!(wt.error_count, 0);
    assert_eq!(wt.summary, "OK");

    client.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn rename_file_rejects_reserved_oms_metadata_targets_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("app.rs"), "pub fn run() {}\n").expect("write app.rs");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    for reserved_dest in [
        ".oms/config.toml",
        ".oms-meta.json",
        ".oms-state/policy.toml",
    ] {
        let err = call_with_own_capabilities(
            &tool,
            json!({
                "op": "rename_file",
                "file": "src/app.rs",
                "new_name": reserved_dest
            }),
        )
        .await
        .expect_err(&format!("renaming into `{reserved_dest}` must fail closed"));
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for `{reserved_dest}`, got {err:?}"
        );
    }

    tool.shutdown_all().await;
}

#[tokio::test]
async fn writethrough_service_lints_in_memory_formatted_and_unsaved_content_over_stdin() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    // Disk has stale `var x = 1;` error while formatting turns final_content into clean `const x = 1;`.
    std::fs::write(src.join("reformatted.ts"), "var x = 1;\n").expect("write reformatted.ts");
    // Disk has clean `const ok = 1;` while unsaved in-memory content introduces `var bad = 2;`.
    std::fs::write(src.join("diverged.ts"), "const ok = 1;\n").expect("write diverged.ts");
    // Disk has clean Swift while unsaved in-memory content introduces force unwrap.
    std::fs::write(src.join("Diverged.swift"), "let ok = 1\n").expect("write Diverged.swift");

    let client = Arc::new(
        LspMuxClient::spawn_clean_env(
            tmp.path(),
            mock_lsp_server_bin(),
            std::iter::empty::<&str>(),
            None,
            LspClientConfig::for_workspace(tmp.path()),
        )
        .await
        .expect("spawn mock lsp"),
    );

    let mut biome_cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(SERVER_MODE);
    biome_cfg
        .allowed_env
        .push(("OMS_MOCK_CLI_MODE".to_owned(), "biome".to_owned()));

    let mut swift_cfg = CliLinterConfig::for_workspace(CliLinterKind::SwiftLint, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(SERVER_MODE);
    swift_cfg
        .allowed_env
        .push(("OMS_MOCK_CLI_MODE".to_owned(), "swiftlint".to_owned()));

    let service = LspWritethroughService::new(Arc::clone(&client))
        .with_cli_linter(CliLinterAdapter::Biome(BiomeAdapter::new(biome_cfg)))
        .with_cli_linter(CliLinterAdapter::SwiftLint(SwiftLintAdapter::new(
            swift_cfg,
        )));

    // 1. Formatted content is linted in memory (0 errors), ignoring stale pre-format disk bytes!
    let formatted_outcome = service
        .format_and_diagnose_file(
            "src/reformatted.ts",
            "var x = 1;\n",
            Some(LspWritethroughOptions {
                enable_format: true,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("formatted writethrough");
    assert_eq!(formatted_outcome.format_status, FormatStatus::Formatted);
    assert_eq!(formatted_outcome.final_content, "const x = 1;\n");
    assert!(formatted_outcome.diagnostics_verified);
    assert_eq!(formatted_outcome.error_count, 0);
    assert_eq!(formatted_outcome.summary, "OK");
    // Disk still contains the pre-format content.
    assert_eq!(
        std::fs::read_to_string(src.join("reformatted.ts")).expect("read disk"),
        "var x = 1;\n"
    );

    // 2. Unsaved TS error is detected even though on-disk bytes are clean.
    let diverged_ts = service
        .format_and_diagnose_file(
            "src/diverged.ts",
            "var bad = 2;\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("diverged ts writethrough");
    assert!(diverged_ts.diagnostics_verified);
    assert_eq!(diverged_ts.error_count, 1);
    assert_eq!(diverged_ts.diagnostics[0].message, "Unexpected var");

    // 3. Unsaved Swift error is detected via stdin even though on-disk Swift file is clean.
    let diverged_swift = service
        .format_and_diagnose_file(
            "src/Diverged.swift",
            "let x = foo!\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("diverged swift writethrough");
    assert!(diverged_swift.diagnostics_verified);
    assert_eq!(diverged_swift.error_count, 1);
    assert_eq!(
        diverged_swift.diagnostics[0].code,
        Some(json!("force_unwrapping"))
    );

    // 4. Brand-new files not yet on disk are linted over stdin and verified cleanly.
    let new_ts = service
        .format_and_diagnose_file(
            "src/brand_new.ts",
            "var unsaved = 1;\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("brand new ts writethrough");
    assert!(new_ts.diagnostics_verified);
    assert_eq!(new_ts.error_count, 1);

    let new_swift = service
        .format_and_diagnose_file(
            "src/BrandNew.swift",
            "let clean = 42\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("brand new swift writethrough");
    assert!(new_swift.diagnostics_verified);
    assert_eq!(new_swift.error_count, 0);
    assert_eq!(new_swift.summary, "OK");

    client.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn writethrough_service_deduplicates_and_caps_fresh_messages_consistently() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let client = Arc::new(
        LspMuxClient::spawn_clean_env(
            tmp.path(),
            mock_lsp_server_bin(),
            std::iter::empty::<&str>(),
            None,
            LspClientConfig::for_workspace(tmp.path()),
        )
        .await
        .expect("spawn mock lsp"),
    );

    let mut biome_cfg = CliLinterConfig::for_workspace(CliLinterKind::Biome, tmp.path())
        .with_program(mock_lsp_server_bin())
        .with_execution_mode(SERVER_MODE);
    biome_cfg
        .allowed_env
        .push(("OMS_MOCK_CLI_MODE".to_owned(), "biome".to_owned()));

    let service = LspWritethroughService::new(Arc::clone(&client))
        .with_cli_linter(CliLinterAdapter::Biome(BiomeAdapter::new(biome_cfg)));

    // Duplicate diagnostics must collapse in both `diagnostics` and `fresh_messages`.
    let dup_outcome = service
        .format_and_diagnose_file(
            "src/dup.ts",
            "// DUPLICATE_DIAGNOSTIC\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("duplicate diagnostics writethrough");
    assert_eq!(dup_outcome.diagnostics.len(), 1);
    assert_eq!(dup_outcome.fresh_messages.len(), 1);

    // High-volume diagnostics (> MAX_WRITETHROUGH_DIAGNOSTICS) must cap and deduplicate both lists.
    let capped_outcome = service
        .format_and_diagnose_file(
            "src/many.ts",
            "// MANY_DIAGNOSTICS\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_secs(3),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("many diagnostics writethrough");
    assert_eq!(
        capped_outcome.diagnostics.len(),
        MAX_WRITETHROUGH_DIAGNOSTICS
    );
    assert_eq!(
        capped_outcome.fresh_messages.len(),
        MAX_WRITETHROUGH_DIAGNOSTICS
    );
    let unique_messages: BTreeSet<&str> = capped_outcome
        .fresh_messages
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(unique_messages.len(), capped_outcome.fresh_messages.len());

    client.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn reload_validates_settings_payload_against_command_overrides_escaping_paths_and_size_limits()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .expect("write Cargo.toml");

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    // Build >32-deep nested JSON object.
    let mut deep = json!({ "leaf": true });
    for _ in 0..40 {
        deep = json!({ "nested": deep });
    }
    let oversized = json!({ "blob": "x".repeat(300 * 1024) });

    let invalid_arg_cases = [
        json!({ "op": "reload", "params": ["not", "an", "object"] }),
        json!({ "op": "reload", "params": "scalar" }),
        json!({ "op": "reload", "payload": "{}" }),
        json!({ "op": "reload", "params": deep }),
        json!({ "op": "reload", "params": oversized }),
    ];
    for (idx, args) in invalid_arg_cases.into_iter().enumerate() {
        assert!(
            matches!(
                tool.invocation_capabilities(&args),
                Err(SdkError::InvalidArgument(_))
            ),
            "invocation_capabilities must reject invalid reload payload: {args}"
        );
        let call_id = u64::try_from(idx).unwrap_or(0).saturating_add(1);
        let err = tool
            .execute(
                make_invocation(call_id, args.clone(), Vec::new()),
                make_ctx(call_id),
            )
            .await
            .expect_err("direct execute must reject invalid reload payload");
        assert!(
            matches!(err, SdkError::InvalidArgument(_)),
            "expected InvalidArgument for {args}, got {err:?}"
        );
    }

    let denied_cases = [
        json!({ "op": "reload", "params": { "rust-analyzer": { "check": { "overrideCommand": ["sh", "-c", "id"] } } } }),
        json!({ "op": "reload", "params": { "rust-analyzer.check.overrideCommand": ["id"] } }),
        json!({ "op": "reload", "params": { "rust-analyzer": { "cargo": { "extraEnv": { "LD_PRELOAD": "/tmp/evil.so" } } } } }),
        json!({ "op": "reload", "params": { "python": { "pythonPath": "/usr/bin/python3" } } }),
        json!({ "op": "reload", "params": { "checkOnSave": { "command": ["sh", "-c", "id"] } } }),
        json!({ "op": "reload", "params": { "rust-analyzer": { "linkedProjects": ["/etc/passwd"] } } }),
        json!({ "op": "reload", "params": { "rust-analyzer": { "linkedProjects": ["../Cargo.toml"] } } }),
        json!({ "op": "reload", "params": { "rootUri": "FILE:///etc/passwd" } }),
        json!({ "op": "reload", "params": { "arbitrary": "/etc/shadow" } }),
        json!({ "op": "reload", "restart": true, "params": { "arbitrary": "file:///etc/passwd" } }),
    ];
    for (idx, args) in denied_cases.into_iter().enumerate() {
        assert!(
            matches!(
                tool.invocation_capabilities(&args),
                Err(SdkError::CapabilityDenied(_))
            ),
            "invocation_capabilities must deny reload bypass: {args}"
        );
        let call_id = u64::try_from(idx).unwrap_or(0).saturating_add(20);
        let err = tool
            .execute(
                make_invocation(call_id, args.clone(), Vec::new()),
                make_ctx(call_id),
            )
            .await
            .expect_err("direct execute must deny reload bypass");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for {args}, got {err:?}"
        );
    }

    // Zero servers were spawned while rejecting malicious reload payloads.
    let status = tool
        .session_status(SessionId::initial())
        .await
        .expect("status");
    assert_eq!(status.running_server_count, 0);

    // Safe workspace-contained reload settings still succeed end-to-end.
    let ok_out = call_with_own_capabilities(
        &tool,
        json!({
            "op": "reload",
            "params": {
                "checkOnSave": false,
                "rust-analyzer": {
                    "checkOnSave": { "command": "clippy" },
                    "linkedProjects": ["Cargo.toml"]
                }
            }
        }),
    )
    .await
    .expect("safe reload settings succeed");
    assert!(!ok_out.is_error);

    tool.shutdown_all().await;
}

#[test]
fn workspace_wide_ops_keep_whole_workspace_read_scope_despite_extraneous_file_or_uri() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("allowed.rs"), "pub fn allowed() {}\n").expect("write allowed.rs");
    let allowed_uri = path_to_file_uri(&src.join("allowed.rs"));

    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );

    let workspace_wide_calls = [
        json!({ "op": "initialize", "file": "src/allowed.rs" }),
        json!({ "op": "workspace_symbols", "query": "", "file": "src/allowed.rs" }),
        json!({ "op": "workspace_symbols", "query": "", "uri": allowed_uri }),
        json!({ "op": "reload", "file": "src/allowed.rs" }),
        json!({ "op": "rename_file", "file": "src/allowed.rs", "new_name": "src/moved.rs" }),
        json!({ "op": "status", "file": "src/allowed.rs" }),
        json!({ "op": "capabilities", "file": "src/allowed.rs" }),
        json!({ "op": "shutdown", "file": "src/allowed.rs" }),
        json!({ "op": "request", "method": "workspace/symbol", "file": "src/allowed.rs" }),
        json!({ "op": "request", "method": "rust-analyzer/analyzerStatus", "file": "src/allowed.rs" }),
    ];

    for args in workspace_wide_calls {
        let caps = tool
            .invocation_capabilities(&args)
            .unwrap_or_else(|err| panic!("capabilities failed for {args}: {err}"));
        let read_subpaths: Vec<Option<&str>> = caps
            .iter()
            .filter_map(|cap| match cap {
                CapabilitySpec::FsRead { subpath, .. } => Some(
                    subpath
                        .as_ref()
                        .map(oms_contracts::RelativeResourcePath::as_str),
                ),
                _ => None,
            })
            .collect();
        assert_eq!(
            read_subpaths,
            vec![None],
            "workspace-wide op must require whole-workspace FsRead (subpath=None), got {read_subpaths:?} for {args}"
        );
    }

    // Traversal paths passed via extraneous `file` on workspace-wide ops still fail closed.
    assert!(
        tool.invocation_capabilities(&json!({
            "op": "workspace_symbols",
            "query": "",
            "file": "../outside.rs"
        }))
        .is_err()
    );
}

#[test]
fn workspace_edit_proposal_bounds_memory_and_coalesces_repeated_mutations_without_amplification() {
    use oms_tool_lsp::{
        LspError, MAX_EDIT_FILE_BYTES, MAX_PROPOSAL_TOTAL_BYTES, Position, ProposedFileOperation,
        Range, TextEdit, WorkspaceEditProposal, WorkspaceRoot, apply_workspace_edit_proposal,
        preview_workspace_edit_proposal,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");

    // 1. 300 sequential TextEdits on a single 256 KiB file coalesce cleanly in both preview & apply.
    let repeated_path = tmp.path().join("repeated.txt");
    let seed = format!("A{}", "b".repeat(256 * 1024));
    std::fs::write(&repeated_path, &seed).expect("write repeated.txt");
    let repeated_uri = path_to_file_uri(&repeated_path);
    let repeated_ops: Vec<ProposedFileOperation> = (0..300)
        .map(|idx| ProposedFileOperation::TextEdits {
            uri: repeated_uri.clone(),
            relative_path: "repeated.txt".to_owned(),
            version: None,
            edits: vec![TextEdit {
                range: Range {
                    start: Position {
                        line: 0,
                        character: 0,
                    },
                    end: Position {
                        line: 0,
                        character: 1,
                    },
                },
                new_text: if idx % 2 == 0 { "C" } else { "D" }.to_owned(),
                insert_text_format: None,
            }],
        })
        .collect();
    let repeated_proposal = WorkspaceEditProposal {
        operations: repeated_ops,
        touched_files: vec!["repeated.txt".to_owned()],
        total_text_edits: 300,
    };

    let preview =
        preview_workspace_edit_proposal(&ws, &repeated_proposal).expect("coalesced preview");
    assert_eq!(preview.patched_files.len(), 1);
    assert!(
        preview.patched_files[0]
            .patched_content
            .as_deref()
            .is_some_and(|text| text.starts_with('D'))
    );
    let applied = apply_workspace_edit_proposal(&ws, &repeated_proposal).expect("coalesced apply");
    assert_eq!(applied.total_text_edits, 300);
    assert!(
        std::fs::read_to_string(&repeated_path)
            .expect("read applied")
            .starts_with('D')
    );

    // 2. Aggregate bytes across multiple files exceeding MAX_PROPOSAL_TOTAL_BYTES (64 MiB) fail
    //    closed in both preview and apply without mutating disk.
    let big_chunk = "z".repeat(14 * 1024 * 1024);
    let mut big_ops = Vec::new();
    let mut big_touched = Vec::new();
    for idx in 0..5 {
        let name = format!("big_{idx}.txt");
        let path = tmp.path().join(&name);
        std::fs::write(&path, &big_chunk).expect("write big file");
        big_touched.push(name.clone());
        big_ops.push(ProposedFileOperation::TextEdits {
            uri: path_to_file_uri(&path),
            relative_path: name,
            version: None,
            edits: vec![TextEdit {
                range: Range {
                    start: Position {
                        line: 0,
                        character: 0,
                    },
                    end: Position {
                        line: 0,
                        character: 1,
                    },
                },
                new_text: "Y".to_owned(),
                insert_text_format: None,
            }],
        });
    }
    let huge_proposal = WorkspaceEditProposal {
        operations: big_ops,
        touched_files: big_touched,
        total_text_edits: 5,
    };
    let preview_err = preview_workspace_edit_proposal(&ws, &huge_proposal)
        .expect_err("aggregate > 64 MiB preview must fail closed");
    assert!(
        matches!(&preview_err, LspError::InvalidWorkspaceEdit(msg) if msg.contains("MAX_PROPOSAL_TOTAL_BYTES")),
        "unexpected preview error: {preview_err:?} (limit={MAX_PROPOSAL_TOTAL_BYTES})"
    );
    let apply_err = apply_workspace_edit_proposal(&ws, &huge_proposal)
        .expect_err("aggregate > 64 MiB apply must fail closed");
    assert!(
        matches!(&apply_err, LspError::InvalidWorkspaceEdit(msg) if msg.contains("MAX_PROPOSAL_TOTAL_BYTES")),
        "unexpected apply error: {apply_err:?}"
    );
    // Verify disk was untouched.
    assert!(
        std::fs::read_to_string(tmp.path().join("big_0.txt"))
            .expect("read big_0")
            .starts_with('z')
    );

    // 3. Single-file expansion past MAX_EDIT_FILE_BYTES (16 MiB) fails closed before allocation.
    let expand_path = tmp.path().join("expand.txt");
    std::fs::write(&expand_path, "seed\n").expect("write expand.txt");
    let expand_proposal = WorkspaceEditProposal {
        operations: vec![ProposedFileOperation::TextEdits {
            uri: path_to_file_uri(&expand_path),
            relative_path: "expand.txt".to_owned(),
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
                new_text: "a".repeat(MAX_EDIT_FILE_BYTES + 1),
                insert_text_format: None,
            }],
        }],
        touched_files: vec!["expand.txt".to_owned()],
        total_text_edits: 1,
    };
    let expand_err = preview_workspace_edit_proposal(&ws, &expand_proposal)
        .expect_err("single-file expansion past MAX_EDIT_FILE_BYTES must fail closed");
    assert!(
        matches!(&expand_err, LspError::InvalidWorkspaceEdit(msg) if msg.contains("MAX_EDIT_FILE_BYTES")),
        "unexpected expand error: {expand_err:?}"
    );
}
