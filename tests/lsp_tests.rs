//! Integration & security tests for `oms-tool-lsp`
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3).

#![forbid(unsafe_code)]
#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use oms_confinement::{
    ConfinementPolicy, probe_confinement_support, process_is_running, spawn_confined,
};
use oms_contracts::{
    AuthorizationDomain, BranchId, CapabilitySpec, ConnectionEpoch, ContentBlock, ContractSlot,
    FsConstraints, HOST_FILESYSTEM_HANDLE, LogicalCallId, ModuleId, ModuleManifest,
    ModuleTransport, MountMode, NetworkProtocol, PublisherId, RedirectPolicy, RelativeResourcePath,
    ResourceHandleId, SchedulingClass, SessionId, SpeculationClass, ToolInvocation, TrustClass,
    TurnId, wide_authority_notice,
};
use oms_kernel::{AuthorityLayers, CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, RpcToolClient, SdkError, Tool,
    ToolExecutionContext, default_handshake_info,
};
use oms_tool_lsp::{
    DEFAULT_MAX_FRAME_BYTES, DocumentSymbolsResult, LSP_TOOL_ID, LanguageServer, LspClientConfig,
    LspError, LspExecutionMode, LspMuxClient, LspServerPrincipal, LspTool, LspToolConfig,
    MODULE_ID, Position, ProposedFileOperation, Range, admit_lsp_capabilities,
    module_manifest_toml, path_to_file_uri,
};
use oms_wire::{WireDeadlines, WireLimits};

fn mock_lsp_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_lsp_server"))
}

fn lsp_rpc_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-lsp"))
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in lsp test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn make_invocation(
    call_id: u64,
    args: serde_json::Value,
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

fn full_parent_lsp_caps(scope: ResourceScope) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    flags.fs_write = true;
    flags.process_spawn = true;
    flags.delegate = true;
    CapabilitySet {
        flags,
        resource_scope: scope,
        secret_scope: ResourceScope::Empty,
    }
}

fn full_unconfined_lsp_grants() -> Vec<CapabilitySpec> {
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

async fn wait_until_pid_gone(pid: u32) -> bool {
    for _ in 0..80 {
        if !process_is_running(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    !process_is_running(pid)
}

/// The sandbox of Windows cannot give a server access to the workspace.
const SERVER_MODE: LspExecutionMode = if cfg!(windows) {
    LspExecutionMode::CleanEnvProcess
} else {
    LspExecutionMode::OsConfined
};

/// Starts the mock server for `workspace` in [`SERVER_MODE`].
async fn spawn_mock_server(workspace: &Path, principal: &Arc<LspServerPrincipal>) -> LspMuxClient {
    let config = LspClientConfig::for_workspace(workspace);
    let no_args = std::iter::empty::<&str>();
    match SERVER_MODE {
        LspExecutionMode::CleanEnvProcess => {
            LspMuxClient::spawn_clean_env(
                workspace,
                mock_lsp_server_bin(),
                no_args,
                Some(Arc::clone(principal)),
                config,
            )
            .await
        }
        LspExecutionMode::OsConfined => {
            let policy =
                ConfinementPolicy::new(mock_lsp_server_bin(), principal.auth_domain.as_str())
                    .with_read_only_path(workspace)
                    .with_working_dir(workspace)
                    .with_allowed_env(config.allowed_env.clone())
                    .with_allow_network(false)
                    .with_allow_subprocess(false);
            LspMuxClient::spawn_confined(workspace, Arc::clone(principal), policy, no_args, config)
                .await
        }
    }
    .expect("spawn mock LSP server")
}

// ============================================================================
// TEST 1: Live Confined Stdio Round-Trip Across All 12 LSP 3.17 Operations
// ============================================================================

#[tokio::test]
async fn test_1_live_stdio_lsp_mux_roundtrip_all_operations() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).expect("mkdir src");
    let lib_rs = src_dir.join("lib.rs");
    let initial_source = "pub fn compute_answer() -> i32 {\n    // TODO: refine\n    ERROR\n    compute_answer()\n}\n";
    std::fs::write(&lib_rs, initial_source).expect("write lib.rs");

    let session_id = SessionId::new(1);
    let scope = ResourceScope::Single(101);
    let auth_domain = AuthorizationDomain::new("lsp-test-1").unwrap();
    let principal = Arc::new(
        LspServerPrincipal::attenuate_for_workspace(
            "mock-rust-analyzer",
            session_id,
            auth_domain.clone(),
            full_parent_lsp_caps(scope),
            scope,
        )
        .expect("attenuate LSP principal"),
    );
    // Verify write authority was stripped from the child LSP server!
    assert!(!principal.granted_caps.flags.fs_write);
    assert!(principal.granted_caps.flags.fs_read);
    assert!(principal.granted_caps.flags.process_spawn);

    let client = spawn_mock_server(tmp.path(), &principal).await;

    // 1. initialize
    let init = client.initialize().await.expect("initialize");
    assert_eq!(init.server_name.as_deref(), Some("oms-mock-lsp-server"));

    // 2. did_open (version 1) -> publishDiagnostics captured in DiagnosticsLedger
    let opened = client
        .did_open("src/lib.rs", Some("rust"), initial_source.to_owned())
        .await
        .expect("did_open");
    assert_eq!(opened.version, 1);
    assert_eq!(opened.relative_path, "src/lib.rs");
    assert_eq!(
        client.document_version("src/lib.rs").await.unwrap(),
        Some(1)
    );

    let snap_v1 = client
        .wait_for_diagnostics("src/lib.rs", Some(1), Duration::from_secs(3))
        .await
        .expect("wait_for_diagnostics v1")
        .expect("diagnostics present");
    assert_eq!(snap_v1.version, Some(1));
    assert_eq!(snap_v1.error_count, 1);
    assert_eq!(snap_v1.warning_count, 1);
    assert_eq!(snap_v1.fresh_messages.len(), 2);

    // 3. did_change (writethrough version 1 -> 2, fixing ERROR while keeping TODO)
    let updated_source =
        "pub fn compute_answer() -> i32 {\n    // TODO: refine\n    42\n    compute_answer()\n}\n";
    let changed = client
        .did_change("src/lib.rs", updated_source.to_owned(), None)
        .await
        .expect("did_change");
    assert_eq!(changed.version, 2);
    assert_eq!(
        client.document_version("src/lib.rs").await.unwrap(),
        Some(2)
    );

    // Non-monotonic explicit version must be rejected!
    let bad_ver = client
        .did_change("src/lib.rs", updated_source.to_owned(), Some(2))
        .await
        .expect_err("duplicate version must fail");
    assert!(matches!(bad_ver, LspError::InvalidArgument(_)));

    // 4. diagnostics query reflects live v2 ledger state (0 errors, 1 warning, 0 fresh since TODO was already seen!)
    let snap_v2 = client
        .wait_for_diagnostics("src/lib.rs", Some(2), Duration::from_secs(3))
        .await
        .expect("wait_for_diagnostics v2")
        .expect("v2 diagnostics");
    assert_eq!(snap_v2.error_count, 0);
    assert_eq!(snap_v2.warning_count, 1);
    assert!(
        snap_v2.fresh_messages.is_empty(),
        "already-seen TODO diagnostic must be deduplicated in fresh_messages"
    );
    let queried_diags = client.diagnostics(Some("src/lib.rs")).await.unwrap();
    assert_eq!(queried_diags.len(), 1);
    assert_eq!(queried_diags[0].version, Some(2));

    // 5. hover
    let hover = client
        .hover(
            "src/lib.rs",
            Position {
                line: 0,
                character: 7,
            },
        )
        .await
        .expect("hover")
        .expect("hover payload");
    assert!(hover.markdown.contains("compute_answer"));
    assert!(hover.markdown.contains("doc v2"));

    // 6. definition
    let defs = client
        .definition(
            "src/lib.rs",
            Position {
                line: 3,
                character: 4,
            },
        )
        .await
        .expect("definition");
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].uri, opened.uri);

    // 7. references
    let refs = client
        .references(
            "src/lib.rs",
            Position {
                line: 0,
                character: 7,
            },
            true,
        )
        .await
        .expect("references");
    assert_eq!(refs.len(), 2);

    // 8. document_symbols
    let doc_syms = client
        .document_symbols("src/lib.rs")
        .await
        .expect("document_symbols");
    match doc_syms {
        DocumentSymbolsResult::Hierarchical(items) => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].name, "compute_answer");
            assert_eq!(items[0].children.len(), 1);
            assert_eq!(items[0].children[0].name, "answer");
        }
        other @ DocumentSymbolsResult::Flat(_) => {
            panic!("expected hierarchical document symbols, got {other:?}")
        }
    }

    // 9. workspace_symbols
    let ws_syms = client
        .workspace_symbols("compute")
        .await
        .expect("workspace_symbols");
    assert_eq!(ws_syms.len(), 1);
    assert_eq!(ws_syms[0].name, "compute_answer");

    // 10. code_action -> returns immutable WorkspaceEditProposal
    let actions = client
        .code_action(
            "src/lib.rs",
            Range {
                start: Position {
                    line: 1,
                    character: 0,
                },
                end: Position {
                    line: 1,
                    character: 18,
                },
            },
            Some(vec!["quickfix".to_owned()]),
        )
        .await
        .expect("code_action");
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].title, "Resolve TODO comment");
    let action_edit = actions[0].edit_proposal.as_ref().expect("edit_proposal");
    assert_eq!(action_edit.touched_files, vec!["src/lib.rs".to_owned()]);
    assert_eq!(action_edit.total_text_edits, 1);

    // 11. rename -> returns immutable WorkspaceEditProposal AND does NOT write disk!
    let rename_proposal = client
        .rename(
            "src/lib.rs",
            Position {
                line: 0,
                character: 7,
            },
            "calculate_answer",
        )
        .await
        .expect("rename");
    assert_eq!(rename_proposal.touched_files, vec!["src/lib.rs".to_owned()]);
    assert_eq!(rename_proposal.total_text_edits, 1);
    match &rename_proposal.operations[0] {
        ProposedFileOperation::TextEdits {
            relative_path,
            edits,
            ..
        } => {
            assert_eq!(relative_path, "src/lib.rs");
            assert_eq!(edits[0].new_text, "calculate_answer");
        }
        other => panic!("expected TextEdits operation, got {other:?}"),
    }
    // Verify disk file was NOT modified by rename!
    let on_disk = std::fs::read_to_string(&lib_rs).expect("read lib.rs");
    assert_eq!(
        on_disk, initial_source,
        "LSP rename must return an immutable proposal and NEVER mutate disk directly"
    );

    // 12. shutdown
    let pid = client.pid().expect("pid");
    client.shutdown().await.expect("shutdown");
    assert!(
        wait_until_pid_gone(pid).await,
        "LSP server process {pid} must exit after shutdown"
    );
}

// ============================================================================
// TEST 2: Pull Diagnostics (`textDocument/diagnostic`) Populates DiagnosticsLedger
// ============================================================================

#[tokio::test]
async fn test_2_pull_diagnostics_merges_into_diagnostics_ledger() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let client = LspMuxClient::spawn_clean_env(
        tmp.path(),
        mock_lsp_server_bin(),
        ["--pull-diagnostics"],
        None,
        LspClientConfig::for_workspace(tmp.path()),
    )
    .await
    .expect("spawn mock LSP with pull diagnostics");

    let init = client.initialize().await.expect("initialize");
    assert!(init.supports_pull_diagnostics);

    client
        .did_open("main.rs", Some("rust"), "fn main() { ERROR }\n".to_owned())
        .await
        .expect("did_open");

    let pulled = client
        .diagnostics(Some("main.rs"))
        .await
        .expect("pull diagnostics");
    assert_eq!(pulled.len(), 1);
    assert_eq!(pulled[0].error_count, 1);
    assert_eq!(pulled[0].relative_path, "main.rs");

    client.shutdown().await.expect("shutdown");
}

// ============================================================================
// TEST 3: Malicious LSP Server Returning Escaped WorkspaceEdit Rejected Fail-Closed
// ============================================================================

#[tokio::test]
async fn test_3_malicious_lsp_server_workspace_edit_escapes_rejected_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let client = LspMuxClient::spawn_clean_env(
        tmp.path(),
        mock_lsp_server_bin(),
        std::iter::empty::<&str>(),
        None,
        LspClientConfig::for_workspace(tmp.path()),
    )
    .await
    .expect("spawn mock LSP");

    client.initialize().await.expect("initialize");
    client
        .did_open(
            "src/app.rs",
            Some("rust"),
            "pub fn target() {}\n".to_owned(),
        )
        .await
        .expect("did_open");

    let pos = Position {
        line: 0,
        character: 7,
    };

    // 1. Server returns `file:///etc/passwd`
    let err_passwd = client
        .rename("src/app.rs", pos, "__malicious_etc_passwd__")
        .await
        .expect_err("WorkspaceEdit targeting file:///etc/passwd MUST fail closed");
    assert!(
        matches!(err_passwd, LspError::OutsideWorkspace { .. }),
        "expected OutsideWorkspace, got {err_passwd:?}"
    );

    // 2. Server returns relative `../escape.rs`
    let err_rel = client
        .rename("src/app.rs", pos, "__malicious_rel_escape__")
        .await
        .expect_err("WorkspaceEdit targeting ../escape.rs MUST fail closed");
    assert!(matches!(err_rel, LspError::OutsideWorkspace { .. }));

    // 3. Server returns `file://<workspace>/../escape.rs`
    let err_uri_parent = client
        .rename("src/app.rs", pos, "__malicious_uri_parent_escape__")
        .await
        .expect_err("WorkspaceEdit targeting file://<ws>/../escape.rs MUST fail closed");
    assert!(matches!(err_uri_parent, LspError::OutsideWorkspace { .. }));

    // 4. Server returns percent-encoded `file://<workspace>/%2e%2e/escape.rs`
    let err_encoded = client
        .rename("src/app.rs", pos, "__malicious_encoded_escape__")
        .await
        .expect_err("WorkspaceEdit targeting %2e%2e traversal MUST fail closed");
    assert!(matches!(err_encoded, LspError::OutsideWorkspace { .. }));

    // 5. Server returns `file:///home/oms/.bashrc`
    let err_bashrc = client
        .rename("src/app.rs", pos, "__malicious_bashrc__")
        .await
        .expect_err("WorkspaceEdit targeting ~/.bashrc MUST fail closed");
    assert!(matches!(err_bashrc, LspError::OutsideWorkspace { .. }));

    // 6. Server returns `<workspace>/.git/config`
    let err_git = client
        .rename("src/app.rs", pos, "__malicious_git_config__")
        .await
        .expect_err("WorkspaceEdit targeting .git/config MUST fail closed");
    assert!(
        matches!(err_git, LspError::ProtectedWorkspacePath { .. }),
        "expected ProtectedWorkspacePath for .git/config, got {err_git:?}"
    );

    // 7. Malicious `code_action` targeting `.git/config` is ALSO rejected fail-closed!
    client
        .did_change(
            "src/app.rs",
            "// MALICIOUS_GIT_ACTION\npub fn target() {}\n".to_owned(),
            None,
        )
        .await
        .expect("did_change");
    let err_action_git = client
        .code_action(
            "src/app.rs",
            Range {
                start: Position {
                    line: 0,
                    character: 0,
                },
                end: Position {
                    line: 0,
                    character: 10,
                },
            },
            None,
        )
        .await
        .expect_err("code_action targeting .git/config MUST fail closed");
    assert!(matches!(
        err_action_git,
        LspError::ProtectedWorkspacePath { .. }
    ));

    client.shutdown().await.expect("shutdown");
}

// ============================================================================
// TEST 4: Outside-Workspace & Symlink-Escaping `did_open` Rejected Pre-Dispatch
// ============================================================================

#[tokio::test]
async fn test_4_outside_workspace_did_open_and_traversal_rejected_before_reaching_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)] // Making a link needs a privilege on Windows.
    std::os::unix::fs::symlink(std::env::temp_dir(), tmp.path().join("escape_link"))
        .expect("create a link that leaves the workspace");

    let client = LspMuxClient::spawn_clean_env(
        tmp.path(),
        mock_lsp_server_bin(),
        std::iter::empty::<&str>(),
        None,
        LspClientConfig::for_workspace(tmp.path()),
    )
    .await
    .expect("spawn mock LSP");
    client.initialize().await.expect("initialize");

    let bad_targets = [
        "file:///etc/passwd",
        "/etc/passwd",
        "../outside.rs",
        "src/../../outside.rs",
        "~/.bashrc",
        "http://example.com/evil.rs",
        #[cfg(unix)]
        "escape_link/a.rs",
        #[cfg(windows)]
        "C:/Windows/win.ini",
    ];

    for bad in bad_targets {
        let err = client
            .did_open(bad, Some("rust"), "fn x() {}".to_owned())
            .await
            .expect_err(&format!(
                "target `{bad}` MUST be rejected before reaching LSP"
            ));
        assert!(
            matches!(err, LspError::OutsideWorkspace { .. }),
            "expected OutsideWorkspace for `{bad}`, got {err:?}"
        );
    }

    // DiagnosticsLedger must be completely empty because zero documents reached the server!
    let all_diags = client.diagnostics(None).await.expect("diagnostics");
    assert_eq!(all_diags, [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]);

    client.shutdown().await.expect("shutdown");
}

// ============================================================================
// TEST 5: Transitive `oms-kernel` Capability Attenuation & Revocation `kill_tree`
// ============================================================================

#[tokio::test]
async fn test_5_transitive_oms_kernel_capability_attenuation_and_revocation_kills_tree() {
    let session_id = SessionId::new(55);
    let scope = ResourceScope::Single(777);
    let auth_domain = AuthorizationDomain::new("lsp-cap-test-5").unwrap();

    // Case A: Parent lacks `process_spawn` -> fails closed before spawn!
    let mut parent_no_spawn = full_parent_lsp_caps(scope);
    parent_no_spawn.flags.process_spawn = false;
    let err_no_spawn = LspServerPrincipal::attenuate_for_workspace(
        "no-spawn-lsp",
        session_id,
        auth_domain.clone(),
        parent_no_spawn,
        scope,
    )
    .expect_err("ungranted ProcessSpawn must be rejected by oms-kernel delegate_capabilities");
    assert!(matches!(
        err_no_spawn,
        LspError::AuthorityAmplification { .. }
    ));

    // Case B: Parent lacks `fs_read` -> fails closed before spawn!
    let mut parent_no_read = full_parent_lsp_caps(scope);
    parent_no_read.flags.fs_read = false;
    let err_no_read = LspServerPrincipal::attenuate_for_workspace(
        "no-read-lsp",
        session_id,
        auth_domain.clone(),
        parent_no_read,
        scope,
    )
    .expect_err("ungranted FsRead must be rejected by oms-kernel delegate_capabilities");
    assert!(matches!(
        err_no_read,
        LspError::AuthorityAmplification { .. }
    ));

    // Case C: Parent lacks `delegate` -> fails closed with DelegationDenied!
    let mut parent_no_delegate = full_parent_lsp_caps(scope);
    parent_no_delegate.flags.delegate = false;
    let err_no_del = LspServerPrincipal::attenuate_for_workspace(
        "no-del-lsp",
        session_id,
        auth_domain.clone(),
        parent_no_delegate,
        scope,
    )
    .expect_err("missing Delegate permission must fail closed");
    assert!(matches!(err_no_del, LspError::DelegationDenied { .. }));

    // Case D: `admit_lsp_capabilities` over 6-layer `AuthorityLayers` rejects ungranted ProcessSpawn!
    let layers_missing_spawn = AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session: parent_no_spawn,
        parent: CapabilitySet::unbounded(),
        invocation: CapabilitySet::unbounded(),
    };
    let err_layers = admit_lsp_capabilities(&layers_missing_spawn, scope)
        .expect_err("AuthorityLayers lacking ProcessSpawn must fail closed");
    assert!(matches!(err_layers, LspError::CapabilityDenied { .. }));

    // Case E: `LspTool` rejects invocation carrying only `FsRead` (missing `ProcessSpawn`)!
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );
    let only_read_grant = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    }];
    let sdk_err = tool
        .execute(
            make_invocation(
                1,
                serde_json::json!({ "op": "initialize" }),
                only_read_grant,
            ),
            make_ctx(1),
        )
        .await
        .expect_err("LspTool invocation without ProcessSpawn must fail closed");
    assert!(matches!(sdk_err, SdkError::CapabilityDenied(_)));

    // Case F: Live confined spawn + parent revocation immediately kills process tree (`kill_tree`)!
    let principal = Arc::new(
        LspServerPrincipal::attenuate_for_workspace(
            "revocable-lsp",
            session_id,
            auth_domain.clone(),
            full_parent_lsp_caps(scope),
            scope,
        )
        .expect("valid attenuation"),
    );
    let client = spawn_mock_server(tmp.path(), &principal).await;
    client.initialize().await.expect("initialize");

    let pid = client.pid().expect("child pid");
    assert!(process_is_running(pid));

    let statuses = principal.revoke_parent().await.expect("revoke_parent");
    assert_eq!(statuses.len(), 1);
    assert!(wait_until_pid_gone(pid).await);

    let post_revoke = client
        .workspace_symbols("x")
        .await
        .expect_err("calls after revoke_parent must fail closed");
    assert!(matches!(post_revoke, LspError::Revoked { .. }));
}

// ============================================================================
// TEST 6: Oversize `Content-Length` Frame Rejected Pre-Allocation Without OOM
// ============================================================================

#[tokio::test]
async fn test_6_oversize_content_length_frame_rejected_without_oom() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = LspClientConfig::for_workspace(tmp.path());
    assert_eq!(cfg.max_frame_bytes, DEFAULT_MAX_FRAME_BYTES);
    cfg.max_frame_bytes = 1024 * 1024; // 1 MiB cap; mock emits 64 MiB Content-Length header!

    let client = LspMuxClient::spawn_clean_env(
        tmp.path(),
        mock_lsp_server_bin(),
        ["--emit-oversize-on-hover"],
        None,
        cfg,
    )
    .await
    .expect("spawn oversize mock LSP");

    client.initialize().await.expect("initialize");
    client
        .did_open("lib.rs", Some("rust"), "pub fn f() {}\n".to_owned())
        .await
        .expect("did_open");

    let err = client
        .hover(
            "lib.rs",
            Position {
                line: 0,
                character: 0,
            },
        )
        .await
        .expect_err("64 MiB Content-Length frame must be rejected pre-allocation");

    assert!(
        matches!(
            err,
            LspError::FrameTooLarge {
                content_length: 67_108_864,
                max_frame_bytes: 1_048_576
            }
        ),
        "expected FrameTooLarge(67108864 > 1048576), got {err:?}"
    );

    client.shutdown().await.expect("shutdown");
}

// ============================================================================
// TEST 7: Manifest Validation & Zero-Capability Confined `oms-store` Handshake
// ============================================================================

#[tokio::test]
async fn test_7_manifest_validation_and_zero_cap_confined_store_handshake() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml())
        .expect("oms-module.toml must parse and validate");
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(manifest.publisher_id, PublisherId::new("oms-dev").unwrap());
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);

    let roundtrip = manifest.to_toml_string().expect("serialize manifest");
    assert_eq!(
        manifest,
        ModuleManifest::from_toml_str(&roundtrip).expect("reparse manifest")
    );

    if cfg!(windows) && std::env::var_os("CI").is_none() && probe_confinement_support().is_err() {
        return; // Wine has no sandbox. The machines that run CI must have one.
    }

    // Spawn `oms-tool-lsp` binary under strict zero-FS OS confinement (exact `oms-store` Step 7 smoke test!)
    let policy = ConfinementPolicy::new(lsp_rpc_server_bin(), "oms-store-smoke:oms/tool-lsp")
        .with_allow_network(false)
        .with_allow_subprocess(false);
    assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
    assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);

    let mut child =
        spawn_confined(&policy, std::iter::empty::<&str>()).expect("spawn confined oms-tool-lsp");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-store-smoke-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::connect(
        child.take_stdout().expect("piped stdout"),
        child.take_stdin().expect("piped stdin"),
        ConnectionEpoch::initial(),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in lsp test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("confined zero-FS Protobuf RPC handshake must succeed");

    assert_eq!(client.peer_info().module_id, MODULE_ID);
    let tools = client.list_tools().await.expect("tool.list must succeed");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, LSP_TOOL_ID);
    assert_eq!(tools[0].scheduling_class, SchedulingClass::Read);
    assert_eq!(tools[0].mount_mode, MountMode::TopLevel);
    assert_eq!(tools[0].speculation_class, SpeculationClass::None);

    client.shutdown();
    drop(client);
    let _ = child.kill_tree().await;
}

// ============================================================================
// TEST 8: Protobuf RPC Stdio Server End-to-End Tool Invocation Round-Trip
// ============================================================================

#[tokio::test]
async fn test_8_protobuf_rpc_stdio_server_full_tool_invocation_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let mut child = tokio::process::Command::new(lsp_rpc_server_bin())
        .arg("--handshake")
        .arg("--connection-epoch=4")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .arg("--server-bin")
        .arg(mock_lsp_server_bin())
        .arg(match SERVER_MODE {
            LspExecutionMode::OsConfined => "--confined",
            LspExecutionMode::CleanEnvProcess => "--unconfined",
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-lsp RPC binary");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-lsp-rpc-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(4),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in lsp test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake");

    assert_eq!(client.peer_info().module_id, MODULE_ID);
    let tools = client.list_tools().await.expect("list_tools");
    let start_grants = tools[0].required_capabilities.clone();

    // 1. did_open over Protobuf RPC
    let open_out = client
        .invoke_tool(make_invocation(
            10,
            serde_json::json!({
                "op": "did_open",
                "file": "src/main.rs",
                "language_id": "rust",
                "text": "pub fn compute_answer() -> i32 {\n    // TODO: check\n    42\n}\n"
            }),
            start_grants,
        ))
        .await
        .expect("RPC did_open");
    assert!(!open_out.is_error);
    assert_eq!(open_out.details_json["version"], 1);

    // 2. diagnostics over Protobuf RPC
    let diag_out = client
        .invoke_tool(make_invocation(
            11,
            serde_json::json!({
                "op": "diagnostics",
                "file": "src/main.rs"
            }),
            Vec::new(),
        ))
        .await
        .expect("RPC diagnostics");
    assert!(!diag_out.is_error);
    assert_eq!(diag_out.details_json["warning_count"], 1);

    // 3. hover over Protobuf RPC
    let hover_out = client
        .invoke_tool(make_invocation(
            12,
            serde_json::json!({
                "op": "hover",
                "file": "src/main.rs",
                "line": 0,
                "character": 7
            }),
            Vec::new(),
        ))
        .await
        .expect("RPC hover");
    assert!(!hover_out.is_error);
    assert!(matches!(
        &hover_out.content_blocks[0],
        ContentBlock::Text { text } if text.contains("compute_answer")
    ));

    // 4. rename over Protobuf RPC returns immutable WorkspaceEditProposal
    let rename_out = client
        .invoke_tool(make_invocation(
            13,
            serde_json::json!({
                "op": "rename",
                "file": "src/main.rs",
                "line": 0,
                "character": 7,
                "new_name": "compute_final"
            }),
            Vec::new(),
        ))
        .await
        .expect("RPC rename");
    assert!(!rename_out.is_error);
    assert_eq!(
        rename_out.details_json["proposal"]["touched_files"][0],
        "src/main.rs"
    );

    // 5. Outside-workspace `did_open` over Protobuf RPC fails closed with CapabilityDenied!
    let escape_err = client
        .invoke_tool(make_invocation(
            14,
            serde_json::json!({
                "op": "did_open",
                "uri": "file:///etc/passwd",
                "text": "x"
            }),
            Vec::new(),
        ))
        .await
        .expect_err("outside workspace URI over RPC must fail closed");
    assert!(matches!(escape_err, SdkError::CapabilityDenied(_)));

    // 6. shutdown over Protobuf RPC
    let shut_out = client
        .invoke_tool(make_invocation(
            15,
            serde_json::json!({ "op": "shutdown" }),
            Vec::new(),
        ))
        .await
        .expect("RPC shutdown");
    assert!(!shut_out.is_error);

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-lsp exits promptly")
        .expect("wait child");
    assert!(status.success());
}

// ============================================================================
// Links, missing grants and symbols outside the workspace
// ============================================================================

#[cfg(unix)] // Making a link needs a privilege on Windows.
#[test]
fn dangling_symlink_lazy_root_and_intra_workspace_git_symlink_blocked() {
    use std::os::unix::fs::symlink;

    use oms_tool_lsp::WorkspaceRoot;

    let tmp = tempfile::tempdir().expect("tempdir");
    let ws_path = tmp.path().join("workspace");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&outside_dir).expect("create outside");

    // 1. Construct WorkspaceRoot BEFORE `ws_path` exists on disk -> canonical_root starts `None`,
    // then lazily re-canonicalizes once `ws_path` is created!
    let ws = WorkspaceRoot::new(&ws_path).expect("WorkspaceRoot::new before dir creation");
    std::fs::create_dir_all(ws_path.join(".git/hooks")).expect("create .git/hooks");

    // Existing symlink escaping outside workspace MUST be caught by lazy re-canonicalization!
    let outside_file = outside_dir.join("secret.txt");
    std::fs::write(&outside_file, "secret").expect("write outside");
    let escape_link = ws_path.join("escape.rs");
    symlink(&outside_file, &escape_link).expect("symlink outside");
    assert!(
        matches!(
            ws.resolve_contained("escape.rs"),
            Err(LspError::OutsideWorkspace { .. })
        ),
        "symlink escape must be caught even when WorkspaceRoot was constructed before dir existed"
    );

    // 2. Dangling symlink pointing outside workspace MUST fail closed (symlink_metadata catches it!)
    let dangling_link = ws_path.join("dangling.rs");
    symlink(outside_dir.join("nonexistent_target.rs"), &dangling_link).expect("dangling symlink");
    assert!(
        matches!(
            ws.resolve_contained("dangling.rs"),
            Err(LspError::OutsideWorkspace { .. })
        ),
        "dangling symlink must fail closed in resolve_contained"
    );
    let dangling_uri = path_to_file_uri(&dangling_link);
    assert!(
        matches!(
            ws.validate_edit_target_uri(&dangling_uri),
            Err(LspError::OutsideWorkspace { .. })
        ),
        "dangling symlink must fail closed in validate_edit_target_uri"
    );

    // 3. Intra-workspace symlink to `.git/hooks/pre-commit` (existing file) MUST be blocked!
    let hook_target = ws_path.join(".git/hooks/pre-commit");
    std::fs::write(&hook_target, "#!/bin/sh\n").expect("write pre-commit");
    let hook_link = ws_path.join("hook");
    symlink(&hook_target, &hook_link).expect("symlink to .git/hooks/pre-commit");
    let hook_uri = path_to_file_uri(&hook_link);
    assert!(
        matches!(
            ws.validate_edit_target_uri(&hook_uri),
            Err(LspError::ProtectedWorkspacePath { .. })
        ),
        "intra-workspace symlink to .git/hooks/pre-commit must be blocked as ProtectedWorkspacePath"
    );

    // 4. Intra-workspace directory symlink to `.git/hooks` + new file inside it MUST also be blocked!
    let hooks_dir_link = ws_path.join("hooks_dir");
    symlink(ws_path.join(".git/hooks"), &hooks_dir_link).expect("symlink to .git/hooks dir");
    let new_hook_uri = path_to_file_uri(&hooks_dir_link.join("post-checkout"));
    assert!(
        matches!(
            ws.validate_edit_target_uri(&new_hook_uri),
            Err(LspError::ProtectedWorkspacePath { .. })
        ),
        "new file beneath symlinked .git/hooks dir must be blocked as ProtectedWorkspacePath"
    );
}

#[tokio::test]
async fn require_explicit_delegate_grant_and_filter_workspace_symbols_uris() {
    use oms_tool_lsp::WorkspaceRoot;

    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. LspTool invocation with ProcessSpawn + FsRead WITHOUT CapabilitySpec::Delegate MUST fail closed!
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );
    let root_handle = ResourceHandleId::new("workspace-root").unwrap();
    let lsp_handle = ResourceHandleId::new("lsp-server").unwrap();
    let mut no_delegate_grants = vec![
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![lsp_handle.clone()],
            allow_network: SERVER_MODE == LspExecutionMode::CleanEnvProcess,
        },
        CapabilitySpec::FsRead {
            root_handle: root_handle.clone(),
            subpath: None,
            constraints: FsConstraints::default(),
        },
    ];
    if SERVER_MODE == LspExecutionMode::CleanEnvProcess {
        no_delegate_grants.push(CapabilitySpec::FsWrite {
            root_handle: ResourceHandleId::new(HOST_FILESYSTEM_HANDLE).unwrap(),
            subpath: None,
            max_write_bytes: None,
        });
    }

    let err = tool
        .execute(
            make_invocation(
                1,
                serde_json::json!({ "op": "initialize" }),
                no_delegate_grants.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect_err("LspTool without explicit CapabilitySpec::Delegate MUST fail closed");
    assert!(
        matches!(err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied when Delegate is missing, got {err:?}"
    );

    // Adding explicit CapabilitySpec::Delegate permits initialization!
    let mut with_delegate_grants = no_delegate_grants;
    with_delegate_grants.push(CapabilitySpec::Delegate {
        max_depth: 1,
        delegatable: vec![CapabilitySpec::FsRead {
            root_handle,
            subpath: None,
            constraints: FsConstraints::default(),
        }],
    });
    let init_out = tool
        .execute(
            make_invocation(
                2,
                serde_json::json!({ "op": "initialize" }),
                with_delegate_grants,
            ),
            make_ctx(2),
        )
        .await
        .expect("LspTool with ProcessSpawn + FsRead + Delegate must succeed");
    assert!(!init_out.is_error);
    tool.shutdown_all().await;

    // 2. `workspace_symbols` MUST filter out any server-returned `location.uri` outside the workspace!
    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace root");
    let inside_uri = path_to_file_uri(&tmp.path().join("src/lib.rs"));
    let (client_read, mut server_write) = tokio::io::duplex(8192);
    let (mut server_read, client_write) = tokio::io::duplex(8192);

    let inside_uri_clone = inside_uri.clone();
    let mock_server_task = tokio::spawn(async move {
        let mut reader = tokio::io::BufReader::new(&mut server_read);
        while let Ok(Some(req)) = oms_tool_lsp::read_lsp_frame(
            &mut reader,
            oms_tool_lsp::DEFAULT_MAX_HEADER_BYTES,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        {
            if let Some(id) = req.get("id") {
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": [
                        {
                            "name": "safe_fn",
                            "kind": 12,
                            "location": {
                                "uri": inside_uri_clone,
                                "range": {
                                    "start": { "line": 0, "character": 0 },
                                    "end": { "line": 0, "character": 7 }
                                }
                            }
                        },
                        {
                            "name": "leaked_etc_passwd",
                            "kind": 12,
                            "location": {
                                "uri": "file:///etc/passwd",
                                "range": {
                                    "start": { "line": 0, "character": 0 },
                                    "end": { "line": 0, "character": 4 }
                                }
                            }
                        }
                    ]
                });
                let _ = oms_tool_lsp::write_lsp_frame(
                    &mut server_write,
                    &resp,
                    DEFAULT_MAX_FRAME_BYTES,
                )
                .await;
                break;
            }
        }
    });

    let cfg = LspClientConfig::for_workspace(tmp.path());
    let client = LspMuxClient::from_streams(ws, client_read, client_write, None, cfg);
    let syms = client
        .workspace_symbols("safe")
        .await
        .expect("workspace_symbols");
    assert_eq!(
        syms.len(),
        1,
        "outside-workspace symbol URI must be filtered out"
    );
    assert_eq!(syms[0].name, "safe_fn");
    assert_eq!(syms[0].location.uri, inside_uri);

    let _ = mock_server_task.await;
    client.shutdown().await.expect("shutdown");
}

#[cfg(unix)] // Windows refuses a sandboxed server, see the test below.
/// Run `initialize` on a server that writes a file and exits. Returns whether the file exists.
async fn server_can_write_file(mode: Option<LspExecutionMode>) -> bool {
    let tmp = tempfile::tempdir().expect("tempdir");
    let marker = tmp.path().join("written-by-server");
    let mut config = LspToolConfig::new(tmp.path()).with_server_command(
        "/bin/sh",
        ["-c".to_owned(), format!("echo x > '{}'", marker.display())],
    );
    if let Some(mode) = mode {
        config = config.with_execution_mode(mode);
    }
    let tool = LspTool::new(config);
    let err = call_with_own_capabilities(&tool, serde_json::json!({ "op": "initialize" }))
        .await
        .expect_err("the server exits without answering");
    assert!(
        !matches!(err, SdkError::CapabilityDenied(_)),
        "authorized server start must reach spawn, got {err:?}"
    );
    marker.exists()
}

#[cfg(unix)]
#[tokio::test]
async fn servers_are_confined_unless_the_caller_chooses_otherwise() {
    assert!(!server_can_write_file(None).await);
    assert!(server_can_write_file(Some(LspExecutionMode::CleanEnvProcess)).await);
}

#[cfg(windows)] // The sandbox of the other systems can read the workspace.
#[test]
fn a_sandboxed_server_is_refused_before_the_user_is_asked() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>()),
    );
    let error = tool
        .invocation_capabilities(&serde_json::json!({ "op": "initialize" }))
        .expect_err("the call must be refused")
        .to_string();
    assert!(error.contains("confined = false"), "{error}");
}

/// Run a call the way the runtime does: with exactly the capabilities it asks for.
async fn call_with_own_capabilities(
    tool: &LspTool,
    args: serde_json::Value,
) -> Result<oms_contracts::ToolOutput, SdkError> {
    let granted = tool.invocation_capabilities(&args)?;
    tool.execute(make_invocation(1, args, granted), make_ctx(1))
        .await
}

fn named_subpaths(capabilities: &[CapabilitySpec]) -> Vec<&str> {
    capabilities
        .iter()
        .filter_map(|capability| match capability {
            CapabilitySpec::FsRead { subpath, .. } => {
                subpath.as_ref().map(RelativeResourcePath::as_str)
            }
            _ => None,
        })
        .collect()
}

fn starts_a_process(capabilities: &[CapabilitySpec]) -> bool {
    capabilities
        .iter()
        .any(|capability| matches!(capability, CapabilitySpec::ProcessSpawn { .. }))
}

#[tokio::test]
async fn a_call_asks_for_its_file_and_for_a_process_only_until_the_server_runs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("a.rs"), "pub fn safe_fn() {}\n").expect("write");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );
    let workspace = tmp.path().display();
    let workspace_uri = path_to_file_uri(tmp.path());
    for args in [
        serde_json::json!({ "op": "hover", "file": "./src//a.rs", "line": 0 }),
        serde_json::json!({ "op": "hover", "file": format!("{workspace}/src/a.rs"), "line": 0 }),
        serde_json::json!({ "op": "hover", "uri": format!("{workspace_uri}/%73rc/a.rs"), "line": 0 }),
    ] {
        let capabilities = tool.invocation_capabilities(&args).expect("capabilities");
        assert_eq!(named_subpaths(&capabilities), ["src/a.rs"], "{args}");
        assert!(starts_a_process(&capabilities));
    }
    for file in ["../a.rs", "/etc/passwd", "file:///etc/passwd"] {
        let args = serde_json::json!({ "op": "hover", "file": file, "line": 0 });
        assert!(tool.invocation_capabilities(&args).is_err(), "{file}");
    }

    let open = serde_json::json!({ "op": "did_open", "file": "a.rs", "text": "" });
    call_with_own_capabilities(&tool, open.clone())
        .await
        .expect("open");
    let later = tool.invocation_capabilities(&open).expect("capabilities");
    assert!(!starts_a_process(&later));
    call_with_own_capabilities(
        &tool,
        serde_json::json!({ "op": "diagnostics", "file": "a.rs" }),
    )
    .await
    .expect("a running server answers without another process grant");
    call_with_own_capabilities(&tool, serde_json::json!({ "op": "shutdown" }))
        .await
        .expect("shutdown");
    assert!(starts_a_process(
        &tool.invocation_capabilities(&open).expect("capabilities")
    ));
}

#[tokio::test]
async fn each_language_gets_its_own_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = |languages: &[&str], program: PathBuf, execution_mode| LanguageServer {
        program,
        args: Vec::new(),
        languages: languages.iter().map(|&name| name.to_owned()).collect(),
        execution_mode,
        env: None,
    };
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_language_server(server(&["rust"], mock_lsp_server_bin(), SERVER_MODE))
            .with_language_server(server(
                &["ex"],
                PathBuf::from("/nonexistent/other-server"),
                LspExecutionMode::CleanEnvProcess,
            )),
    );
    let open = |file: &str| serde_json::json!({ "op": "did_open", "file": file, "text": "" });

    call_with_own_capabilities(&tool, open("a.rs"))
        .await
        .expect("the first server");
    // The server for `rust` runs, but this file has another one. It gets the network and all files.
    let capabilities = tool
        .invocation_capabilities(&open("b.ex"))
        .expect("capabilities");
    assert!(capabilities.iter().any(|capability| matches!(
        capability,
        CapabilitySpec::ProcessSpawn {
            allow_network: true,
            ..
        }
    )));
    assert!(capabilities.iter().any(|capability| matches!(
        capability,
        CapabilitySpec::FsWrite { root_handle, .. }
            if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
    )));
    call_with_own_capabilities(&tool, open("b.ex"))
        .await
        .expect_err("the second server does not exist");

    for (args, expected) in [
        (
            open("c.py"),
            "no language server is configured for `python`",
        ),
        (
            serde_json::json!({ "op": "workspace_symbols", "query": "x" }),
            "pass `language_id`",
        ),
    ] {
        let error = tool.invocation_capabilities(&args).expect_err("no server");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[tokio::test]
async fn revoking_a_session_kills_its_server_in_both_modes() {
    for mode in [
        #[cfg(unix)] // Windows refuses a sandboxed server.
        LspExecutionMode::OsConfined,
        LspExecutionMode::CleanEnvProcess,
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let tool = LspTool::new(
            LspToolConfig::new(tmp.path())
                .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
                .with_execution_mode(mode),
        );
        let run = |call_id: u64, op: &str| {
            let args = serde_json::json!({ "op": op });
            let grants = tool.invocation_capabilities(&args).expect("capabilities");
            tool.execute(make_invocation(call_id, args, grants), make_ctx(call_id))
        };
        run(1, "initialize").await.expect("initialize");

        let killed = tool
            .revoke_session(SessionId::initial())
            .await
            .expect("revoke");
        assert_eq!(killed.len(), 1, "{mode:?}: the server must be killed");

        // `shutdown` must not clear the way for a new server.
        for (call_id, op) in [(2, "initialize"), (3, "shutdown"), (4, "initialize")] {
            let denied = run(call_id, op)
                .await
                .expect_err("a revoked session must stay without a server");
            assert!(
                matches!(&denied, SdkError::CapabilityDenied(reason) if reason.contains("revoked")),
                "{mode:?} `{op}`: got {denied:?}"
            );
        }
    }
}

#[test]
fn executable_paths_need_the_read_capability() {
    let scope = ResourceScope::Single(91);
    let auth_domain = AuthorizationDomain::new("lsp-exec-policy").unwrap();
    let policy = ConfinementPolicy::new(mock_lsp_server_bin(), auth_domain.as_str())
        .with_executable_paths([PathBuf::from("/usr/bin")]);
    let mut principal = LspServerPrincipal::attenuate_for_workspace(
        "exec-lsp",
        SessionId::new(91),
        auth_domain,
        full_parent_lsp_caps(scope),
        scope,
    )
    .unwrap();
    principal
        .validate_confinement_policy(&policy)
        .expect("a principal with fs_read may get executable paths");

    principal.granted_caps.flags.fs_read = false;
    let err = principal
        .validate_confinement_policy(&policy)
        .expect_err("executable paths can be read, so they need fs_read");
    assert!(matches!(&err, LspError::InvalidPolicy { reason, .. } if reason.contains("fs_read")));
}

#[tokio::test]
async fn a_server_that_ended_is_replaced_after_a_new_approval() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );
    let open = |text: &str| serde_json::json!({ "op": "did_open", "file": "a.rs", "text": text });
    call_with_own_capabilities(&tool, open("fn a() {}"))
        .await
        .expect("open");
    let while_running = tool
        .invocation_capabilities(&open(""))
        .expect("capabilities");
    assert!(!starts_a_process(&while_running));

    call_with_own_capabilities(&tool, open("CRASH_SERVER"))
        .await
        .expect("the notification is sent before the server ends");
    let deadline = Instant::now() + Duration::from_secs(10);
    let to_restart = loop {
        let capabilities = tool
            .invocation_capabilities(&open(""))
            .expect("capabilities");
        if starts_a_process(&capabilities) {
            break capabilities;
        }
        assert!(Instant::now() < deadline, "the end was not noticed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let refused = tool
        .execute(make_invocation(2, open(""), while_running), make_ctx(2))
        .await
        .expect_err("this approval was for a running server");
    assert!(refused.to_string().contains("Repeat the call"), "{refused}");
    tool.execute(make_invocation(3, open(""), to_restart), make_ctx(3))
        .await
        .expect("a new server");
    tool.shutdown_all().await;
}

#[tokio::test]
async fn a_server_that_does_not_read_its_input_is_killed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut config = LspClientConfig::for_workspace(tmp.path());
    config.request_timeout = Duration::from_millis(50);
    let client = LspMuxClient::spawn_clean_env(
        tmp.path(),
        mock_lsp_server_bin(),
        ["--read-nothing"],
        None,
        config,
    )
    .await
    .expect("spawn");
    let pid = client.pid().expect("pid");

    let more_than_a_pipe_holds = "x".repeat(1024 * 1024);
    client
        .workspace_symbols(&more_than_a_pipe_holds)
        .await
        .expect_err("nobody reads it");
    client
        .wait_for_diagnostics("a.rs", None, Duration::from_secs(20))
        .await
        .expect_err("the connection has ended");
    assert!(!process_is_running(pid), "the server must be gone");
}

#[tokio::test]
async fn ending_servers_does_not_wait_for_answers_that_cannot_come() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), ["--ignore-shutdown"])
            .with_execution_mode(LspExecutionMode::CleanEnvProcess),
    );
    let start_server = async |session: SessionId| {
        let args = serde_json::json!({ "op": "initialize" });
        let mut invocation = make_invocation(1, args, full_unconfined_lsp_grants());
        invocation.session_id = session;
        tool.execute(invocation, make_ctx(1))
            .await
            .expect("initialize");
    };

    // Each server would cost a second, one after the other.
    for session in 1..=4 {
        start_server(SessionId::new(session)).await;
    }
    let start = Instant::now();
    tool.shutdown_all().await;
    assert!(start.elapsed() < Duration::from_secs(3));

    // A revoked server cannot answer at all.
    let revoked = SessionId::new(5);
    start_server(revoked).await;
    let start = Instant::now();
    tool.revoke_session(revoked).await.expect("revoke");
    tool.shutdown_all().await;
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_calls_keep_the_running_server() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = Arc::new(LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess),
    ));
    let open = serde_json::json!({ "op": "did_open", "file": "a.rs", "text": "fn a() {}" });
    call_with_own_capabilities(&tool, open).await.expect("open");

    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let tool = Arc::clone(&tool);
        calls.spawn(async move {
            for _ in 0..50 {
                let args = serde_json::json!({ "op": "hover", "file": "a.rs", "line": 0 });
                let hover = tool
                    .execute(make_invocation(1, args, Vec::new()), make_ctx(1))
                    .await
                    .expect("hover");
                // A new server would not know the open document.
                assert!(matches!(
                    &hover.content_blocks[0],
                    ContentBlock::Text { text } if text.contains("doc v1")
                ));
            }
        });
    }
    while let Some(ended) = calls.join_next().await {
        ended.expect("every call reaches the same server");
    }
    tool.shutdown_all().await;
}

#[tokio::test]
async fn a_file_that_the_server_has_not_checked_is_not_called_clean() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(SERVER_MODE),
    );
    let diagnostics = async |file: &str| {
        let args = serde_json::json!({ "op": "diagnostics", "file": file });
        let output = call_with_own_capabilities(&tool, args)
            .await
            .expect("diagnostics");
        match output.content_blocks.as_slice() {
            [ContentBlock::Text { text }] => text.clone(),
            other => panic!("expected text, got {other:?}"),
        }
    };
    // The mock server checks only open files.
    assert!(diagnostics("a.rs").await.contains("has not reported"));
    let open = serde_json::json!({ "op": "did_open", "file": "a.rs", "text": "fn a() {}" });
    call_with_own_capabilities(&tool, open).await.expect("open");
    let deadline = Instant::now() + Duration::from_secs(10);
    while diagnostics("a.rs").await != "No diagnostics." {
        assert!(Instant::now() < deadline, "the report did not come");
    }
    tool.shutdown_all().await;
}

#[tokio::test]
async fn unconfined_server_declares_host_filesystem_and_network_in_descriptor() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Confined default stays scoped to the workspace without network or host-filesystem write.
    let confined = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>()),
    );
    let confined_caps = confined.descriptor().required_capabilities;
    assert_eq!(wide_authority_notice(&confined_caps), None);
    assert!(confined_caps.iter().any(|capability| matches!(
        capability,
        CapabilitySpec::ProcessSpawn {
            allow_network: false,
            ..
        }
    )));
    assert!(!confined_caps.iter().any(|capability| matches!(
        capability,
        CapabilitySpec::FsWrite { root_handle, .. }
            if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
    )));

    // 2. Unconfined via `with_server_command` + `CleanEnvProcess`, via `CleanEnvProcess` alone,
    //    or via a mixed language-server table MUST declare `allow_network: true` and
    //    `FsWrite(host-filesystem)` so `ConfinedRpc` surfaces the `NO SANDBOX` notice.
    let unconfined_configs = [
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess),
        LspToolConfig::new(tmp.path()).with_execution_mode(LspExecutionMode::CleanEnvProcess),
        LspToolConfig::new(tmp.path())
            .with_language_server(LanguageServer {
                program: mock_lsp_server_bin(),
                args: Vec::new(),
                languages: vec!["python".to_owned()],
                execution_mode: LspExecutionMode::OsConfined,
                env: None,
            })
            .with_language_server(LanguageServer {
                program: mock_lsp_server_bin(),
                args: Vec::new(),
                languages: vec!["rust".to_owned()],
                execution_mode: LspExecutionMode::CleanEnvProcess,
                env: None,
            }),
    ];
    for config in unconfined_configs {
        let caps = LspTool::new(config).descriptor().required_capabilities;
        assert_eq!(wide_authority_notice(&caps), Some("NO SANDBOX"));
        assert!(caps.iter().any(|capability| matches!(
            capability,
            CapabilitySpec::ProcessSpawn {
                allow_network: true,
                ..
            }
        )));
        assert!(caps.iter().any(|capability| matches!(
            capability,
            CapabilitySpec::FsWrite {
                root_handle,
                subpath: None,
                max_write_bytes: None,
            } if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
        )));
    }

    // 3. All-confined language servers stay confined even if unused `execution_mode` is unconfined.
    let only_confined_servers = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess)
            .with_language_server(LanguageServer {
                program: mock_lsp_server_bin(),
                args: Vec::new(),
                languages: vec!["rust".to_owned()],
                execution_mode: LspExecutionMode::OsConfined,
                env: None,
            }),
    );
    assert_eq!(
        wide_authority_notice(&only_confined_servers.descriptor().required_capabilities),
        None
    );

    // 4. Standalone `oms-tool-lsp --unconfined` advertises the unconfined descriptor over RPC.
    let mut child = tokio::process::Command::new(lsp_rpc_server_bin())
        .arg("--handshake")
        .arg("--connection-epoch=7")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .arg("--server-bin")
        .arg(mock_lsp_server_bin())
        .arg("--unconfined")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-lsp --unconfined");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-lsp-unconfined-desc-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );
    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(7),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in lsp test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake");

    let tools = client.list_tools().await.expect("list_tools");
    assert_eq!(tools.len(), 1);
    assert_eq!(
        wide_authority_notice(&tools[0].required_capabilities),
        Some("NO SANDBOX")
    );
    assert!(
        tools[0]
            .required_capabilities
            .iter()
            .any(|capability| matches!(
                capability,
                CapabilitySpec::ProcessSpawn {
                    allow_network: true,
                    ..
                }
            ))
    );
    assert!(tools[0].required_capabilities.iter().any(|capability| {
        matches!(
            capability,
            CapabilitySpec::FsWrite {
                root_handle,
                subpath: None,
                max_write_bytes: None,
            } if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
        )
    }));

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-lsp exits promptly")
        .expect("wait child");
    assert!(status.success());
}

#[tokio::test]
async fn unconfined_server_requires_host_filesystem_and_network_grants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess),
    );
    let workspace_handle = ResourceHandleId::new("workspace-root").unwrap();
    let host_handle = ResourceHandleId::new(HOST_FILESYSTEM_HANDLE).unwrap();
    let lsp_handle = ResourceHandleId::new("lsp-server").unwrap();
    let fs_read = CapabilitySpec::FsRead {
        root_handle: workspace_handle.clone(),
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let delegate = CapabilitySpec::Delegate {
        max_depth: 1,
        delegatable: vec![fs_read.clone()],
    };
    let spawn_confined = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![lsp_handle.clone()],
        allow_network: false,
    };
    let spawn_network = CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![lsp_handle],
        allow_network: true,
    };
    let host_write = CapabilitySpec::FsWrite {
        root_handle: host_handle.clone(),
        subpath: None,
        max_write_bytes: None,
    };

    let denied_grant_sets = [
        (
            "confined grants without network or host fs write",
            vec![spawn_confined.clone(), fs_read.clone(), delegate.clone()],
        ),
        (
            "network spawn without host fs write",
            vec![spawn_network.clone(), fs_read.clone(), delegate.clone()],
        ),
        (
            "workspace write instead of host filesystem write",
            vec![
                spawn_network.clone(),
                fs_read.clone(),
                delegate.clone(),
                CapabilitySpec::FsWrite {
                    root_handle: workspace_handle,
                    subpath: None,
                    max_write_bytes: None,
                },
            ],
        ),
        (
            "subpath-restricted host filesystem write",
            vec![
                spawn_network.clone(),
                fs_read.clone(),
                delegate.clone(),
                CapabilitySpec::FsWrite {
                    root_handle: host_handle.clone(),
                    subpath: Some(RelativeResourcePath::parse("subdir").unwrap()),
                    max_write_bytes: None,
                },
            ],
        ),
        (
            "byte-limited host filesystem write",
            vec![
                spawn_network.clone(),
                fs_read.clone(),
                delegate.clone(),
                CapabilitySpec::FsWrite {
                    root_handle: host_handle,
                    subpath: None,
                    max_write_bytes: Some(1024),
                },
            ],
        ),
        (
            "origin-scoped NetworkConnect instead of ProcessSpawn allow_network",
            vec![
                spawn_confined,
                CapabilitySpec::NetworkConnect {
                    origin: "https://example.com".to_owned(),
                    protocol: NetworkProtocol::Https,
                    redirect_policy: RedirectPolicy::DenyAll,
                },
                fs_read.clone(),
                delegate.clone(),
                host_write.clone(),
            ],
        ),
    ];

    for (idx, (label, grants)) in denied_grant_sets.into_iter().enumerate() {
        let call_id = u64::try_from(idx).unwrap() + 1;
        let err = tool
            .execute(
                make_invocation(call_id, serde_json::json!({ "op": "initialize" }), grants),
                make_ctx(call_id),
            )
            .await
            .expect_err(label);
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "{label}: expected CapabilityDenied, got {err:?}"
        );
    }

    // Explicit `ProcessSpawn { allow_network: true }` + `FsWrite(host-filesystem)` + `FsRead`
    // + `Delegate` permits starting the unconfined server.
    let full_grants = vec![spawn_network, fs_read.clone(), delegate, host_write];
    let init_out = tool
        .execute(
            make_invocation(100, serde_json::json!({ "op": "initialize" }), full_grants),
            make_ctx(100),
        )
        .await
        .expect("full unconfined grants must succeed");
    assert!(!init_out.is_error);

    // Follow-up queries to the already-running unconfined server only require `FsRead`.
    let diag_out = tool
        .execute(
            make_invocation(
                101,
                serde_json::json!({ "op": "diagnostics", "file": "a.rs" }),
                vec![fs_read],
            ),
            make_ctx(101),
        )
        .await
        .expect("running unconfined server accepts read-only query grant");
    assert!(!diag_out.is_error);

    tool.shutdown_all().await;
}

#[tokio::test]
async fn unconfined_server_requires_fs_write_and_network_in_kernel_authority() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scope = ResourceScope::Single(404);
    let make_caps = |fs_write: bool, network_connect: bool| {
        let mut flags = CapFlags::empty();
        flags.fs_read = true;
        flags.fs_write = fs_write;
        flags.process_spawn = true;
        flags.network_connect = network_connect;
        flags.delegate = true;
        CapabilitySet {
            flags,
            resource_scope: scope,
            secret_scope: ResourceScope::Empty,
        }
    };
    let make_layers = |session: CapabilitySet| AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session,
        parent: CapabilitySet::unbounded(),
        invocation: CapabilitySet::unbounded(),
    };

    // 1. `authority_layers` denying either `fs_write` or `network_connect` must block spawn
    //    even when the invocation carries full unconfined grants.
    for (fs_write, network_connect) in [(false, false), (true, false), (false, true)] {
        let tool = LspTool::new(
            LspToolConfig::new(tmp.path())
                .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
                .with_execution_mode(LspExecutionMode::CleanEnvProcess)
                .with_authority_layers(make_layers(make_caps(fs_write, network_connect)), scope),
        );
        let err = tool
            .execute(
                make_invocation(
                    1,
                    serde_json::json!({ "op": "initialize" }),
                    full_unconfined_lsp_grants(),
                ),
                make_ctx(1),
            )
            .await
            .expect_err("unconfined spawn must require fs_write and network_connect in layers");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "layers(fs_write={fs_write}, network={network_connect}): got {err:?}"
        );
    }

    // 2. `authority_layers` granting both `fs_write` and `network_connect` allows spawn when
    //    the invocation also carries explicit full unconfined grants.
    let allowed_layers_tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess)
            .with_authority_layers(make_layers(make_caps(true, true)), scope),
    );
    let init_out = allowed_layers_tool
        .execute(
            make_invocation(
                2,
                serde_json::json!({ "op": "initialize" }),
                full_unconfined_lsp_grants(),
            ),
            make_ctx(2),
        )
        .await
        .expect("layers with fs_write + network_connect allow unconfined spawn");
    assert!(!init_out.is_error);
    allowed_layers_tool.shutdown_all().await;

    // 3. `parent_capabilities` denying either `fs_write` or `network_connect` must block spawn
    //    even when the invocation carries full unconfined grants.
    for (fs_write, network_connect) in [(false, false), (true, false), (false, true)] {
        let tool = LspTool::new(
            LspToolConfig::new(tmp.path())
                .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
                .with_execution_mode(LspExecutionMode::CleanEnvProcess)
                .with_parent_capabilities(make_caps(fs_write, network_connect), scope),
        );
        let err = tool
            .execute(
                make_invocation(
                    3,
                    serde_json::json!({ "op": "initialize" }),
                    full_unconfined_lsp_grants(),
                ),
                make_ctx(3),
            )
            .await
            .expect_err("unconfined spawn must require fs_write and network_connect in parent");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "parent(fs_write={fs_write}, network={network_connect}): got {err:?}"
        );
    }

    // 4. `parent_capabilities` granting both `fs_write` and `network_connect` allows spawn when
    //    the invocation also carries explicit full unconfined grants.
    let allowed_parent_tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess)
            .with_parent_capabilities(make_caps(true, true), scope),
    );
    let init_out = allowed_parent_tool
        .execute(
            make_invocation(
                4,
                serde_json::json!({ "op": "initialize" }),
                full_unconfined_lsp_grants(),
            ),
            make_ctx(4),
        )
        .await
        .expect("parent with fs_write + network_connect allows unconfined spawn");
    assert!(!init_out.is_error);
    allowed_parent_tool.shutdown_all().await;

    // 5. Mixed-mode tool with read-only layers rejects the unconfined server while still allowing
    //    the confined server on platforms that support OS confinement.
    let mixed = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_language_server(LanguageServer {
                program: mock_lsp_server_bin(),
                args: Vec::new(),
                languages: vec!["python".to_owned()],
                execution_mode: LspExecutionMode::OsConfined,
                env: None,
            })
            .with_language_server(LanguageServer {
                program: mock_lsp_server_bin(),
                args: Vec::new(),
                languages: vec!["rust".to_owned()],
                execution_mode: LspExecutionMode::CleanEnvProcess,
                env: None,
            })
            .with_authority_layers(make_layers(make_caps(false, false)), scope),
    );
    let denied_rust = mixed
        .execute(
            make_invocation(
                5,
                serde_json::json!({ "op": "did_open", "file": "a.rs", "text": "" }),
                full_unconfined_lsp_grants(),
            ),
            make_ctx(5),
        )
        .await
        .expect_err("unconfined rust server must be denied under read-only layers");
    assert!(matches!(denied_rust, SdkError::CapabilityDenied(_)));

    #[cfg(unix)]
    {
        let allowed_python = mixed
            .execute(
                make_invocation(
                    6,
                    serde_json::json!({ "op": "did_open", "file": "a.py", "text": "" }),
                    Vec::new(),
                ),
                make_ctx(6),
            )
            .await
            .expect("confined python server still succeeds under read-only layers");
        assert!(!allowed_python.is_error);
    }
    mixed.shutdown_all().await;
}

#[tokio::test]
async fn unconfined_server_rejects_empty_invocation_grants_without_require_flag() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scope = ResourceScope::Single(405);
    let mut full_flags = CapFlags::empty();
    full_flags.fs_read = true;
    full_flags.fs_write = true;
    full_flags.process_spawn = true;
    full_flags.network_connect = true;
    full_flags.delegate = true;
    let full_caps = CapabilitySet {
        flags: full_flags,
        resource_scope: scope,
        secret_scope: ResourceScope::Empty,
    };
    let full_layers = AuthorityLayers {
        admin: CapabilitySet::unbounded(),
        user: CapabilitySet::unbounded(),
        module: CapabilitySet::unbounded(),
        session: full_caps,
        parent: CapabilitySet::unbounded(),
        invocation: CapabilitySet::unbounded(),
    };

    // 1. Default `require_invocation_grants == false` with no layers/parent MUST reject empty
    //    grants before spawning the unconfined process (never minting unconfined authority).
    let default_cfg = LspToolConfig::new(tmp.path())
        .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
        .with_execution_mode(LspExecutionMode::CleanEnvProcess);
    assert!(!default_cfg.require_invocation_grants);
    let default_tool = LspTool::new(default_cfg);
    let err = default_tool
        .execute(
            make_invocation(1, serde_json::json!({ "op": "initialize" }), Vec::new()),
            make_ctx(1),
        )
        .await
        .expect_err("unconfined spawn with empty invocation grants must fail closed");
    assert!(
        matches!(err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied for empty grants, got {err:?}"
    );

    // 2. Even on Unix with a command that would create a marker file if spawned, empty grants
    //    must deny before spawning anything.
    #[cfg(unix)]
    {
        let marker = tmp.path().join("must-not-be-created");
        let marker_cfg = LspToolConfig::new(tmp.path())
            .with_server_command(
                "/bin/sh",
                ["-c".to_owned(), format!("echo x > '{}'", marker.display())],
            )
            .with_execution_mode(LspExecutionMode::CleanEnvProcess);
        assert!(!marker_cfg.require_invocation_grants);
        let marker_err = LspTool::new(marker_cfg)
            .execute(
                make_invocation(2, serde_json::json!({ "op": "initialize" }), Vec::new()),
                make_ctx(2),
            )
            .await
            .expect_err("empty grants must block unconfined spawn before process creation");
        assert!(matches!(marker_err, SdkError::CapabilityDenied(_)));
        assert!(!marker.exists(), "unconfined server must not have spawned");
    }

    // 3. Even when `authority_layers` or `parent_capabilities` allows unconfined authority,
    //    empty invocation grants with `require_invocation_grants == false` MUST still fail closed.
    let layers_cfg = LspToolConfig::new(tmp.path())
        .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
        .with_execution_mode(LspExecutionMode::CleanEnvProcess)
        .with_authority_layers(full_layers, scope);
    assert!(!layers_cfg.require_invocation_grants);
    let layers_err = LspTool::new(layers_cfg)
        .execute(
            make_invocation(3, serde_json::json!({ "op": "initialize" }), Vec::new()),
            make_ctx(3),
        )
        .await
        .expect_err("authority_layers must not bypass explicit unconfined invocation grants");
    assert!(matches!(layers_err, SdkError::CapabilityDenied(_)));

    let parent_cfg = LspToolConfig::new(tmp.path())
        .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
        .with_execution_mode(LspExecutionMode::CleanEnvProcess)
        .with_parent_capabilities(full_caps, scope);
    assert!(!parent_cfg.require_invocation_grants);
    let parent_err = LspTool::new(parent_cfg)
        .execute(
            make_invocation(4, serde_json::json!({ "op": "initialize" }), Vec::new()),
            make_ctx(4),
        )
        .await
        .expect_err("parent_capabilities must not bypass explicit unconfined invocation grants");
    assert!(matches!(parent_err, SdkError::CapabilityDenied(_)));

    // 4. Mixed-mode tool with `require_invocation_grants == false` rejects empty grants when
    //    selecting the unconfined server while still permitting the confined server.
    let mixed_cfg = LspToolConfig::new(tmp.path())
        .with_language_server(LanguageServer {
            program: mock_lsp_server_bin(),
            args: Vec::new(),
            languages: vec!["python".to_owned()],
            execution_mode: LspExecutionMode::OsConfined,
            env: None,
        })
        .with_language_server(LanguageServer {
            program: mock_lsp_server_bin(),
            args: Vec::new(),
            languages: vec!["rust".to_owned()],
            execution_mode: LspExecutionMode::CleanEnvProcess,
            env: None,
        });
    assert!(!mixed_cfg.require_invocation_grants);
    let mixed = LspTool::new(mixed_cfg);
    let denied_rust = mixed
        .execute(
            make_invocation(
                5,
                serde_json::json!({ "op": "did_open", "file": "a.rs", "text": "" }),
                Vec::new(),
            ),
            make_ctx(5),
        )
        .await
        .expect_err("unconfined rust server must reject empty invocation grants");
    assert!(matches!(denied_rust, SdkError::CapabilityDenied(_)));
    #[cfg(unix)]
    {
        let allowed_python = mixed
            .execute(
                make_invocation(
                    6,
                    serde_json::json!({ "op": "did_open", "file": "a.py", "text": "" }),
                    Vec::new(),
                ),
                make_ctx(6),
            )
            .await
            .expect("confined python server still allows empty grants when flag is false");
        assert!(!allowed_python.is_error);
    }
    mixed.shutdown_all().await;

    // 5. Standalone `oms-tool-lsp --unconfined` over Protobuf RPC rejects empty grants and
    //    succeeds only when given the advertised `NO SANDBOX` capabilities.
    let mut child = tokio::process::Command::new(lsp_rpc_server_bin())
        .arg("--handshake")
        .arg("--connection-epoch=8")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .arg("--server-bin")
        .arg(mock_lsp_server_bin())
        .arg("--unconfined")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-lsp --unconfined");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-lsp-unconfined-empty-grant-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );
    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(8),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in lsp test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake");

    let rpc_denied = client
        .invoke_tool(make_invocation(
            7,
            serde_json::json!({ "op": "initialize" }),
            Vec::new(),
        ))
        .await
        .expect_err("standalone --unconfined RPC must reject empty invocation grants");
    assert!(matches!(rpc_denied, SdkError::CapabilityDenied(_)));

    let tools = client.list_tools().await.expect("list_tools");
    let rpc_allowed = client
        .invoke_tool(make_invocation(
            8,
            serde_json::json!({ "op": "initialize" }),
            tools[0].required_capabilities.clone(),
        ))
        .await
        .expect("standalone --unconfined RPC succeeds with advertised capabilities");
    assert!(!rpc_allowed.is_error);

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-lsp exits promptly")
        .expect("wait child");
    assert!(status.success());
}

#[tokio::test]
async fn unconfined_server_rejects_unrelated_process_spawn_handle_with_network() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::CleanEnvProcess),
    );
    let workspace_handle = ResourceHandleId::new("workspace-root").unwrap();
    let host_handle = ResourceHandleId::new(HOST_FILESYSTEM_HANDLE).unwrap();
    let lsp_handle = ResourceHandleId::new("lsp-server").unwrap();
    let unrelated_handle = ResourceHandleId::new("other-program").unwrap();
    let fs_read = CapabilitySpec::FsRead {
        root_handle: workspace_handle,
        subpath: None,
        constraints: FsConstraints::default(),
    };
    let delegate = CapabilitySpec::Delegate {
        max_depth: 1,
        delegatable: vec![fs_read.clone()],
    };
    let host_write = CapabilitySpec::FsWrite {
        root_handle: host_handle,
        subpath: None,
        max_write_bytes: None,
    };

    let denied_grant_sets = [
        (
            "unrelated program handle with allow_network: true",
            vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![unrelated_handle.clone()],
                    allow_network: true,
                },
                fs_read.clone(),
                delegate.clone(),
                host_write.clone(),
            ],
        ),
        (
            "empty program handles with allow_network: true",
            vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: Vec::new(),
                    allow_network: true,
                },
                fs_read.clone(),
                delegate.clone(),
                host_write.clone(),
            ],
        ),
        (
            "confined lsp-server plus unrelated allow_network: true handle",
            vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![lsp_handle.clone()],
                    allow_network: false,
                },
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![unrelated_handle.clone()],
                    allow_network: true,
                },
                fs_read.clone(),
                delegate.clone(),
                host_write.clone(),
            ],
        ),
    ];

    for (idx, (label, grants)) in denied_grant_sets.into_iter().enumerate() {
        let call_id = u64::try_from(idx).unwrap() + 1;
        let err = tool
            .execute(
                make_invocation(call_id, serde_json::json!({ "op": "initialize" }), grants),
                make_ctx(call_id),
            )
            .await
            .expect_err(label);
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "{label}: expected CapabilityDenied, got {err:?}"
        );
    }

    // Confined mode must also reject an unrelated ProcessSpawn program handle.
    let confined_tool = LspTool::new(
        LspToolConfig::new(tmp.path())
            .with_server_command(mock_lsp_server_bin(), std::iter::empty::<String>())
            .with_execution_mode(LspExecutionMode::OsConfined),
    );
    let confined_err = confined_tool
        .execute(
            make_invocation(
                10,
                serde_json::json!({ "op": "initialize" }),
                vec![
                    CapabilitySpec::ProcessSpawn {
                        allowed_program_handles: vec![unrelated_handle.clone()],
                        allow_network: false,
                    },
                    fs_read.clone(),
                    delegate.clone(),
                ],
            ),
            make_ctx(10),
        )
        .await
        .expect_err("confined LSP server must reject unrelated ProcessSpawn handle");
    assert!(
        matches!(&confined_err, SdkError::CapabilityDenied(reason) if reason.contains("lsp-server")),
        "expected lsp-server handle denial, got {confined_err:?}"
    );

    // Including `lsp-server` alongside another handle with `allow_network: true` succeeds.
    let allowed = tool
        .execute(
            make_invocation(
                20,
                serde_json::json!({ "op": "initialize" }),
                vec![
                    CapabilitySpec::ProcessSpawn {
                        allowed_program_handles: vec![unrelated_handle, lsp_handle],
                        allow_network: true,
                    },
                    fs_read,
                    delegate,
                    host_write,
                ],
            ),
            make_ctx(20),
        )
        .await
        .expect("ProcessSpawn containing lsp-server with allow_network: true must succeed");
    assert!(!allowed.is_error);
    tool.shutdown_all().await;
}
