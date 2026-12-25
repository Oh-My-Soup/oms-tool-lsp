//! What the client sends and how it waits, with a language server that the test plays itself.

#![forbid(unsafe_code)]

use std::{sync::Arc, time::Duration};

use oms_contracts::{
    BranchId, ContentBlock, LogicalCallId, SessionId, ToolInvocation, ToolOutput, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_lsp::{
    DEFAULT_LSP_REQUEST_TIMEOUT, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, Diagnostic,
    DiagnosticSeverity, DiagnosticsLedger, LSP_TOOL_ID, LspClientConfig, LspError, LspMuxClient,
    LspTool, LspToolConfig, LspWritethroughOptions, LspWritethroughService, Position, Range,
    ReconcileOutcome, WorkspaceRoot, path_to_file_uri, read_lsp_frame, write_lsp_frame,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader, DuplexStream, duplex},
    time::timeout,
};

/// Longer than any step here takes, and shorter than the request timeout.
const DEADLINE: Duration = Duration::from_secs(10);

struct FakeServer {
    input: BufReader<DuplexStream>,
    output: DuplexStream,
    workspace: tempfile::TempDir,
}

impl FakeServer {
    /// The server and its client. `input_buffer` is how much the client can write before the server
    /// reads.
    fn connect(input_buffer: usize) -> (Self, LspMuxClient) {
        Self::connect_with_timeout(input_buffer, DEFAULT_LSP_REQUEST_TIMEOUT)
    }

    fn connect_with_timeout(
        input_buffer: usize,
        request_timeout: Duration,
    ) -> (Self, LspMuxClient) {
        let workspace = tempfile::tempdir().expect("tempdir");
        let (client_writer, input) = duplex(input_buffer);
        let (output, client_reader) = duplex(64 * 1024);
        let mut config = LspClientConfig::for_workspace(workspace.path());
        config.max_frame_bytes = 64 * 1024;
        config.request_timeout = request_timeout;
        let client = LspMuxClient::from_streams(
            WorkspaceRoot::new(workspace.path()).expect("workspace"),
            client_reader,
            client_writer,
            None,
            config,
        );
        let server = Self {
            input: BufReader::new(input),
            output,
            workspace,
        };
        (server, client)
    }

    /// The next message, or `None` if the client closed the pipe, also in the middle of a frame.
    async fn next_message(&mut self) -> Option<Value> {
        let frame = read_lsp_frame(
            &mut self.input,
            DEFAULT_MAX_HEADER_BYTES,
            DEFAULT_MAX_FRAME_BYTES,
        );
        frame.await.ok().flatten()
    }

    async fn send(&mut self, message: Value) {
        write_lsp_frame(&mut self.output, &message, DEFAULT_MAX_FRAME_BYTES)
            .await
            .expect("the client reads");
    }

    /// Answer the next message, which must be the request `method`, with `answer`: an object with
    /// `result` or `error`.
    async fn answer(&mut self, method: &str, mut answer: Value) {
        let request = self.next_message().await.expect("a request");
        assert_eq!(request["method"], method);
        answer["jsonrpc"] = "2.0".into();
        answer["id"] = request["id"].clone();
        self.send(answer).await;
    }

    /// Take part in the handshake.
    async fn start(&mut self, capabilities: Value) {
        self.answer(
            "initialize",
            json!({ "result": { "capabilities": capabilities } }),
        )
        .await;
        let initialized = self.next_message().await.expect("a notification");
        assert_eq!(initialized["method"], "initialized");
    }
}

/// A tool that uses `client` for its session.
fn tool_with_client(server: &FakeServer, client: &Arc<LspMuxClient>) -> LspTool {
    let config = LspToolConfig::new(server.workspace.path());
    LspTool::with_seeded_client(config, SessionId::initial(), Arc::clone(client))
}

async fn call(tool: &LspTool, args: Value, cancel: CancelSignal) -> Result<ToolOutput, SdkError> {
    let logical_call_id = LogicalCallId::new(1);
    let invocation = ToolInvocation {
        logical_call_id,
        tool_id: LSP_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    };
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::noop(logical_call_id),
        cancel,
        earlier_settled: EarlierSettled::default(),
    };
    tool.execute(invocation, ctx).await
}

#[tokio::test]
async fn calls_at_the_same_time_share_one_handshake() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let (first, second, ()) = tokio::join!(
        client.initialize(),
        client.initialize(),
        server.start(json!({})),
    );
    first.expect("first");
    second.expect("second");
    drop(client);
    assert_eq!(server.next_message().await, None, "only one handshake");
}

#[tokio::test]
async fn a_handshake_is_not_repeated_after_it_was_cancelled() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    timeout(Duration::ZERO, client.initialize())
        .await
        .expect_err("nobody answers yet");
    let again = timeout(DEADLINE, client.initialize())
        .await
        .expect("it must not wait for a server that has another state");
    assert!(
        matches!(&again, Err(LspError::TransportClosed(_))),
        "{again:?}"
    );
    drop(client);
    server.next_message().await.expect("the first handshake");
    assert_eq!(server.next_message().await, None);
}

#[tokio::test]
async fn a_message_is_sent_to_its_end_if_its_call_is_cancelled() {
    let (mut server, client) = FakeServer::connect(16);
    tokio::select! {
        opened = client.did_open("a.rs", None, "fn a() {}".to_owned()) => {
            panic!("the message does not fit in the pipe: {opened:?}")
        }
        part = server.input.fill_buf() => assert!(!part.expect("a part").is_empty()),
    }

    // The next message has to be a change, because the server knows the document.
    let (changed, sent) = tokio::join!(
        client.did_change("a.rs", "fn b() {}".to_owned(), None),
        async { [server.next_message().await, server.next_message().await] },
    );
    assert_eq!(changed.expect("the connection is still open").version, 2);
    let sent = sent.map(|message| {
        let message = message.expect("a complete message");
        let version = message["params"]["textDocument"]["version"].as_i64();
        (message["method"].as_str().map(str::to_owned), version)
    });
    let expected = [("textDocument/didOpen", 1), ("textDocument/didChange", 2)];
    assert_eq!(
        sent,
        expected.map(|(method, version)| (Some(method.to_owned()), Some(version)))
    );
}

#[tokio::test]
async fn nothing_is_sent_after_a_message_that_the_server_does_not_read() {
    let (mut server, client) = FakeServer::connect_with_timeout(16, Duration::from_millis(50));
    timeout(DEADLINE, async {
        while !matches!(
            client.workspace_symbols("a").await,
            Err(LspError::TransportClosed(_))
        ) {}
    })
    .await
    .expect("the pipe must be closed");
    assert_eq!(server.next_message().await, None);
}

#[tokio::test]
async fn a_reply_that_the_server_does_not_read_ends_the_connection() {
    let (mut server, client) = FakeServer::connect_with_timeout(16, Duration::from_millis(50));
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "client/registerCapability" });
    server.send(request).await;
    assert_connection_ends(&client).await;
    assert_eq!(server.next_message().await, None, "only a part was written");
}

#[tokio::test]
async fn a_server_that_closes_only_its_input_ends_the_connection() {
    let (server, client) = FakeServer::connect_with_timeout(16, Duration::from_millis(50));
    let FakeServer {
        input,
        output: _output,
        workspace: _workspace,
    } = server;
    drop(input);
    client.workspace_symbols("a").await.expect_err("no input");
    assert_connection_ends(&client).await;
}

#[tokio::test]
async fn the_input_of_a_server_is_closed_after_its_output() {
    let (server, _client) = FakeServer::connect(16);
    let FakeServer {
        mut input, output, ..
    } = server;
    drop(output);
    let rest = timeout(DEADLINE, input.fill_buf())
        .await
        .expect("the client must close the pipe");
    assert_eq!(rest.expect("read"), b"");
}

/// Without a call that notices it.
async fn assert_connection_ends(client: &LspMuxClient) {
    client
        .wait_for_diagnostics("a.rs", None, DEADLINE)
        .await
        .expect_err("the connection has ended");
    let error = client.workspace_symbols("a").await;
    assert!(
        matches!(&error, Err(LspError::TransportClosed(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_server_that_does_not_read_blocks_neither_diagnostics_nor_the_end() {
    let (mut server, client) = FakeServer::connect(16);
    for id in 1..=3 {
        let request = json!({ "jsonrpc": "2.0", "id": id, "method": "client/registerCapability" });
        server.send(request).await;
    }
    let uri = path_to_file_uri(&server.workspace.path().join("a.rs"));
    let published = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": { "uri": uri, "diagnostics": [] },
    });
    server.send(published).await;

    let snapshot = client
        .wait_for_diagnostics("a.rs", None, DEADLINE)
        .await
        .expect("wait");
    assert!(snapshot.is_some(), "the diagnostics were not read");
    timeout(DEADLINE, client.shutdown())
        .await
        .expect("the end must not wait for the server")
        .expect("shutdown");
}

#[tokio::test]
async fn many_requests_at_once_are_all_answered() {
    let (mut server, _client) = FakeServer::connect(64 * 1024);
    for id in 1..=200 {
        let request = json!({ "jsonrpc": "2.0", "id": id, "method": "client/registerCapability" });
        server.send(request).await;
    }
    for id in 1..=200 {
        let answer = timeout(DEADLINE, server.next_message())
            .await
            .expect("an answer in time")
            .expect("the connection must stay open");
        assert_eq!(answer["id"], id);
    }
}

#[tokio::test]
async fn a_cancelled_call_does_not_wait_for_the_server() {
    let (server, client) = FakeServer::connect(64 * 1024);
    let tool = tool_with_client(&server, &Arc::new(client));
    let (cancel, signal) = CancelSignal::channel();
    let both = async {
        tokio::join!(
            call(&tool, json!({ "op": "workspace_symbols" }), signal),
            async { cancel.send(true).expect("the call listens") },
        )
    };
    let (result, ()) = timeout(DEADLINE, both)
        .await
        .expect("the call must end before the timeout of its request");
    assert!(matches!(&result, Err(SdkError::Cancelled(_))), "{result:?}");
}

#[tokio::test]
async fn a_shutdown_wakes_up_everybody_who_waits() {
    let (_server, client) = FakeServer::connect(64 * 1024);
    let everybody = async {
        tokio::join!(
            client.workspace_symbols("a"),
            client.wait_for_diagnostics("a.rs", None, 2 * DEADLINE),
            client.shutdown(),
        )
    };
    let (symbols, diagnostics, shut_down) = timeout(DEADLINE, everybody)
        .await
        .expect("nobody may wait for the timeout of a request");
    assert!(
        matches!(&symbols, Err(LspError::TransportClosed(_))),
        "{symbols:?}"
    );
    diagnostics.expect_err("the connection has ended");
    shut_down.expect("shutdown");
}

#[tokio::test]
async fn a_document_is_opened_once_and_changed_after_that() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let open = async |file: &str, language: &str| {
        client
            .did_open(file, Some(language), String::new())
            .await
            .expect("open")
    };
    open("a.rs", "rust").await;
    open("a.rs", "rust").await;
    open("a.rs", "plaintext").await;
    client
        .did_change("b.rs", String::new(), Some(5))
        .await
        .expect("a version makes a change possible without `did_open`");
    client
        .did_change("b.rs", String::new(), Some(i64::MAX))
        .await
        .expect_err("servers read versions with 32 bits");
    client
        .did_change("b.rs", String::new(), None)
        .await
        .expect("the refused version does not count");
    drop(client);

    let mut sent = Vec::new();
    while let Some(message) = server.next_message().await {
        let method = message["method"].as_str().expect("method").to_owned();
        let version = message["params"]["textDocument"]["version"].as_i64();
        sent.push((method, version));
    }
    let expected = [
        ("textDocument/didOpen", Some(1)),
        ("textDocument/didChange", Some(2)),
        ("textDocument/didClose", None),
        ("textDocument/didOpen", Some(3)),
        ("textDocument/didOpen", Some(5)),
        ("textDocument/didChange", Some(6)),
    ];
    assert_eq!(
        sent,
        expected.map(|(method, version)| (method.to_owned(), version))
    );
}

#[tokio::test]
async fn a_document_that_was_not_sent_does_not_count_as_open() {
    let (_server, client) = FakeServer::connect(64 * 1024);
    let error = client
        .did_open("a.rs", None, "x".repeat(128 * 1024))
        .await
        .expect_err("larger than a frame");
    assert!(matches!(error, LspError::FrameTooLarge { .. }), "{error:?}");
    assert_eq!(
        client.document_version("a.rs").await.expect("version"),
        None
    );
}

#[tokio::test]
async fn failed_diagnostics_are_not_reported_as_none() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let (started, ()) = tokio::join!(
        client.initialize(),
        server.start(json!({ "diagnosticProvider": {} })),
    );
    started.expect("initialize");
    for answer in [
        json!({ "error": { "code": -32603, "message": "crashed" } }),
        json!({ "result": { "kind": "full", "items": [{ "message": "no range" }] } }),
    ] {
        let (diagnostics, ()) = tokio::join!(
            client.diagnostics(Some("a.rs")),
            server.answer("textDocument/diagnostic", answer),
        );
        assert!(diagnostics.is_err(), "{diagnostics:?}");
    }
}

#[tokio::test]
async fn diagnostics_of_an_older_version_are_marked() {
    // A server need not say which version a report is about.
    for names_version in [true, false] {
        let (mut server, client) = FakeServer::connect(64 * 1024);
        let client = Arc::new(client);
        let tool = tool_with_client(&server, &client);
        let run = async |args: Value| match call(&tool, args, CancelSignal::never())
            .await
            .expect("the call succeeds")
            .content_blocks
            .as_slice()
        {
            [ContentBlock::Text { text }] => text.clone(),
            other => panic!("expected text, got {other:?}"),
        };
        tokio::join!(
            run(json!({ "op": "did_open", "file": "a.rs", "text": "fn a() {}" })),
            server.start(json!({})),
        );
        let uri = path_to_file_uri(&server.workspace.path().join("a.rs"));
        let ask = json!({ "op": "diagnostics", "file": "a.rs" });
        for version in 1..=2 {
            let published = json!({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "uri": uri,
                    "version": names_version.then_some(version),
                    "diagnostics": [],
                },
            });
            server.send(published).await;
            client
                .wait_for_diagnostics("a.rs", Some(version), DEADLINE)
                .await
                .expect("wait")
                .expect("the diagnostics were sent");
            assert_eq!(run(ask.clone()).await, "No diagnostics.");

            run(json!({ "op": "did_change", "file": "a.rs", "text": "fn a( {}" })).await;
            let newer = version + 1;
            let outdated = run(ask.clone()).await;
            assert!(
                outdated.contains(&format!("not reported on version {newer} of `a.rs`")),
                "{outdated}"
            );
            assert!(!outdated.contains("No diagnostics."), "{outdated}");
        }
    }
}

#[test]
fn the_largest_position_can_be_shown() {
    let end = Position {
        line: u32::MAX,
        character: u32::MAX,
    };
    let diagnostic = Diagnostic {
        range: Range { start: end, end },
        severity: None,
        code: None,
        source: None,
        message: "at the end".to_owned(),
    };
    assert_eq!(
        diagnostic.format_line("a.rs"),
        "a.rs:4294967295:4294967295 [error] at the end"
    );
}

#[test]
fn diagnostics_ledger_clear_removes_entry_and_resets_deduplication_state() {
    let mut ledger = DiagnosticsLedger::new();
    let diag = Diagnostic {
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
        severity: Some(DiagnosticSeverity::Error),
        code: None,
        source: Some("mock".to_owned()),
        message: "syntax error".to_owned(),
    };

    let first = ledger.record(
        "file:///ws/a.rs".to_owned(),
        "a.rs".to_owned(),
        Some(1),
        vec![diag.clone()],
    );
    assert_eq!(first.fresh_messages.len(), 1);
    assert!(ledger.clear("file:///ws/a.rs"));
    assert!(!ledger.clear("file:///ws/a.rs"));
    assert!(ledger.get("file:///ws/a.rs").is_none());
    assert_eq!(
        ledger.all_snapshots(),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );

    let reopened = ledger.record(
        "file:///ws/a.rs".to_owned(),
        "a.rs".to_owned(),
        Some(2),
        vec![diag],
    );
    assert_eq!(
        reopened.fresh_messages.len(),
        1,
        "diagnostics after clear must be reported as fresh again"
    );
}

#[tokio::test]
async fn did_close_clears_diagnostics_and_rejects_late_pre_close_reports_across_reopen() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);
    let tool = tool_with_client(&server, &client);
    let uri = path_to_file_uri(&server.workspace.path().join("a.rs"));

    let (init_res, ()) = tokio::join!(client.initialize(), server.start(json!({})));
    init_res.expect("initialize");

    client
        .did_open("a.rs", Some("rust"), "fn broken() { ERROR }".to_owned())
        .await
        .expect("did_open");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    client
        .did_change("a.rs", "fn still_broken() { ERROR }".to_owned(), None)
        .await
        .expect("did_change");
    assert_eq!(
        server.next_message().await.expect("didChange")["method"],
        "textDocument/didChange"
    );

    let stale_error_diag = json!({
        "range": {
            "start": { "line": 0, "character": 0 },
            "end": { "line": 0, "character": 5 }
        },
        "severity": 1,
        "message": "pre-close error"
    });
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "version": 2,
                "diagnostics": [stale_error_diag]
            }
        }))
        .await;
    let snap_v2 = client
        .wait_for_diagnostics("a.rs", Some(2), DEADLINE)
        .await
        .expect("wait v2")
        .expect("v2 snapshot");
    assert_eq!(snap_v2.error_count, 1);

    let status_before = client.status().await;
    assert_eq!(status_before.open_document_count, 1);
    assert_eq!(status_before.tracked_diagnostic_files, 1);
    assert_eq!(status_before.total_errors, 1);

    // Closing removes the document from diagnostics ledger and status counts.
    assert!(client.did_close("a.rs").await.expect("did_close"));
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );
    assert_eq!(
        client.diagnostics(None).await.expect("all diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    let status_closed = client.status().await;
    assert_eq!(status_closed.open_document_count, 0);
    assert_eq!(status_closed.tracked_diagnostic_files, 0);
    assert_eq!(status_closed.total_errors, 0);
    assert_eq!(status_closed.total_warnings, 0);

    // Late in-flight pre-close publishDiagnostics at version 2 must be ignored while closed.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "version": 2,
                "diagnostics": [stale_error_diag]
            }
        }))
        .await;
    // Synchronize the reader loop via a benign request/response barrier.
    let (syms, ()) = tokio::join!(
        client.workspace_symbols(""),
        server.answer("workspace/symbol", json!({ "result": [] })),
    );
    syms.expect("barrier");
    assert_eq!(
        client
            .diagnostics(None)
            .await
            .expect("diagnostics remain empty"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );

    // Reopening uses a strictly monotonic version (3, not 1), fencing late pre-close reports.
    let reopened = client
        .did_open("a.rs", Some("rust"), "fn clean() {}".to_owned())
        .await
        .expect("reopen");
    assert_eq!(reopened.version, 3);
    let reopen_msg = server.next_message().await.expect("reopen didOpen");
    assert_eq!(reopen_msg["method"], "textDocument/didOpen");
    assert_eq!(reopen_msg["params"]["textDocument"]["version"], 3);

    // Another late pre-close v2 frame arriving after reopen must not satisfy wait_for_diagnostics
    // or be reported as current by LspTool or verified by LspWritethroughService.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "version": 2,
                "diagnostics": [stale_error_diag]
            }
        }))
        .await;
    let timed_out = client
        .wait_for_diagnostics("a.rs", Some(3), Duration::from_millis(80))
        .await
        .expect("wait times out without accepting stale v2");
    assert!(
        timed_out.is_none(),
        "stale v2 frame must not populate reopened v3 snapshot: {timed_out:?}"
    );

    let tool_out = call(
        &tool,
        json!({ "op": "diagnostics", "file": "a.rs" }),
        CancelSignal::never(),
    )
    .await
    .expect("tool diagnostics");
    assert_eq!(tool_out.details_json["error_count"], 0);

    // Once the server publishes diagnostics for version 3, wait and tool both see clean current state.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "version": 3,
                "diagnostics": []
            }
        }))
        .await;
    let snap_v3 = client
        .wait_for_diagnostics("a.rs", Some(3), DEADLINE)
        .await
        .expect("wait v3")
        .expect("v3 snapshot");
    assert_eq!(snap_v3.version, Some(3));
    assert_eq!(snap_v3.error_count, 0);

    let tool_clean = call(
        &tool,
        json!({ "op": "diagnostics", "file": "a.rs" }),
        CancelSignal::never(),
    )
    .await
    .expect("tool clean diagnostics");
    assert_eq!(
        tool_clean.content_blocks,
        vec![ContentBlock::Text {
            text: "No diagnostics.".to_owned()
        }]
    );
}

#[tokio::test]
async fn did_rename_files_clears_old_uri_diagnostics_for_open_and_unopened_files() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let old_open_uri = path_to_file_uri(&server.workspace.path().join("old_open.rs"));
    let old_unopened_uri = path_to_file_uri(&server.workspace.path().join("old_unopened.rs"));

    client
        .did_open("old_open.rs", Some("rust"), "fn broken() {}".to_owned())
        .await
        .expect("open");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": old_open_uri,
                "version": 1,
                "diagnostics": [{
                    "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 2 } },
                    "severity": 1,
                    "message": "open error"
                }]
            }
        }))
        .await;
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": old_unopened_uri,
                "diagnostics": [{
                    "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 2 } },
                    "severity": 2,
                    "message": "unopened warning"
                }]
            }
        }))
        .await;

    client
        .wait_for_diagnostics("old_open.rs", Some(1), DEADLINE)
        .await
        .expect("wait open")
        .expect("open diag");
    client
        .wait_for_diagnostics("old_unopened.rs", None, DEADLINE)
        .await
        .expect("wait unopened")
        .expect("unopened diag");

    let before = client.status().await;
    assert_eq!(before.tracked_diagnostic_files, 2);
    assert_eq!(before.total_errors, 1);
    assert_eq!(before.total_warnings, 1);

    client
        .did_rename_files("old_open.rs", "new_open.rs")
        .await
        .expect("rename open");
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );
    assert_eq!(
        server.next_message().await.expect("didRenameFiles")["method"],
        "workspace/didRenameFiles"
    );

    client
        .did_rename_files("old_unopened.rs", "new_unopened.rs")
        .await
        .expect("rename unopened");
    assert_eq!(
        server.next_message().await.expect("didRenameFiles")["method"],
        "workspace/didRenameFiles"
    );

    assert_eq!(
        client.diagnostics(None).await.expect("diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    let after = client.status().await;
    assert_eq!(after.open_document_count, 0);
    assert_eq!(after.tracked_diagnostic_files, 0);
    assert_eq!(after.total_errors, 0);
    assert_eq!(after.total_warnings, 0);
}

#[tokio::test]
async fn unversioned_pre_reopen_diagnostics_do_not_verify_reopened_writethrough() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);
    let uri = path_to_file_uri(&server.workspace.path().join("reopen.rs"));

    let (init_res, ()) = tokio::join!(client.initialize(), server.start(json!({})));
    init_res.expect("initialize");

    client
        .did_open("reopen.rs", Some("rust"), "fn bad() {}".to_owned())
        .await
        .expect("did_open");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    client
        .did_change("reopen.rs", "fn still_bad() {}".to_owned(), None)
        .await
        .expect("did_change");
    assert_eq!(
        server.next_message().await.expect("didChange")["method"],
        "textDocument/didChange"
    );

    assert!(client.did_close("reopen.rs").await.expect("did_close"));
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );

    // Late unversioned pre-close diagnostics arrive while the document is closed.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": [{
                    "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 4 } },
                    "severity": 1,
                    "message": "stale pre-close unversioned error"
                }]
            }
        }))
        .await;
    let (syms, ()) = tokio::join!(
        client.workspace_symbols(""),
        server.answer("workspace/symbol", json!({ "result": [] })),
    );
    syms.expect("barrier");

    // Reopening through writethrough without a post-reopen server report must NOT report the
    // stale pre-close unversioned error as verified.
    let service = LspWritethroughService::new(Arc::clone(&client));
    let outcome = service
        .format_and_diagnose_file(
            "reopen.rs",
            "fn clean() {}\n",
            Some(LspWritethroughOptions {
                enable_format: false,
                enable_diagnostics: true,
                diagnostics_timeout: Duration::from_millis(80),
                ..LspWritethroughOptions::default()
            }),
        )
        .await
        .expect("writethrough");
    assert_eq!(outcome.document_version, Some(3));
    assert!(!outcome.diagnostics_verified);
    assert_eq!(outcome.error_count, 0);
    assert_eq!(outcome.diagnostics, [] as [Diagnostic; 0]);

    let reopen_msg = server.next_message().await.expect("didOpen");
    assert_eq!(reopen_msg["method"], "textDocument/didOpen");
    assert_eq!(reopen_msg["params"]["textDocument"]["version"], 3);
    assert_eq!(
        server.next_message().await.expect("didSave")["method"],
        "textDocument/didSave"
    );
}

fn sample_error_diagnostic_json(message: &str) -> Value {
    json!({
        "range": {
            "start": { "line": 0, "character": 0 },
            "end": { "line": 0, "character": 5 }
        },
        "severity": 1,
        "message": message
    })
}

#[tokio::test]
async fn in_flight_pull_diagnostics_does_not_resurrect_after_did_close() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);

    let (init_res, ()) = tokio::join!(
        client.initialize(),
        server.start(json!({ "diagnosticProvider": {} })),
    );
    init_res.expect("initialize");

    client
        .did_open(
            "closed_pull.rs",
            Some("rust"),
            "fn bad() { ERROR }".to_owned(),
        )
        .await
        .expect("did_open");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );

    let pull_client = Arc::clone(&client);
    let pull_task =
        tokio::spawn(async move { pull_client.diagnostics(Some("closed_pull.rs")).await });
    let pull_req = server.next_message().await.expect("pull request");
    assert_eq!(pull_req["method"], "textDocument/diagnostic");

    // Close the document while textDocument/diagnostic is in flight.
    assert!(client.did_close("closed_pull.rs").await.expect("did_close"));
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );

    // Delayed server reply for the pre-close pull must not resurrect ledger entries.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": pull_req["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("stale pre-close pull error")]
            }
        }))
        .await;

    let pulled = pull_task
        .await
        .expect("pull task join")
        .expect("pull returns cleanly");
    assert_eq!(pulled, [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]);
    assert_eq!(
        client.diagnostics(None).await.expect("all diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    let status = client.status().await;
    assert_eq!(status.open_document_count, 0);
    assert_eq!(status.tracked_diagnostic_files, 0);
    assert_eq!(status.total_errors, 0);

    // Querying the closed non-disk URI again returns empty without issuing a pull RPC.
    assert_eq!(
        client
            .diagnostics(Some("closed_pull.rs"))
            .await
            .expect("closed diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
}

#[tokio::test]
async fn in_flight_pull_diagnostics_does_not_resurrect_after_disk_deletion_reconcile() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);
    let file_path = server.workspace.path().join("deleted_pull.rs");
    std::fs::write(&file_path, "fn bad() { ERROR }\n").expect("write deleted_pull.rs");

    let (init_res, ()) = tokio::join!(
        client.initialize(),
        server.start(json!({ "diagnosticProvider": {} })),
    );
    init_res.expect("initialize");

    let pull_client = Arc::clone(&client);
    let pull_task =
        tokio::spawn(async move { pull_client.diagnostics(Some("deleted_pull.rs")).await });
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    let pull_req = server.next_message().await.expect("pull request");
    assert_eq!(pull_req["method"], "textDocument/diagnostic");

    // Delete the file from disk and reconcile while the pull RPC is in flight.
    std::fs::remove_file(&file_path).expect("remove deleted_pull.rs");
    assert_eq!(
        client
            .reconcile_file_from_disk("deleted_pull.rs")
            .await
            .expect("reconcile"),
        ReconcileOutcome::Closed
    );
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": pull_req["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("deleted file pull error")]
            }
        }))
        .await;

    let pulled = pull_task
        .await
        .expect("pull task join")
        .expect("pull returns cleanly");
    assert_eq!(pulled, [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]);
    assert_eq!(
        client.diagnostics(None).await.expect("all diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    let status = client.status().await;
    assert_eq!(status.open_document_count, 0);
    assert_eq!(status.tracked_diagnostic_files, 0);
    assert_eq!(status.total_errors, 0);
}

#[tokio::test]
async fn in_flight_pull_diagnostics_does_not_resurrect_after_did_rename_files() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);

    let (init_res, ()) = tokio::join!(
        client.initialize(),
        server.start(json!({ "diagnosticProvider": {} })),
    );
    init_res.expect("initialize");

    // Open document renamed while pull diagnostics is in flight.
    client
        .did_open("old_open_pull.rs", Some("rust"), "fn bad() {}".to_owned())
        .await
        .expect("did_open");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );

    let pull_open_client = Arc::clone(&client);
    let pull_open =
        tokio::spawn(async move { pull_open_client.diagnostics(Some("old_open_pull.rs")).await });
    let open_req = server.next_message().await.expect("open pull request");
    assert_eq!(open_req["method"], "textDocument/diagnostic");

    client
        .did_rename_files("old_open_pull.rs", "new_open_pull.rs")
        .await
        .expect("rename open");
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );
    assert_eq!(
        server.next_message().await.expect("didRenameFiles")["method"],
        "workspace/didRenameFiles"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": open_req["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("renamed open pull error")]
            }
        }))
        .await;
    assert_eq!(
        pull_open.await.expect("join").expect("open pull"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );

    // Unopened document renamed while pull diagnostics is in flight.
    let pull_unopened_client = Arc::clone(&client);
    let pull_unopened = tokio::spawn(async move {
        pull_unopened_client
            .diagnostics(Some("old_unopened_pull.rs"))
            .await
    });
    let unopened_req = server.next_message().await.expect("unopened pull request");
    assert_eq!(unopened_req["method"], "textDocument/diagnostic");

    client
        .did_rename_files("old_unopened_pull.rs", "new_unopened_pull.rs")
        .await
        .expect("rename unopened");
    assert_eq!(
        server.next_message().await.expect("didRenameFiles")["method"],
        "workspace/didRenameFiles"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": unopened_req["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("renamed unopened pull error")]
            }
        }))
        .await;
    assert_eq!(
        pull_unopened.await.expect("join").expect("unopened pull"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );

    assert_eq!(
        client.diagnostics(None).await.expect("all diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    let status = client.status().await;
    assert_eq!(status.tracked_diagnostic_files, 0);
    assert_eq!(status.total_errors, 0);
}

#[tokio::test]
async fn in_flight_pull_diagnostics_does_not_overwrite_newer_version_or_reopen() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);
    let bumped_uri = path_to_file_uri(&server.workspace.path().join("bumped.rs"));

    let (init_res, ()) = tokio::join!(
        client.initialize(),
        server.start(json!({ "diagnosticProvider": {} })),
    );
    init_res.expect("initialize");

    // 1. Version bump with newer v2 diagnostics already recorded: stale v1 pull must not overwrite v2.
    client
        .did_open("bumped.rs", Some("rust"), "fn bad() { ERROR }".to_owned())
        .await
        .expect("did_open");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );

    let pull_v1_client = Arc::clone(&client);
    let pull_v1 = tokio::spawn(async move { pull_v1_client.diagnostics(Some("bumped.rs")).await });
    let req_v1 = server.next_message().await.expect("v1 pull request");
    assert_eq!(req_v1["method"], "textDocument/diagnostic");

    client
        .did_change("bumped.rs", "fn clean() {}".to_owned(), None)
        .await
        .expect("did_change v2");
    assert_eq!(
        server.next_message().await.expect("didChange")["method"],
        "textDocument/didChange"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": bumped_uri,
                "version": 2,
                "diagnostics": []
            }
        }))
        .await;
    let snap_v2 = client
        .wait_for_diagnostics("bumped.rs", Some(2), DEADLINE)
        .await
        .expect("wait v2")
        .expect("v2 snapshot");
    assert_eq!(snap_v2.version, Some(2));
    assert_eq!(snap_v2.error_count, 0);

    // Delayed stale v1 pull reply arrives after v2 is already recorded.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": req_v1["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("stale v1 pull error")]
            }
        }))
        .await;
    let pulled_v1 = pull_v1.await.expect("join v1").expect("v1 ok");
    assert_eq!(pulled_v1, vec![snap_v2.clone()]);

    let all_after_bump = client.diagnostics(None).await.expect("all diagnostics");
    assert_eq!(all_after_bump, vec![snap_v2]);
    assert_eq!(client.status().await.total_errors, 0);

    // 2. Version bump before v2 reports: stale v1 pull must not pollute ledger at a higher update_seq.
    client
        .did_open("pending_v2.rs", Some("rust"), "fn bad() {}".to_owned())
        .await
        .expect("did_open pending_v2");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    let pull_pending_client = Arc::clone(&client);
    let pull_pending =
        tokio::spawn(async move { pull_pending_client.diagnostics(Some("pending_v2.rs")).await });
    let req_pending = server.next_message().await.expect("pending pull");
    assert_eq!(req_pending["method"], "textDocument/diagnostic");

    client
        .did_change("pending_v2.rs", "fn clean() {}".to_owned(), None)
        .await
        .expect("did_change pending_v2");
    assert_eq!(
        server.next_message().await.expect("didChange")["method"],
        "textDocument/didChange"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": req_pending["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("stale pending v1 error")]
            }
        }))
        .await;
    assert_eq!(
        pull_pending.await.expect("join pending").expect("ok"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    assert_eq!(client.status().await.total_errors, 0);

    // 3. Close + reopen while v1 pull is in flight: stale v1 pull must not pollute reopened v2.
    client
        .did_open("reopened_pull.rs", Some("rust"), "fn bad() {}".to_owned())
        .await
        .expect("did_open reopened_pull");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    let pull_reopen_client = Arc::clone(&client);
    let pull_reopen = tokio::spawn(async move {
        pull_reopen_client
            .diagnostics(Some("reopened_pull.rs"))
            .await
    });
    let req_reopen = server.next_message().await.expect("reopen pull");
    assert_eq!(req_reopen["method"], "textDocument/diagnostic");

    assert!(client.did_close("reopened_pull.rs").await.expect("close"));
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );
    let reopened = client
        .did_open("reopened_pull.rs", Some("rust"), "fn clean() {}".to_owned())
        .await
        .expect("reopen");
    assert_eq!(reopened.version, 2);
    assert_eq!(
        server.next_message().await.expect("reopen didOpen")["method"],
        "textDocument/didOpen"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": req_reopen["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("pre-close v1 error")]
            }
        }))
        .await;
    assert_eq!(
        pull_reopen.await.expect("join reopen").expect("ok"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    assert_eq!(client.status().await.total_errors, 0);
}

#[tokio::test]
async fn pull_diagnostics_server_rpc_fallback_gates_closed_and_superseded_snapshots() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);

    let (init_res, ()) = tokio::join!(
        client.initialize(),
        server.start(json!({ "diagnosticProvider": {} })),
    );
    init_res.expect("initialize");

    // A. Valid live published snapshot still serves as ServerRpc fallback while doc stays at v1.
    let ok_uri = path_to_file_uri(&server.workspace.path().join("ok_fallback.rs"));
    client
        .did_open("ok_fallback.rs", Some("rust"), "fn warn() {}".to_owned())
        .await
        .expect("did_open");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": ok_uri,
                "version": 1,
                "diagnostics": [{
                    "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 3 } },
                    "severity": 2,
                    "message": "live warning"
                }]
            }
        }))
        .await;
    client
        .wait_for_diagnostics("ok_fallback.rs", Some(1), DEADLINE)
        .await
        .expect("wait ok_fallback")
        .expect("ok_fallback snap");

    let (ok_fallback, ()) = tokio::join!(
        client.diagnostics(Some("ok_fallback.rs")),
        server.answer(
            "textDocument/diagnostic",
            json!({ "error": { "code": -32802, "message": "server busy" } }),
        ),
    );
    let ok_fallback = ok_fallback.expect("valid published fallback succeeds");
    assert_eq!(ok_fallback.len(), 1);
    assert_eq!(ok_fallback[0].warning_count, 1);
    assert_eq!(ok_fallback[0].version, Some(1));

    // B. Concurrent did_close while pull RPC is in flight must fence the stale pre-close fallback.
    let closed_uri = path_to_file_uri(&server.workspace.path().join("closed_fallback.rs"));
    client
        .did_open("closed_fallback.rs", Some("rust"), "fn bad() {}".to_owned())
        .await
        .expect("did_open closed_fallback");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": closed_uri,
                "version": 1,
                "diagnostics": [sample_error_diagnostic_json("pre-close published error")]
            }
        }))
        .await;
    client
        .wait_for_diagnostics("closed_fallback.rs", Some(1), DEADLINE)
        .await
        .expect("wait closed_fallback")
        .expect("closed_fallback snap");

    let closed_pull_client = Arc::clone(&client);
    let closed_pull = tokio::spawn(async move {
        closed_pull_client
            .diagnostics(Some("closed_fallback.rs"))
            .await
    });
    let closed_req = server.next_message().await.expect("closed pull req");
    assert_eq!(closed_req["method"], "textDocument/diagnostic");

    assert!(client.did_close("closed_fallback.rs").await.expect("close"));
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": closed_req["id"],
            "error": { "code": -32802, "message": "document closed" }
        }))
        .await;
    let closed_err = closed_pull
        .await
        .expect("join closed_pull")
        .expect_err("closed document must not fall back to stale pre-close snapshot");
    assert!(matches!(
        closed_err,
        LspError::ServerRpc { code: -32802, .. }
    ));
    assert_eq!(client.status().await.total_errors, 0);

    // C1. Concurrent version bump without v2 report must not fall back to stale v1 snapshot.
    let stale_uri = path_to_file_uri(&server.workspace.path().join("stale_fallback.rs"));
    client
        .did_open("stale_fallback.rs", Some("rust"), "fn bad() {}".to_owned())
        .await
        .expect("did_open stale_fallback");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": stale_uri,
                "version": 1,
                "diagnostics": [sample_error_diagnostic_json("stale v1 published error")]
            }
        }))
        .await;
    client
        .wait_for_diagnostics("stale_fallback.rs", Some(1), DEADLINE)
        .await
        .expect("wait stale_fallback")
        .expect("stale_fallback snap");

    let stale_pull_client = Arc::clone(&client);
    let stale_pull = tokio::spawn(async move {
        stale_pull_client
            .diagnostics(Some("stale_fallback.rs"))
            .await
    });
    let stale_req = server.next_message().await.expect("stale pull req");
    assert_eq!(stale_req["method"], "textDocument/diagnostic");

    client
        .did_change("stale_fallback.rs", "fn clean() {}".to_owned(), None)
        .await
        .expect("did_change v2");
    assert_eq!(
        server.next_message().await.expect("didChange")["method"],
        "textDocument/didChange"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": stale_req["id"],
            "error": { "code": -32801, "message": "content modified" }
        }))
        .await;
    let stale_err = stale_pull
        .await
        .expect("join stale_pull")
        .expect_err("superseded v1 pull must not fall back to stale v1 snapshot");
    assert!(matches!(
        stale_err,
        LspError::ServerRpc { code: -32801, .. }
    ));

    // C2. Concurrent version bump WITH fresh v2 published diagnostics returns the live v2 snapshot.
    let fresh_uri = path_to_file_uri(&server.workspace.path().join("fresh_fallback.rs"));
    client
        .did_open("fresh_fallback.rs", Some("rust"), "fn bad() {}".to_owned())
        .await
        .expect("did_open fresh_fallback");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": fresh_uri,
                "version": 1,
                "diagnostics": [sample_error_diagnostic_json("old v1 error")]
            }
        }))
        .await;
    client
        .wait_for_diagnostics("fresh_fallback.rs", Some(1), DEADLINE)
        .await
        .expect("wait fresh v1")
        .expect("fresh v1 snap");

    let fresh_pull_client = Arc::clone(&client);
    let fresh_pull = tokio::spawn(async move {
        fresh_pull_client
            .diagnostics(Some("fresh_fallback.rs"))
            .await
    });
    let fresh_req = server.next_message().await.expect("fresh pull req");
    assert_eq!(fresh_req["method"], "textDocument/diagnostic");

    client
        .did_change("fresh_fallback.rs", "fn clean() {}".to_owned(), None)
        .await
        .expect("did_change fresh v2");
    assert_eq!(
        server.next_message().await.expect("didChange")["method"],
        "textDocument/didChange"
    );
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": fresh_uri,
                "version": 2,
                "diagnostics": []
            }
        }))
        .await;
    client
        .wait_for_diagnostics("fresh_fallback.rs", Some(2), DEADLINE)
        .await
        .expect("wait fresh v2")
        .expect("fresh v2 snap");

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": fresh_req["id"],
            "error": { "code": -32801, "message": "content modified" }
        }))
        .await;
    let fresh_snapshots = fresh_pull
        .await
        .expect("join fresh_pull")
        .expect("fresh v2 fallback succeeds");
    assert_eq!(fresh_snapshots.len(), 1);
    assert_eq!(fresh_snapshots[0].version, Some(2));
    assert_eq!(fresh_snapshots[0].error_count, 0);

    // D. Unopened file renamed while pull RPC is in flight must fence pre-rename published fallback.
    let renamed_unopened_uri =
        path_to_file_uri(&server.workspace.path().join("renamed_unopened_fallback.rs"));
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": renamed_unopened_uri,
                "diagnostics": [sample_error_diagnostic_json("pre-rename unopened error")]
            }
        }))
        .await;
    client
        .wait_for_diagnostics("renamed_unopened_fallback.rs", None, DEADLINE)
        .await
        .expect("wait renamed_unopened")
        .expect("renamed_unopened snap");

    let renamed_pull_client = Arc::clone(&client);
    let renamed_pull = tokio::spawn(async move {
        renamed_pull_client
            .diagnostics(Some("renamed_unopened_fallback.rs"))
            .await
    });
    let renamed_req = server.next_message().await.expect("renamed pull req");
    assert_eq!(renamed_req["method"], "textDocument/diagnostic");

    client
        .did_rename_files("renamed_unopened_fallback.rs", "renamed_unopened_dest.rs")
        .await
        .expect("rename unopened");
    assert_eq!(
        server.next_message().await.expect("didRenameFiles")["method"],
        "workspace/didRenameFiles"
    );

    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": renamed_req["id"],
            "error": { "code": -32802, "message": "renamed" }
        }))
        .await;
    let renamed_err = renamed_pull
        .await
        .expect("join renamed_pull")
        .expect_err("renamed unopened file must not fall back to pre-rename snapshot");
    assert!(matches!(
        renamed_err,
        LspError::ServerRpc { code: -32802, .. }
    ));
}

#[tokio::test]
async fn in_flight_unopened_pull_diagnostics_does_not_mark_concurrent_did_open_as_reported() {
    let (mut server, client) = FakeServer::connect(64 * 1024);
    let client = Arc::new(client);

    let (init_res, ()) = tokio::join!(
        client.initialize(),
        server.start(json!({ "diagnosticProvider": {} })),
    );
    init_res.expect("initialize");

    // Start pull diagnostics for an unopened URI (`request_version == None`).
    let pull_client = Arc::clone(&client);
    let pull_task =
        tokio::spawn(async move { pull_client.diagnostics(Some("opened_mid_pull.rs")).await });
    let pull_req = server.next_message().await.expect("unopened pull request");
    assert_eq!(pull_req["method"], "textDocument/diagnostic");

    // Open the document at v1 while the pre-open pull RPC is in flight.
    let opened = client
        .did_open(
            "opened_mid_pull.rs",
            Some("rust"),
            "fn clean() {}".to_owned(),
        )
        .await
        .expect("did_open");
    assert_eq!(opened.version, 1);
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );

    // Delayed pre-open pull reply must not be recorded as a fresh report for v1.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": pull_req["id"],
            "result": {
                "kind": "full",
                "items": [sample_error_diagnostic_json("pre-open stale error")]
            }
        }))
        .await;
    let pulled = pull_task.await.expect("join").expect("ok");
    assert_eq!(pulled, [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]);
    assert_eq!(
        client.diagnostics(None).await.expect("all diagnostics"),
        [] as [oms_tool_lsp::FileDiagnosticsSnapshot; 0]
    );
    assert_eq!(client.status().await.total_errors, 0);
}

#[tokio::test]
async fn unversioned_publish_diagnostics_is_fenced_after_close_and_rename_until_reopened() {
    let (mut server, client) = FakeServer::connect(64 * 1024);

    let (init_res, ()) = tokio::join!(client.initialize(), server.start(json!({})));
    init_res.expect("initialize");

    let closed_uri = path_to_file_uri(&server.workspace.path().join("closed_unversioned.rs"));
    let renamed_uri = path_to_file_uri(&server.workspace.path().join("renamed_unversioned.rs"));
    let canary_uri = path_to_file_uri(&server.workspace.path().join("canary.rs"));

    // 1. Open and close `closed_unversioned.rs`.
    client
        .did_open(
            "closed_unversioned.rs",
            Some("rust"),
            "fn bad() {}".to_owned(),
        )
        .await
        .expect("did_open closed_unversioned");
    assert_eq!(
        server.next_message().await.expect("didOpen")["method"],
        "textDocument/didOpen"
    );
    client
        .did_close("closed_unversioned.rs")
        .await
        .expect("did_close");
    assert_eq!(
        server.next_message().await.expect("didClose")["method"],
        "textDocument/didClose"
    );

    // 2. Rename away an unopened file `renamed_unversioned.rs`.
    client
        .did_rename_files("renamed_unversioned.rs", "moved_unversioned.rs")
        .await
        .expect("did_rename_files");
    assert_eq!(
        server.next_message().await.expect("didRenameFiles")["method"],
        "workspace/didRenameFiles"
    );

    // 3. Server sends late UNVERSIONED `publishDiagnostics` (no `version` field!) for both
    //    the closed and renamed URIs, followed by a canary notification to synchronize reader.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": closed_uri,
                "diagnostics": [sample_error_diagnostic_json("stale unversioned closed error")]
            }
        }))
        .await;
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": renamed_uri,
                "diagnostics": [sample_error_diagnostic_json("stale unversioned renamed error")]
            }
        }))
        .await;
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": canary_uri,
                "diagnostics": []
            }
        }))
        .await;

    client
        .wait_for_diagnostics("canary.rs", None, DEADLINE)
        .await
        .expect("wait canary")
        .expect("canary snap");

    // Neither `diagnostics(None)` nor `status()` may resurrect closed/renamed stale errors!
    let all = client.diagnostics(None).await.expect("all diagnostics");
    assert_eq!(all.len(), 1, "only canary should be tracked: {all:?}");
    assert_eq!(all[0].relative_path, "canary.rs");
    let status = client.status().await;
    assert_eq!(status.tracked_diagnostic_files, 1);
    assert_eq!(status.total_errors, 0);

    // 4. Reopening `closed_unversioned.rs` at v2 lifts the unversioned fence so fresh
    //    unversioned diagnostics are accepted again, while stale versioned `<= 1` remain fenced.
    let reopened = client
        .did_open(
            "closed_unversioned.rs",
            Some("rust"),
            "fn reopened() {}".to_owned(),
        )
        .await
        .expect("reopen");
    assert_eq!(reopened.version, 2);
    assert_eq!(
        server.next_message().await.expect("reopen didOpen")["method"],
        "textDocument/didOpen"
    );

    // Version 1 (<= closed floor 1) is STILL fenced.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": closed_uri,
                "version": 1,
                "diagnostics": [sample_error_diagnostic_json("stale v1 after reopen")]
            }
        }))
        .await;
    // Fresh unversioned report after reopen IS accepted.
    server
        .send(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": closed_uri,
                "diagnostics": [sample_error_diagnostic_json("fresh unversioned after reopen")]
            }
        }))
        .await;

    let snap = client
        .wait_for_diagnostics("closed_unversioned.rs", Some(2), DEADLINE)
        .await
        .expect("wait reopened")
        .expect("reopened snap");
    assert_eq!(snap.version, None);
    assert_eq!(snap.error_count, 1);
    assert_eq!(
        snap.diagnostics[0].message,
        "fresh unversioned after reopen"
    );
}
