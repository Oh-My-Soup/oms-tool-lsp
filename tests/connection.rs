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
    WorkspaceRoot, path_to_file_uri, read_lsp_frame, write_lsp_frame,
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
