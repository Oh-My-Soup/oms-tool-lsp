//! What the client sends and how it waits, with a language server that the test plays itself.

#![forbid(unsafe_code)]

use std::time::Duration;

use oms_tool_lsp::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, LspClientConfig, LspError, LspMuxClient,
    WorkspaceRoot, path_to_file_uri, read_lsp_frame, write_lsp_frame,
};
use serde_json::{Value, json};
use tokio::{
    io::{BufReader, DuplexStream, duplex},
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
        let workspace = tempfile::tempdir().expect("tempdir");
        let (client_writer, input) = duplex(input_buffer);
        let (output, client_reader) = duplex(64 * 1024);
        let mut config = LspClientConfig::for_workspace(workspace.path());
        config.max_frame_bytes = 64 * 1024;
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
}

#[tokio::test]
async fn nothing_is_sent_after_half_a_message() {
    let (mut server, client) = FakeServer::connect(16);
    timeout(
        Duration::ZERO,
        client.did_open("a.rs", None, "fn a() {}".to_owned()),
    )
    .await
    .expect_err("the message does not fit in the pipe");

    let error = client.workspace_symbols("a").await;
    assert!(
        matches!(&error, Err(LspError::TransportClosed(_))),
        "{error:?}"
    );
    assert_eq!(server.next_message().await, None);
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
