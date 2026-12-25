//! The connection to a language server: frames in both directions, who waits for which answer, and
//! the diagnostics that the server publishes.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    sync::{
        Notify,
        mpsc::{self, error::SendTimeoutError},
        oneshot,
    },
};

use crate::{
    error::LspError,
    framing::{encode_lsp_frame, read_lsp_frame, write_encoded_frame},
    types::{DiagnosticsLedger, PublishDiagnosticsParams},
    uri::WorkspaceRoot,
};

/// Answers to requests of the server that may wait to be sent. While there are more, nothing is read
/// from the server.
const MAX_QUEUED_REPLIES: usize = 64;

/// Messages of calls that may wait to be written. Further calls wait until there is room.
const MAX_QUEUED_MESSAGES: usize = 64;

/// How long the server may take to read an answer when [`MAX_QUEUED_REPLIES`] are waiting. After that
/// it counts as one that does not read its input. Many requests at once are no fault.
const FULL_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum distinct closed document URIs whose version floors are stored individually before
/// folding the lowest closed version into a monotonic fallback floor.
const MAX_TRACKED_CLOSED_VERSIONS: usize = 4096;

/// Per-URI closed-document fencing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClosedEntry {
    floor: i64,
    closed: bool,
}

/// Bounded per-URI version floor tracker preserving monotonic document versions across close/reopen
/// and fencing both versioned and unversioned late diagnostics while a URI remains closed.
#[derive(Debug, Default)]
struct ClosedVersionTracker {
    per_uri: BTreeMap<String, ClosedEntry>,
    evicted_max_version: i64,
}

impl ClosedVersionTracker {
    fn record_closed(&mut self, uri: &str, version: i64) {
        let floored = version.max(self.evicted_max_version);
        if let Some(existing) = self.per_uri.get_mut(uri) {
            existing.floor = existing.floor.max(floored);
            existing.closed = true;
            return;
        }
        let entry = ClosedEntry {
            floor: floored,
            closed: true,
        };
        if self.per_uri.len() < MAX_TRACKED_CLOSED_VERSIONS {
            self.per_uri.insert(uri.to_owned(), entry);
            return;
        }
        // Prefer evicting an already-reopened entry (lowest floor) before a currently closed entry.
        let evict_candidate = self
            .per_uri
            .iter()
            .filter(|(_, item)| !item.closed)
            .min_by_key(|(_, item)| item.floor)
            .or_else(|| self.per_uri.iter().min_by_key(|(_, item)| item.floor))
            .map(|(key, item)| (key.clone(), *item));
        if let Some((min_uri, min_entry)) = evict_candidate {
            if min_entry.closed && floored <= min_entry.floor {
                self.evicted_max_version = self.evicted_max_version.max(floored);
            } else {
                self.per_uri.remove(&min_uri);
                self.evicted_max_version = self.evicted_max_version.max(min_entry.floor);
                self.per_uri.insert(uri.to_owned(), entry);
            }
        } else {
            self.evicted_max_version = self.evicted_max_version.max(floored);
        }
    }

    fn mark_reopened(&mut self, uri: &str) {
        if let Some(existing) = self.per_uri.get_mut(uri) {
            existing.closed = false;
        }
    }

    fn reopen_version_floor(&self, uri: &str) -> i64 {
        self.per_uri
            .get(uri)
            .map_or(0, |entry| entry.floor)
            .max(self.evicted_max_version)
    }

    fn explicit_closed_version(&self, uri: &str) -> Option<i64> {
        self.per_uri.get(uri).map(|entry| entry.floor)
    }

    fn is_currently_closed(&self, uri: &str) -> bool {
        self.per_uri.get(uri).is_some_and(|entry| entry.closed)
    }
}

/// Synchronized diagnostic ledger plus closed-document version floors.
pub(super) struct DiagnosticsState {
    pub(super) ledger: DiagnosticsLedger,
    closed_versions: ClosedVersionTracker,
}

impl DiagnosticsState {
    /// Explicit closed-document version floor for `uri`, if previously closed or renamed away.
    pub(super) fn explicit_closed_version(&self, uri: &str) -> Option<i64> {
        self.closed_versions.explicit_closed_version(uri)
    }
}

pub(super) type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;

type Answer = Result<Value, LspError>;

/// Why the connection ended.
#[derive(Debug, Clone)]
pub(super) enum ConnectionFault {
    FrameTooLarge {
        content_length: u64,
        max_frame_bytes: usize,
    },
    HeaderTooLarge {
        max_header_bytes: usize,
    },
    Framing(String),
    Closed(String),
}

impl ConnectionFault {
    fn to_error(&self) -> LspError {
        match self {
            Self::FrameTooLarge {
                content_length,
                max_frame_bytes,
            } => LspError::FrameTooLarge {
                content_length: *content_length,
                max_frame_bytes: *max_frame_bytes,
            },
            Self::HeaderTooLarge { max_header_bytes } => LspError::HeaderTooLarge {
                max_header_bytes: *max_header_bytes,
            },
            Self::Framing(msg) => LspError::Framing(msg.clone()),
            Self::Closed(msg) => LspError::TransportClosed(msg.clone()),
        }
    }

    fn from_error(err: &LspError) -> Self {
        match err {
            LspError::FrameTooLarge {
                content_length,
                max_frame_bytes,
            } => Self::FrameTooLarge {
                content_length: *content_length,
                max_frame_bytes: *max_frame_bytes,
            },
            LspError::HeaderTooLarge { max_header_bytes } => Self::HeaderTooLarge {
                max_header_bytes: *max_header_bytes,
            },
            LspError::Framing(msg) => Self::Framing(msg.clone()),
            LspError::TransportClosed(msg) => Self::Closed(msg.clone()),
            other => Self::Closed(other.to_string()),
        }
    }
}

/// A message for the server. It is written to its end even if the call that sent it is cancelled,
/// because the server would take the next message for the rest of it.
pub(super) struct Outgoing {
    frame: Vec<u8>,
    /// How long the server may take to read it.
    timeout: Duration,
    /// Told when all of it was written. Dropped if the pipe is closed before that.
    written: oneshot::Sender<()>,
}

/// A message that will be written, whether somebody waits for that or not.
pub(super) struct QueuedMessage<'a> {
    connection: &'a Connection,
    written: oneshot::Receiver<()>,
    /// How long sending it may take, with the wait for room in the queue.
    timeout: Duration,
    started: Instant,
    /// `DiagnosticsLedger::update_seq` captured atomically when the message entered the send queue.
    reports_before: u64,
}

impl QueuedMessage<'_> {
    /// Ledger sequence counter captured when this message entered the outgoing queue.
    pub(super) const fn reports_before(&self) -> u64 {
        self.reports_before
    }

    /// Wait until it is written, for the rest of its time.
    pub(super) async fn written(self, method: &str) -> Result<(), LspError> {
        let left = self.timeout.saturating_sub(self.started.elapsed());
        let written = async {
            match self.written.await {
                Ok(()) => Ok(()),
                Err(_closed) => Err(self.connection.end_reason().await),
            }
        };
        tokio::time::timeout(left, written)
            .await
            .unwrap_or_else(|_elapsed| Err(timeout_error(method, self.timeout)))
    }
}

/// Write messages and replies one after the other. This ends, and closes the pipe, if one of them
/// cannot be written completely. `reply_timeout` is how long the server may take to read a reply.
async fn write_messages(
    mut pipe: BoxAsyncWrite,
    mut messages: mpsc::Receiver<Outgoing>,
    mut replies: mpsc::Receiver<Vec<u8>>,
    reply_timeout: Duration,
) -> Result<(), LspError> {
    loop {
        tokio::select! {
            Some(frame) = replies.recv() => write_in_time(&mut pipe, &frame, reply_timeout).await?,
            Some(message) = messages.recv() => {
                write_in_time(&mut pipe, &message.frame, message.timeout).await?;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the call may have been cancelled, and then nobody waits for this"
                )]
                let _ = message.written.send(());
            }
            else => return Ok(()),
        }
    }
}

/// The only way to write to the server, so that no write can wait without an end.
async fn write_in_time(
    pipe: &mut BoxAsyncWrite,
    frame: &[u8],
    timeout: Duration,
) -> Result<(), LspError> {
    tokio::time::timeout(timeout, write_encoded_frame(pipe, frame))
        .await
        .unwrap_or_else(|_elapsed| {
            Err(LspError::TransportClosed(format!(
                "the server did not read its input for {} ms",
                timeout.as_millis()
            )))
        })
}

pub(super) struct Connection {
    workspace: WorkspaceRoot,
    /// Read by [`write_messages`]. Closed together with the pipe.
    messages: mpsc::Sender<Outgoing>,
    max_frame_bytes: usize,
    /// The requests without an answer, by their ID.
    pending: Mutex<HashMap<u64, oneshot::Sender<Answer>>>,
    diagnostics: Mutex<DiagnosticsState>,
    /// Notified after new diagnostics and at the end of the connection.
    pub(super) changed: Notify,
    /// Set once, when the connection ends.
    fault: OnceLock<ConnectionFault>,
    next_id: AtomicU64,
}

impl Connection {
    /// The connection, and the messages that [`Self::run`] has to write.
    pub(super) fn new(
        workspace: WorkspaceRoot,
        max_frame_bytes: usize,
    ) -> (Self, mpsc::Receiver<Outgoing>) {
        let (messages, queued_messages) = mpsc::channel(MAX_QUEUED_MESSAGES);
        let connection = Self {
            workspace,
            messages,
            max_frame_bytes,
            pending: Mutex::new(HashMap::new()),
            diagnostics: Mutex::new(DiagnosticsState {
                ledger: DiagnosticsLedger::new(),
                closed_versions: ClosedVersionTracker::default(),
            }),
            changed: Notify::new(),
            fault: OnceLock::new(),
            next_id: AtomicU64::new(1),
        };
        (connection, queued_messages)
    }

    fn lock_pending(&self) -> MutexGuard<'_, HashMap<u64, oneshot::Sender<Answer>>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn lock_diagnostics(&self) -> MutexGuard<'_, DiagnosticsState> {
        self.diagnostics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Highest closed document version floor for `uri`, ensuring reopened versions stay monotonic.
    pub(super) fn closed_version_floor(&self, uri: &str) -> i64 {
        self.lock_diagnostics()
            .closed_versions
            .reopen_version_floor(uri)
    }

    /// Clear `uri` from the diagnostics ledger and fence its closed version against late frames.
    pub(super) fn record_document_closed(&self, uri: &str, version: i64) {
        let mut state = self.lock_diagnostics();
        state.ledger.clear(uri);
        state.closed_versions.record_closed(uri, version);
    }

    /// Remove any tracked diagnostics for `uri` and fence the URI against late pull responses
    /// (for example after a file is renamed away).
    pub(super) fn clear_diagnostics(&self, uri: &str) {
        let mut state = self.lock_diagnostics();
        state.ledger.clear(uri);
        state.closed_versions.record_closed(uri, 0);
    }

    /// Clear stale pre-open diagnostics for `uri` whose sequence is at or before `max_seq`, and
    /// un-fence unversioned `publishDiagnostics` now that `uri` has been explicitly reopened
    /// (preserving the monotonic closed version floor for older versioned notifications).
    pub(super) fn record_document_opened(&self, uri: &str, max_seq: u64) {
        let mut state = self.lock_diagnostics();
        state.ledger.clear_if_at_or_before(uri, max_seq);
        state.closed_versions.mark_reopened(uri);
    }

    /// # Errors
    ///
    /// The reason if the connection has ended.
    pub(super) fn check_open(&self) -> Result<(), LspError> {
        self.fault
            .get()
            .map_or(Ok(()), |fault| Err(fault.to_error()))
    }

    /// Why the connection ends, for a call that finds the pipe closed. That can be a moment before
    /// [`Self::end`]. On Windows, the server can also answer a message before its write is over.
    async fn end_reason(&self) -> LspError {
        loop {
            let changed = self.changed.notified();
            if let Err(reason) = self.check_open() {
                return reason;
            }
            changed.await;
        }
    }

    /// Whether messages can still be sent.
    pub(super) fn is_open(&self) -> bool {
        self.fault.get().is_none() && !self.messages.is_closed()
    }

    /// Put a message in line. If this is cancelled, it is not sent at all. `timeout` counts for all
    /// of sending it, also for [`QueuedMessage::written`].
    async fn queue(
        &self,
        method: &str,
        message: &Value,
        timeout: Duration,
    ) -> Result<QueuedMessage<'_>, LspError> {
        let started = Instant::now();
        let (sender, written) = oneshot::channel();
        let outgoing = Outgoing {
            frame: encode_lsp_frame(message, self.max_frame_bytes)?,
            timeout,
            written: sender,
        };
        let queued = async {
            match self.messages.reserve().await {
                Ok(permit) => {
                    let reports_before = {
                        let state = self.lock_diagnostics();
                        let seq = state.ledger.update_seq();
                        permit.send(outgoing);
                        seq
                    };
                    Ok(QueuedMessage {
                        connection: self,
                        written,
                        timeout,
                        started,
                        reports_before,
                    })
                }
                Err(_closed) => Err(self.end_reason().await),
            }
        };
        tokio::time::timeout(timeout, queued)
            .await
            .unwrap_or_else(|_elapsed| Err(timeout_error(method, timeout)))
    }

    pub(super) async fn queue_notification(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<QueuedMessage<'_>, LspError> {
        self.check_open()?;
        let message = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        self.queue(method, &message, timeout).await
    }

    pub(super) async fn notify(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<(), LspError> {
        self.queue_notification(method, params, timeout)
            .await?
            .written(method)
            .await
    }

    /// Send a request and wait for its answer. `timeout` counts for sending it, and again for its
    /// answer.
    pub(super) async fn request(&self, method: &str, params: Value, timeout: Duration) -> Answer {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, answer) = oneshot::channel();
        self.lock_pending().insert(id, sender);
        let _pending = PendingRequest {
            connection: self,
            id,
        };
        // Only now, because `end` answers the requests that it finds after it set the fault.
        self.check_open()?;

        let message = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.queue(method, &message, timeout)
            .await?
            .written(method)
            .await?;

        match tokio::time::timeout(timeout, answer).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_closed)) => Err(LspError::TransportClosed(format!(
                "LSP server closed while awaiting `{method}` response"
            ))),
            Err(_elapsed) => Err(timeout_error(method, timeout)),
        }
    }

    /// Exchange messages with the server until it closes its output, breaks the protocol, or does not
    /// read its input in time. Returns which of them it was, for [`Self::end`].
    pub(super) async fn run<R>(
        &self,
        reader: R,
        max_header_bytes: usize,
        writer: BoxAsyncWrite,
        messages: mpsc::Receiver<Outgoing>,
        reply_timeout: Duration,
    ) -> ConnectionFault
    where
        R: AsyncRead + Unpin,
    {
        let (replies, queued_replies) = mpsc::channel(MAX_QUEUED_REPLIES);
        // The server may write a lot before it reads its input again. If the reader wrote the
        // replies itself, both sides could wait for each other.
        let write = async {
            let written = write_messages(writer, messages, queued_replies, reply_timeout).await;
            if let Err(LspError::Io(_)) = &written {
                // The server has probably ended. Its last output can still be read, and the reader
                // reports the end, unless only the input was closed.
                tokio::time::sleep(reply_timeout).await;
            }
            written.map_or_else(
                |error| ConnectionFault::from_error(&error),
                |()| ConnectionFault::Closed("the client was dropped".to_owned()),
            )
        };
        // The end of one side ends the other, which also closes the input of the server.
        tokio::select! {
            fault = self.read_messages(reader, max_header_bytes, replies) => fault,
            fault = write => fault,
        }
    }

    async fn read_messages<R>(
        &self,
        reader: R,
        max_header_bytes: usize,
        replies: mpsc::Sender<Vec<u8>>,
    ) -> ConnectionFault
    where
        R: AsyncRead + Unpin,
    {
        let mut reader = BufReader::new(reader);
        loop {
            let frame = read_lsp_frame(&mut reader, max_header_bytes, self.max_frame_bytes);
            let mut message = match frame.await {
                Ok(Some(message)) => message,
                Ok(None) => {
                    return ConnectionFault::Closed("LSP server closed stdout (EOF)".to_owned());
                }
                Err(error) => return ConnectionFault::from_error(&error),
            };
            let id = message.get("id").filter(|id| !id.is_null());
            let method = message.get("method").and_then(Value::as_str);
            match (id, method) {
                // Server -> Client request: respond with `result: null` so server never deadlocks.
                (Some(id), Some(_)) => {
                    let reply = json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null });
                    let frame = match encode_lsp_frame(&reply, self.max_frame_bytes) {
                        Ok(frame) => frame,
                        Err(error) => return ConnectionFault::from_error(&error),
                    };
                    let queued = replies.send_timeout(frame, FULL_QUEUE_TIMEOUT).await;
                    if let Err(SendTimeoutError::Timeout(_)) = queued {
                        return ConnectionFault::Framing(format!(
                            "the server sent more than {MAX_QUEUED_REPLIES} requests without reading the answers"
                        ));
                    }
                }
                (Some(id), None) => {
                    let waiting =
                        parse_jsonrpc_u64_id(id).and_then(|id| self.lock_pending().remove(&id));
                    if let Some(sender) = waiting {
                        answer_request(sender, extract_jsonrpc_outcome(&message));
                    }
                }
                (None, Some("textDocument/publishDiagnostics")) => {
                    if let Some(params) = message.get_mut("params").map(Value::take) {
                        self.record_diagnostics(params);
                    }
                }
                (None, _) => {}
            }
        }
    }

    /// Files outside the workspace, stale pre-close versioned notifications, and late unversioned
    /// notifications for currently closed/renamed URIs are ignored.
    fn record_diagnostics(&self, params: Value) {
        let Ok(params) = serde_json::from_value::<PublishDiagnosticsParams>(params) else {
            return;
        };
        let Ok(contained) = self.workspace.resolve_contained(&params.uri) else {
            return;
        };
        {
            let mut state = self.lock_diagnostics();
            match (
                params.version,
                state
                    .closed_versions
                    .explicit_closed_version(&contained.uri),
                state.closed_versions.is_currently_closed(&contained.uri),
            ) {
                (Some(version), Some(closed_floor), _) if version <= closed_floor => return,
                (None, _, true) => return,
                _ => {}
            }
            state.ledger.record(
                contained.uri,
                contained.relative_path,
                params.version,
                params.diagnostics,
            );
        }
        self.changed.notify_waiters();
    }

    /// Mark the connection as ended and wake up everybody who waits for the server. Only the first
    /// fault counts.
    pub(super) fn end(&self, fault: ConnectionFault) {
        let fault = self.fault.get_or_init(|| fault);
        let unanswered = std::mem::take(&mut *self.lock_pending());
        for sender in unanswered.into_values() {
            answer_request(sender, Err(fault.to_error()));
        }
        self.changed.notify_waiters();
    }
}

/// Dropping this gives the answer up.
struct PendingRequest<'a> {
    connection: &'a Connection,
    id: u64,
}

impl Drop for PendingRequest<'_> {
    fn drop(&mut self) {
        self.connection.lock_pending().remove(&self.id);
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "the request may have been given up, and then nobody needs its answer"
)]
fn answer_request(sender: oneshot::Sender<Answer>, answer: Answer) {
    let _ = sender.send(answer);
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "request timeouts are far below u64::MAX milliseconds"
)]
fn timeout_error(method: &str, timeout: Duration) -> LspError {
    LspError::Timeout {
        method: method.to_owned(),
        timeout_ms: timeout.as_millis() as u64,
    }
}

fn parse_jsonrpc_u64_id(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
}

fn extract_jsonrpc_outcome(msg: &Value) -> Result<Value, LspError> {
    if let Some(err_obj) = msg.get("error") {
        if !err_obj.is_null() {
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or(-32603);
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown LSP JSON-RPC error")
                .to_owned();
            let data = err_obj.get("data").cloned();
            return Err(LspError::ServerRpc {
                code,
                message,
                data,
            });
        }
    }
    Ok(msg.get("result").cloned().unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use tokio::time::timeout;

    use super::*;

    /// Longer than any step here takes.
    const DEADLINE: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn a_closed_pipe_is_reported_with_the_reason_of_the_end() {
        let workspace = WorkspaceRoot::new(std::env::temp_dir()).expect("workspace");
        let (connection, messages) = Connection::new(workspace, 1024);
        // The server answers with a frame that is too large before the request is written.
        let (writer, _input) = tokio::io::duplex(16);
        let answer = b"Content-Length: 67108864\r\n\r\n".as_slice();
        let mut early = std::pin::pin!(connection.request("early", Value::Null, DEADLINE));
        assert_waits(&mut early).await;
        let fault = connection
            .run(answer, 1024, Box::new(writer), messages, DEADLINE)
            .await;

        // The server is killed now, and the calls have to wait for the end.
        let mut late = std::pin::pin!(connection.request("late", Value::Null, DEADLINE));
        assert_waits(&mut early).await;
        assert_waits(&mut late).await;
        connection.end(fault);
        for error in [early.await, late.await] {
            assert!(
                matches!(&error, Err(LspError::FrameTooLarge { .. })),
                "{error:?}"
            );
        }
    }

    async fn assert_waits(call: &mut (impl Future + Unpin)) {
        tokio::select! {
            biased;
            _ = call => panic!("the call must wait"),
            () = std::future::ready(()) => {}
        }
    }

    #[tokio::test]
    async fn waiting_for_room_counts_for_the_time_to_send() {
        let workspace = WorkspaceRoot::new(std::env::temp_dir()).expect("workspace");
        let (connection, mut messages) = Connection::new(workspace, 1024);
        let limit = 2 * DEADLINE;
        let queue = || connection.queue_notification("test", Value::Null, limit);
        for _ in 0..MAX_QUEUED_MESSAGES {
            queue().await.expect("there is room");
        }

        let mut waiting = std::pin::pin!(queue());
        let has_room = timeout(Duration::ZERO, &mut waiting).await.is_ok();
        assert!(!has_room, "the queue is full");
        let has_waited = Instant::now();
        messages.recv().await.expect("a message");
        let mut queued = waiting.await.expect("there is room again");
        assert!(queued.started <= has_waited);

        // As if there had been no room for all of the time.
        queued.started = queued.started.checked_sub(limit).expect("an earlier time");
        let written = timeout(DEADLINE, queued.written("test"))
            .await
            .expect("no time is left");
        assert!(
            matches!(&written, Err(LspError::Timeout { .. })),
            "{written:?}"
        );
    }

    #[test]
    fn closed_version_tracker_eviction_stays_bounded_and_preserves_monotonic_floor() {
        let mut tracker = ClosedVersionTracker::default();
        tracker.record_closed("file:///ws/high.rs", 25);
        for index in 0..(MAX_TRACKED_CLOSED_VERSIONS + 16) {
            tracker.record_closed(&format!("file:///ws/doc_{index}.rs"), 2);
        }
        assert!(tracker.per_uri.len() <= MAX_TRACKED_CLOSED_VERSIONS);
        assert_eq!(tracker.reopen_version_floor("file:///ws/high.rs"), 25);
        assert!(tracker.reopen_version_floor("file:///ws/doc_0.rs") >= 2);
        assert_eq!(
            tracker.explicit_closed_version("file:///ws/high.rs"),
            Some(25)
        );
        assert_eq!(
            tracker.explicit_closed_version("file:///ws/never_closed.rs"),
            None
        );
    }
}
