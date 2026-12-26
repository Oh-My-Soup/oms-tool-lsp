//! Diagnostics that the server publishes or returns.

use std::time::Duration;

use serde_json::{Value, json};

use super::{Handshake, LspMuxClient, documents::OpenDocumentState};
use crate::{
    error::LspError,
    types::{Diagnostic, FileDiagnosticsSnapshot, ReconcileOutcome},
};

impl LspMuxClient {
    /// Wait until [`DiagnosticsLedger`](crate::DiagnosticsLedger) has recorded diagnostics for `uri_or_path`
    /// (with optional `min_version`), bounded by `timeout`.
    pub async fn wait_for_diagnostics(
        &self,
        uri_or_path: &str,
        min_version: Option<i64>,
        timeout: Duration,
    ) -> Result<Option<FileDiagnosticsSnapshot>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let recorded = async {
            let (open_version, reports_before) = self
                .open_docs
                .lock()
                .await
                .get(&contained.uri)
                .map_or((None, 0), |document| {
                    (Some(document.version), document.reports_before)
                });
            loop {
                let changed = self.connection.changed.notified();
                let snapshot = self
                    .connection
                    .lock_diagnostics()
                    .ledger
                    .get(&contained.uri)
                    .cloned();
                if let Some(snapshot) = snapshot {
                    let is_current = match (min_version, snapshot.version) {
                        (Some(wanted), Some(actual)) => {
                            let after_open = open_version.is_none_or(|ver| wanted < ver)
                                || snapshot.update_seq > reports_before;
                            actual >= wanted && after_open
                        }
                        // The server need not say which version it has checked.
                        (Some(_), None) => snapshot.update_seq > reports_before,
                        (None, _) => true,
                    };
                    if is_current {
                        return Ok(Some(snapshot));
                    }
                }
                self.connection.check_open()?;
                changed.await;
            }
        };
        match tokio::time::timeout(timeout, recorded).await {
            Ok(result) => result,
            Err(_elapsed) => Ok(self
                .connection
                .lock_diagnostics()
                .ledger
                .get(&contained.uri)
                .cloned()),
        }
    }

    /// The version of an open document, if `snapshot` is about an older one.
    pub(crate) async fn newer_version(&self, snapshot: &FileDiagnosticsSnapshot) -> Option<i64> {
        let docs = self.open_docs.lock().await;
        docs.get(&snapshot.uri)
            .filter(|document| {
                snapshot.update_seq <= document.reports_before
                    || snapshot
                        .version
                        .is_some_and(|checked| checked < document.version)
            })
            .map(|document| document.version)
    }

    /// 4. `diagnostics`: Query the live [`DiagnosticsLedger`](crate::DiagnosticsLedger) (populated by
    ///    `publishDiagnostics` and `textDocument/diagnostic` pull queries when supported by the
    ///    server).
    ///
    /// The result is empty if the server has not reported on the file yet.
    pub async fn diagnostics(
        &self,
        uri_or_path: Option<&str>,
    ) -> Result<Vec<FileDiagnosticsSnapshot>, LspError> {
        let Some(target) = uri_or_path else {
            return Ok(self.connection.lock_diagnostics().ledger.all_snapshots());
        };
        let contained = self.workspace.resolve_contained(target)?;
        if self.reconcile_file_from_disk(&contained.uri).await? == ReconcileOutcome::Closed {
            return Ok(Vec::new());
        }
        let (request_version, is_closed_unopened) = {
            let docs = self.open_docs.lock().await;
            let version = docs.get(&contained.uri).map(|document| document.version);
            let closed_unopened = version.is_none()
                && self
                    .connection
                    .lock_diagnostics()
                    .explicit_closed_version(&contained.uri)
                    .is_some();
            (version, closed_unopened)
        };
        if is_closed_unopened {
            return Ok(Vec::new());
        }
        let supports_pull = matches!(
            &*self.handshake.lock().await,
            Handshake::Done(info) if info.supports_pull_diagnostics
        );
        if !supports_pull {
            // Allow a brief notification settle window if the document was just opened.
            let published = self
                .wait_for_diagnostics(&contained.uri, request_version, Duration::from_millis(100))
                .await?;
            return Ok(published.into_iter().collect());
        }

        let answer = self
            .send_request(
                "textDocument/diagnostic",
                json!({ "textDocument": { "uri": contained.uri } }),
            )
            .await;
        let mut report = match answer {
            Ok(report) => report,
            // The server can refuse for a moment; fall back only to a live, unfenced published
            // snapshot that is still valid for the current document state.
            Err(error @ LspError::ServerRpc { .. }) => {
                if let Some(fallback) = self
                    .valid_published_fallback(&contained.uri, request_version)
                    .await
                {
                    return Ok(vec![fallback]);
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let items = report.get_mut("items").map(Value::take).ok_or_else(|| {
            LspError::Protocol("textDocument/diagnostic answer has no `items`".to_owned())
        })?;
        let diagnostics: Vec<Diagnostic> = serde_json::from_value(items).map_err(|error| {
            LspError::Protocol(format!("invalid textDocument/diagnostic answer: {error}"))
        })?;

        let (recorded, snapshots) = {
            let docs = self.open_docs.lock().await;
            let current_doc = docs.get(&contained.uri);
            let current_open_version = current_doc.map(|document| document.version);
            let mut state = self.connection.lock_diagnostics();
            let closed_floor = state.explicit_closed_version(&contained.uri);

            if pull_request_is_current(request_version, current_open_version, closed_floor) {
                let snapshot = state.ledger.record(
                    contained.uri,
                    contained.relative_path,
                    request_version,
                    diagnostics,
                );
                (true, vec![snapshot])
            } else {
                let current = state
                    .ledger
                    .get(&contained.uri)
                    .filter(|snapshot| {
                        is_snapshot_valid_for_state(
                            snapshot,
                            request_version,
                            current_doc,
                            closed_floor,
                        )
                    })
                    .cloned();
                (false, current.into_iter().collect())
            }
        };
        if recorded {
            self.connection.changed.notify_waiters();
        }
        Ok(snapshots)
    }

    async fn valid_published_fallback(
        &self,
        uri: &str,
        request_version: Option<i64>,
    ) -> Option<FileDiagnosticsSnapshot> {
        let docs = self.open_docs.lock().await;
        let current_doc = docs.get(uri);
        let state = self.connection.lock_diagnostics();
        let closed_floor = state.explicit_closed_version(uri);
        state
            .ledger
            .get(uri)
            .filter(|snapshot| {
                is_snapshot_valid_for_state(snapshot, request_version, current_doc, closed_floor)
            })
            .cloned()
    }
}

/// Returns `true` only if an in-flight pull diagnostic for `request_version` still matches the
/// live open document version and has not been fenced by a close or file rename.
fn pull_request_is_current(
    request_version: Option<i64>,
    current_open_version: Option<i64>,
    closed_floor: Option<i64>,
) -> bool {
    if current_open_version != request_version {
        return false;
    }
    match (request_version, closed_floor) {
        (Some(version), Some(floor)) if version <= floor => false,
        (None, Some(_)) => false,
        _ => true,
    }
}

/// Returns `true` only if `snapshot` is neither fenced by `closed_floor` nor stale with respect
/// to `current_doc` (and was not orphaned by closing or renaming the document).
fn is_snapshot_valid_for_state(
    snapshot: &FileDiagnosticsSnapshot,
    request_version: Option<i64>,
    current_doc: Option<&OpenDocumentState>,
    closed_floor: Option<i64>,
) -> bool {
    if let (Some(snap_version), Some(floor)) = (snapshot.version, closed_floor) {
        if snap_version <= floor {
            return false;
        }
    }
    match current_doc {
        Some(doc) => {
            snapshot.update_seq > doc.reports_before
                && snapshot
                    .version
                    .is_none_or(|checked| checked >= doc.version)
        }
        None => request_version.is_none() && closed_floor.is_none(),
    }
}
