//! Diagnostics that the server publishes or returns.

use std::time::Duration;

use serde_json::{Value, json};

use super::{Handshake, LspMuxClient};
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
        let version = self
            .open_docs
            .lock()
            .await
            .get(&contained.uri)
            .map(|document| document.version);
        let supports_pull = matches!(
            &*self.handshake.lock().await,
            Handshake::Done(info) if info.supports_pull_diagnostics
        );
        if !supports_pull {
            // Allow a brief notification settle window if the document was just opened.
            let published = self
                .wait_for_diagnostics(&contained.uri, version, Duration::from_millis(100))
                .await?;
            return Ok(published.into_iter().collect());
        }

        let published = self
            .connection
            .lock_diagnostics()
            .ledger
            .get(&contained.uri)
            .cloned();
        let answer = self
            .send_request(
                "textDocument/diagnostic",
                json!({ "textDocument": { "uri": contained.uri } }),
            )
            .await;
        let mut report = match (answer, published) {
            (Ok(report), _) => report,
            // The server can refuse for a moment, and then the diagnostics that it published count.
            (Err(LspError::ServerRpc { .. }), Some(published)) => return Ok(vec![published]),
            (Err(error), _) => return Err(error),
        };
        let items = report.get_mut("items").map(Value::take).ok_or_else(|| {
            LspError::Protocol("textDocument/diagnostic answer has no `items`".to_owned())
        })?;
        let diagnostics: Vec<Diagnostic> = serde_json::from_value(items).map_err(|error| {
            LspError::Protocol(format!("invalid textDocument/diagnostic answer: {error}"))
        })?;
        let snapshot = self.connection.lock_diagnostics().ledger.record(
            contained.uri,
            contained.relative_path,
            version,
            diagnostics,
        );
        Ok(vec![snapshot])
    }
}
