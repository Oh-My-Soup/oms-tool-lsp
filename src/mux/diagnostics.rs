//! Diagnostics that the server publishes or returns.

use std::time::Duration;

use serde_json::json;

use super::LspMuxClient;
use crate::{
    error::LspError,
    types::{Diagnostic, FileDiagnosticsSnapshot},
};

impl LspMuxClient {
    /// Wait until [`DiagnosticsLedger`] has recorded diagnostics for `uri_or_path`
    /// (with optional `min_version`), bounded by `timeout`.
    pub async fn wait_for_diagnostics(
        &self,
        uri_or_path: &str,
        min_version: Option<i64>,
        timeout: Duration,
    ) -> Result<Option<FileDiagnosticsSnapshot>, LspError> {
        let contained = self.workspace.resolve_contained(uri_or_path)?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.state.diagnostics_notify.notified();
            {
                let ledger = self.state.ledger.lock().await;
                if let Some(snap) = ledger.get(&contained.uri) {
                    let version_ok = match (min_version, snap.version) {
                        (Some(min_v), Some(actual_v)) => actual_v >= min_v,
                        _ => true,
                    };
                    if version_ok {
                        return Ok(Some(snap.clone()));
                    }
                }
            }
            self.check_latched_fault()?;
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let ledger = self.state.ledger.lock().await;
                return Ok(ledger.get(&contained.uri).cloned());
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "both a notification and an elapsed deadline re-check the ledger"
            )]
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }

    /// 4. `diagnostics`: Query the live [`DiagnosticsLedger`] (populated by `publishDiagnostics`
    ///    and `textDocument/diagnostic` pull queries when supported by the server).
    pub async fn diagnostics(
        &self,
        uri_or_path: Option<&str>,
    ) -> Result<Vec<FileDiagnosticsSnapshot>, LspError> {
        if let Some(target) = uri_or_path {
            let contained = self.workspace.resolve_contained(target)?;
            let supports_pull = self
                .init_state
                .lock()
                .await
                .as_ref()
                .is_some_and(|init| init.supports_pull_diagnostics);

            if supports_pull {
                if let Ok(resp) = self
                    .send_request(
                        "textDocument/diagnostic",
                        json!({
                            "textDocument": { "uri": contained.uri }
                        }),
                    )
                    .await
                {
                    if let Some(items_val) = resp.get("items") {
                        if let Ok(diags) =
                            serde_json::from_value::<Vec<Diagnostic>>(items_val.clone())
                        {
                            let doc_ver = self
                                .open_docs
                                .lock()
                                .await
                                .get(&contained.uri)
                                .map(|document| document.version);
                            let snap = self.state.ledger.lock().await.record(
                                contained.uri.clone(),
                                contained.relative_path.clone(),
                                doc_ver,
                                diags,
                            );
                            return Ok(vec![snap]);
                        }
                    }
                }
            } else {
                // Allow a brief non-blocking notification settle window if the document was just opened.
                let expected_ver = self
                    .open_docs
                    .lock()
                    .await
                    .get(&contained.uri)
                    .map(|document| document.version);
                let _ = self
                    .wait_for_diagnostics(&contained.uri, expected_ver, Duration::from_millis(100))
                    .await?;
            }

            let ledger = self.state.ledger.lock().await;
            let snap = ledger
                .get(&contained.uri)
                .cloned()
                .unwrap_or(FileDiagnosticsSnapshot {
                    uri: contained.uri,
                    relative_path: contained.relative_path,
                    version: None,
                    diagnostics: Vec::new(),
                    fresh_messages: Vec::new(),
                    error_count: 0,
                    warning_count: 0,
                    info_count: 0,
                    hint_count: 0,
                    update_seq: ledger.update_seq(),
                });
            Ok(vec![snap])
        } else {
            let ledger = self.state.ledger.lock().await;
            Ok(ledger.all_snapshots())
        }
    }
}
