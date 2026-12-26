//! Session status inspection (`status` operation) for [`super::LspTool`].

use std::{collections::BTreeMap, sync::Arc};

use oms_contracts::{ContentBlock, SessionId, ToolOutput};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{LspExecutionMode, LspTool};
use crate::{error::LspError, mux::LspMuxClient, types::LspClientStatus};

/// Status of one configured language server slot reported by `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfiguredServerStatus {
    pub server_index: usize,
    pub program_name: String,
    pub languages: Vec<String>,
    pub confined: bool,
    pub running: bool,
    pub client_status: Option<LspClientStatus>,
}

/// Aggregated status snapshot for a session reported by [`LspTool::session_status`] and `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspToolStatus {
    pub workspace_dir: String,
    pub configured_server_count: usize,
    pub running_server_count: usize,
    pub servers: Vec<ConfiguredServerStatus>,
}

impl LspTool {
    /// Inspect configured and active language servers for `session_id` without spawning processes.
    pub async fn session_status(&self, session_id: SessionId) -> Result<LspToolStatus, LspError> {
        let active_clients: BTreeMap<usize, Arc<LspMuxClient>> = {
            let sessions = self.sessions.lock().await;
            sessions.check_active(session_id)?;
            sessions
                .clients
                .range((session_id, 0)..=(session_id, usize::MAX))
                .map(|(&(_, index), client)| (index, Arc::clone(client)))
                .collect()
        };

        let mut servers = Vec::with_capacity(self.servers.len().max(active_clients.len()));
        let mut running_server_count: usize = 0;

        for (index, server) in self.servers.iter().enumerate() {
            let client_status = match active_clients.get(&index) {
                Some(client) => Some(client.status().await),
                None => None,
            };
            let running = active_clients
                .get(&index)
                .is_some_and(|client| client.is_usable());
            if running {
                running_server_count = running_server_count.saturating_add(1);
            }
            let program_name = server.program.file_name().map_or_else(
                || server.program.to_string_lossy().into_owned(),
                |name| name.to_string_lossy().into_owned(),
            );
            servers.push(ConfiguredServerStatus {
                server_index: index,
                program_name,
                languages: server.languages.clone(),
                confined: server.execution_mode == LspExecutionMode::OsConfined,
                running,
                client_status,
            });
        }

        // Include any pre-seeded client when no server binary was configured.
        for (&index, client) in &active_clients {
            if index >= self.servers.len() {
                let running = client.is_usable();
                if running {
                    running_server_count = running_server_count.saturating_add(1);
                }
                servers.push(ConfiguredServerStatus {
                    server_index: index,
                    program_name: "seeded-lsp-client".to_owned(),
                    languages: Vec::new(),
                    confined: self.config.execution_mode == LspExecutionMode::OsConfined,
                    running,
                    client_status: Some(client.status().await),
                });
            }
        }

        Ok(LspToolStatus {
            workspace_dir: self.config.workspace_dir.to_string_lossy().into_owned(),
            configured_server_count: self.servers.len(),
            running_server_count,
            servers,
        })
    }
}

pub(super) fn render_status_output(status: &LspToolStatus) -> ToolOutput {
    let summary = if status.servers.is_empty() {
        "No language servers configured.".to_owned()
    } else {
        status
            .servers
            .iter()
            .map(|server| {
                let state = if server.running {
                    "running"
                } else {
                    "configured (not started)"
                };
                let mode = if server.confined {
                    "confined"
                } else {
                    "unconfined"
                };
                format!("{} [{state}, {mode}]", server.program_name)
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    ToolOutput {
        content_blocks: vec![ContentBlock::Text {
            text: format!("LSP status: {summary}"),
        }],
        details_json: json!({
            "op": "status",
            "status": status,
        }),
        is_error: false,
        artifacts: Vec::new(),
    }
}
