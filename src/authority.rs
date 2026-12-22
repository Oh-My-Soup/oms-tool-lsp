//! Transitive capability attenuation (`oms_kernel::delegate_capabilities`), capability
//! admission (`oms_kernel::admit_capability`), and process-group revocation supervision
//! (`oms_confinement::ConfinedChild::kill_tree`) for language server subprocesses
//! (RFC-0001 v5 §4.3, R6, R15).

use std::{
    future::Future,
    io,
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use oms_confinement::{ConfinedChild, ConfinementPolicy};
use oms_contracts::{AuthorizationDomain, CapabilitySpec, SessionId};
use oms_kernel::{
    AuthorityLayers, CapFlags, CapabilitySet, KernelError, ResourceScope, admit_capability,
    delegate_capabilities,
};
use tokio::sync::Mutex;

use crate::error::LspError;

/// Canonical program handle for language server binaries in `oms-module.toml` and `ToolDescriptor`.
pub const LSP_SERVER_PROGRAM_HANDLE: &str = "lsp-server";

/// Canonical workspace root handle in `oms-module.toml` and `ToolDescriptor`.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Minimum [`CapabilitySet`] required to spawn and query a workspace-scoped language server:
/// `fs_read = true` + `process_spawn = true` on `workspace_scope`, with `fs_write = false`,
/// `network_connect = false`, and `secret_use = false`.
pub fn required_lsp_server_capabilities(workspace_scope: ResourceScope) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    flags.process_spawn = true;
    CapabilitySet {
        flags,
        resource_scope: workspace_scope,
        secret_scope: ResourceScope::Empty,
    }
}

/// Admit `requested` LSP capabilities against the 6-layer [`AuthorityLayers`] via
/// [`oms_kernel::admit_capability`].
pub fn admit_lsp_capabilities(
    layers: &AuthorityLayers,
    workspace_scope: ResourceScope,
) -> Result<CapabilitySet, LspError> {
    let required = required_lsp_server_capabilities(workspace_scope);
    let eff = layers.effective();
    if !eff.flags.process_spawn {
        return Err(LspError::CapabilityDenied {
            op: "lsp_spawn".to_owned(),
            reason: "effective authority lacks ProcessSpawn capability".to_owned(),
        });
    }
    if !eff.flags.fs_read {
        return Err(LspError::CapabilityDenied {
            op: "lsp_read".to_owned(),
            reason: "effective authority lacks FsRead capability".to_owned(),
        });
    }
    admit_capability(layers, &required).map_err(|_| LspError::CapabilityDenied {
        op: "lsp_admit".to_owned(),
        reason: "requested LSP workspace scope exceeds effective session authority".to_owned(),
    })
}

/// Convert a slice of [`CapabilitySpec`] grants from a [`oms_contracts::ToolInvocation`]
/// into an [`oms_kernel::CapabilitySet`] anchored at `workspace_scope`.
pub fn capability_set_from_specs(
    specs: &[CapabilitySpec],
    workspace_scope: ResourceScope,
) -> CapabilitySet {
    let mut flags = CapFlags::empty();
    let mut has_any_resource = false;
    let mut has_any_secret = false;

    for spec in specs {
        match spec {
            CapabilitySpec::FsRead { .. } => {
                flags.fs_read = true;
                has_any_resource = true;
            }
            CapabilitySpec::FsWrite { .. } => {
                flags.fs_write = true;
                has_any_resource = true;
            }
            CapabilitySpec::ProcessSpawn { allow_network, .. } => {
                flags.process_spawn = true;
                if *allow_network {
                    flags.network_connect = true;
                }
                has_any_resource = true;
            }
            CapabilitySpec::NetworkConnect { .. } => {
                flags.network_connect = true;
                has_any_resource = true;
            }
            CapabilitySpec::SecretUse { .. } => {
                flags.secret_use = true;
                has_any_secret = true;
            }
            CapabilitySpec::SessionRead { .. } => {
                flags.session_read = true;
                has_any_resource = true;
            }
            CapabilitySpec::SessionAppend { .. } => {
                flags.session_append = true;
                has_any_resource = true;
            }
            CapabilitySpec::ArtifactRead { .. } => {
                flags.artifact_read = true;
                has_any_resource = true;
            }
            CapabilitySpec::Delegate { .. } => {
                flags.delegate = true;
                has_any_resource = true;
            }
        }
    }

    CapabilitySet {
        flags,
        resource_scope: if has_any_resource {
            workspace_scope
        } else {
            ResourceScope::Empty
        },
        secret_scope: if has_any_secret {
            workspace_scope
        } else {
            ResourceScope::Empty
        },
    }
}

/// A child whose whole process tree can be killed. Tests implement it to make a kill fail.
trait KillChild {
    fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send;
}

impl KillChild for ConfinedChild {
    fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
        self.kill_tree()
    }
}

/// Kill the child in every slot, even after one fails, and return the first error.
///
/// `slots` keeps the children that could not be killed, so another call retries them.
async fn kill_children<Child: KillChild>(
    slots: &mut Vec<Arc<Mutex<Option<Child>>>>,
) -> io::Result<Vec<ExitStatus>> {
    let mut statuses = Vec::with_capacity(slots.len());
    let mut failed = Vec::new();
    let mut first_error = None;
    for slot in &*slots {
        let mut guard = slot.lock().await;
        let Some(child) = guard.as_mut() else {
            continue;
        };
        let outcome = child.kill().await;
        match outcome {
            Ok(status) => {
                *guard = None;
                statuses.push(status);
            }
            Err(error) => {
                failed.push(Arc::clone(slot));
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    *slots = failed;
    match first_error {
        Some(error) => Err(error),
        None => Ok(statuses),
    }
}

/// Authority principal representing one language server subprocess bound to a parent session.
///
/// Enforces RFC-0001 §4.3 transitive capability attenuation (`granted_caps ⊆ parent_caps`)
/// via [`oms_kernel::delegate_capabilities`] and immediate whole-group termination
/// (`ConfinedChild::kill_tree`) upon shutdown or parent revocation.
#[derive(Debug)]
pub struct LspServerPrincipal {
    pub server_id: String,
    pub session_id: SessionId,
    pub auth_domain: AuthorizationDomain,
    pub parent_caps: CapabilitySet,
    pub granted_caps: CapabilitySet,
    revoked: AtomicBool,
    attached_children: Mutex<Vec<Arc<Mutex<Option<ConfinedChild>>>>>,
}

impl LspServerPrincipal {
    /// Attenuate `parent_caps` to `requested_server_caps` via [`oms_kernel::delegate_capabilities`],
    /// and verify the attenuated grant holds both `process_spawn` and `fs_read` required to
    /// run a workspace language server.
    ///
    /// Fails closed before spawning if:
    /// - `parent_caps` lacks `Delegate` permission (`LspError::DelegationDenied`),
    /// - `requested_server_caps` amplifies `parent_caps` (`LspError::AuthorityAmplification`), or
    /// - `requested_server_caps` lacks `process_spawn` or `fs_read` (`LspError::CapabilityDenied`).
    pub fn attenuate(
        server_id: impl Into<String>,
        session_id: SessionId,
        auth_domain: AuthorizationDomain,
        parent_caps: CapabilitySet,
        requested_server_caps: CapabilitySet,
    ) -> Result<Self, LspError> {
        let server_id = server_id.into();
        if server_id.trim().is_empty() || server_id.len() > 128 {
            return Err(LspError::InvalidArgument(
                "server_id must be 1..=128 bytes".to_owned(),
            ));
        }

        let granted_caps = delegate_capabilities(&parent_caps, &requested_server_caps).map_err(
            |err| match err {
                KernelError::DelegationDenied => LspError::DelegationDenied {
                    server_id: server_id.clone(),
                    reason: "parent capability set does not hold Delegate permission".to_owned(),
                },
                KernelError::AuthorityAmplification => LspError::AuthorityAmplification {
                    server_id: server_id.clone(),
                    reason: "requested LSP server capabilities exceed parent session authority"
                        .to_owned(),
                },
                other => LspError::AuthorityAmplification {
                    server_id: server_id.clone(),
                    reason: format!("kernel delegation rejected: {other:?}"),
                },
            },
        )?;

        if !granted_caps.flags.process_spawn {
            return Err(LspError::CapabilityDenied {
                op: "spawn_lsp_server".to_owned(),
                reason: "attenuated LSP server capability set lacks `process_spawn`".to_owned(),
            });
        }
        if !granted_caps.flags.fs_read {
            return Err(LspError::CapabilityDenied {
                op: "spawn_lsp_server".to_owned(),
                reason: "attenuated LSP server capability set lacks `fs_read`".to_owned(),
            });
        }
        if matches!(granted_caps.resource_scope, ResourceScope::Empty) {
            return Err(LspError::CapabilityDenied {
                op: "spawn_lsp_server".to_owned(),
                reason: "attenuated LSP server capability set has empty resource_scope".to_owned(),
            });
        }

        Ok(Self {
            server_id,
            session_id,
            auth_domain,
            parent_caps,
            granted_caps,
            revoked: AtomicBool::new(false),
            attached_children: Mutex::new(Vec::new()),
        })
    }

    /// Convenience constructor attenuating `parent_caps` to the minimum read-only + spawn
    /// capability set needed for `workspace_scope` (stripping `fs_write`, `network_connect`,
    /// `secret_use`, and `delegate` so the child LSP server cannot amplify or write!).
    pub fn attenuate_for_workspace(
        server_id: impl Into<String>,
        session_id: SessionId,
        auth_domain: AuthorizationDomain,
        parent_caps: CapabilitySet,
        workspace_scope: ResourceScope,
    ) -> Result<Self, LspError> {
        let requested = required_lsp_server_capabilities(workspace_scope);
        Self::attenuate(server_id, session_id, auth_domain, parent_caps, requested)
    }

    /// Returns `true` if parent revocation has been triggered.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    /// Fails closed with [`LspError::Revoked`] if this principal has been revoked.
    pub fn check_active(&self) -> Result<(), LspError> {
        if self.is_revoked() {
            return Err(LspError::Revoked {
                server_id: self.server_id.clone(),
                session_id: self.session_id,
            });
        }
        Ok(())
    }

    /// Verify that a [`ConfinementPolicy`] does not exceed this principal's `granted_caps`.
    pub fn validate_confinement_policy(&self, policy: &ConfinementPolicy) -> Result<(), LspError> {
        if policy.authorization_domain_id != self.auth_domain.as_str() {
            return Err(LspError::InvalidPolicy {
                server_id: self.server_id.clone(),
                reason: format!(
                    "confinement domain `{}` mismatches principal domain `{}`",
                    policy.authorization_domain_id, self.auth_domain
                ),
            });
        }
        if policy.allow_network && !self.granted_caps.flags.network_connect {
            return Err(LspError::InvalidPolicy {
                server_id: self.server_id.clone(),
                reason: "confinement policy enables allow_network without granted network_connect"
                    .to_owned(),
            });
        }
        if !policy.read_write_paths.is_empty() && !self.granted_caps.flags.fs_write {
            return Err(LspError::InvalidPolicy {
                server_id: self.server_id.clone(),
                reason: "confinement policy grants read_write_paths without granted fs_write"
                    .to_owned(),
            });
        }
        if !policy.read_only_paths.is_empty() && !self.granted_caps.flags.fs_read {
            return Err(LspError::InvalidPolicy {
                server_id: self.server_id.clone(),
                reason: "confinement policy grants read_only_paths without granted fs_read"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Attach a confined child handle so [`Self::revoke_parent`] immediately kills its process tree.
    pub async fn attach_child(
        &self,
        child_slot: Arc<Mutex<Option<ConfinedChild>>>,
    ) -> Result<(), LspError> {
        let mut guard = self.attached_children.lock().await;
        if self.is_revoked() {
            drop(guard);
            if let Some(mut child) = child_slot.lock().await.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; the caller gets `Revoked` either way"
                )]
                let _ = child.kill_tree().await;
            }
            return Err(LspError::Revoked {
                server_id: self.server_id.clone(),
                session_id: self.session_id,
            });
        }
        guard.push(child_slot);
        Ok(())
    }

    /// Revoke parent authority and immediately terminate all attached confined LSP server process trees.
    ///
    /// Every child is tried. If any kill fails, the first error is returned and the children
    /// that failed stay attached, so calling this again retries them.
    pub async fn revoke_parent(&self) -> Result<Vec<ExitStatus>, LspError> {
        self.revoked.store(true, Ordering::SeqCst);
        let mut slots = self.attached_children.lock().await;
        kill_children(&mut slots).await.map_err(|error| {
            LspError::Io(format!("kill_tree failed during LSP revocation: {error}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use super::*;

    struct FakeChild {
        name: &'static str,
        failures_left: u32,
    }

    impl KillChild for FakeChild {
        fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
            ready(match self.failures_left.checked_sub(1) {
                Some(left) => {
                    self.failures_left = left;
                    Err(io::Error::other(self.name))
                }
                None => Ok(ExitStatus::default()),
            })
        }
    }

    fn slot(name: &'static str, failures_left: u32) -> Arc<Mutex<Option<FakeChild>>> {
        Arc::new(Mutex::new(Some(FakeChild {
            name,
            failures_left,
        })))
    }

    #[tokio::test]
    async fn failed_kill_does_not_stop_the_others_and_is_retried() {
        let second = slot("second", 0);
        let mut slots = vec![slot("first", 1), Arc::clone(&second), slot("third", 1)];

        let error = kill_children(&mut slots)
            .await
            .expect_err("a failed kill must be reported");
        assert_eq!(error.to_string(), "first");
        assert!(second.lock().await.is_none(), "second child must be killed");
        assert_eq!(slots.len(), 2, "failed children must stay tracked");

        let statuses = kill_children(&mut slots)
            .await
            .expect("the retry must kill the remaining children");
        assert_eq!(statuses.len(), 2);
        assert!(slots.is_empty());
    }
}
