//! Transitive capability attenuation (`oms_kernel::delegate_capabilities`), capability
//! admission (`oms_kernel::admit_capability`), and process tree revocation supervision
//! (`oms_confinement::ConfinedChild::kill_tree`) for language server subprocesses
//! (RFC-0001 v5 §4.3, R6, R15).

use std::process::ExitStatus;

use oms_confinement::{ChildSlot, ConfinementPolicy, RevocableChildren, Revoked, TreeSlot};
use oms_contracts::{AuthorizationDomain, CapabilitySpec, ResourceHandleId, SessionId};
use oms_kernel::{
    AuthorityLayers, CapFlags, CapabilitySet, KernelError, ResourceScope, admit_capability,
    delegate_capabilities,
};

use crate::error::LspError;

/// Canonical program handle for language server binaries in `oms-module.toml` and `ToolDescriptor`.
pub const LSP_SERVER_PROGRAM_HANDLE: &str = "lsp-server";

/// Canonical workspace root handle in `oms-module.toml` and `ToolDescriptor`.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Whether `allowed_program_handles` authorizes launching the language server (`lsp-server`).
pub(crate) fn authorizes_lsp_program_handle(allowed_program_handles: &[ResourceHandleId]) -> bool {
    allowed_program_handles
        .iter()
        .any(|handle| handle.as_str() == LSP_SERVER_PROGRAM_HANDLE)
}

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

/// Minimum [`CapabilitySet`] required to spawn an unconfined (`CleanEnvProcess`) language server:
/// `fs_read = true`, `fs_write = true`, `process_spawn = true`, and `network_connect = true` on
/// `workspace_scope`, with `secret_use = false` and `delegate = false`.
pub(crate) fn required_unconfined_lsp_server_capabilities(
    workspace_scope: ResourceScope,
) -> CapabilitySet {
    let mut capabilities = required_lsp_server_capabilities(workspace_scope);
    capabilities.flags.fs_write = true;
    capabilities.flags.network_connect = true;
    capabilities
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

/// Admit capabilities for an unconfined (`CleanEnvProcess`) language server against the 6-layer
/// [`AuthorityLayers`] via [`oms_kernel::admit_capability`].
pub(crate) fn admit_unconfined_lsp_capabilities(
    layers: &AuthorityLayers,
    workspace_scope: ResourceScope,
) -> Result<CapabilitySet, LspError> {
    admit_lsp_capabilities(layers, workspace_scope)?;
    let eff = layers.effective();
    if !eff.flags.fs_write {
        return Err(LspError::CapabilityDenied {
            op: "lsp_spawn".to_owned(),
            reason: "effective authority lacks FsWrite capability for unconfined LSP server"
                .to_owned(),
        });
    }
    if !eff.flags.network_connect {
        return Err(LspError::CapabilityDenied {
            op: "lsp_spawn".to_owned(),
            reason: "effective authority lacks NetworkConnect capability for unconfined LSP server"
                .to_owned(),
        });
    }
    let required = required_unconfined_lsp_server_capabilities(workspace_scope);
    admit_capability(layers, &required).map_err(|_| LspError::CapabilityDenied {
        op: "lsp_admit".to_owned(),
        reason: "requested unconfined LSP authority exceeds effective session authority".to_owned(),
    })
}

/// Convert a slice of [`CapabilitySpec`] grants from a [`oms_contracts::ToolInvocation`]
/// into an [`oms_kernel::CapabilitySet`] anchored at `workspace_scope`.
///
/// Only `ProcessSpawn` grants authorizing [`LSP_SERVER_PROGRAM_HANDLE`] contribute
/// `process_spawn` (and `network_connect` when `allow_network` is `true`).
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
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                allow_network,
            } => {
                if authorizes_lsp_program_handle(allowed_program_handles) {
                    flags.process_spawn = true;
                    if *allow_network {
                        flags.network_connect = true;
                    }
                    has_any_resource = true;
                }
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

/// Authority principal representing one language server subprocess bound to a parent session.
///
/// Enforces RFC-0001 §4.3 transitive capability attenuation (`granted_caps ⊆ parent_caps`)
/// via [`oms_kernel::delegate_capabilities`] and immediate termination of the whole process tree
/// upon shutdown or parent revocation, whether the server runs confined or not.
#[derive(Debug)]
pub struct LspServerPrincipal {
    pub server_id: String,
    pub session_id: SessionId,
    pub auth_domain: AuthorizationDomain,
    pub parent_caps: CapabilitySet,
    pub granted_caps: CapabilitySet,
    children: RevocableChildren,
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
            children: RevocableChildren::new(),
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
        self.children.is_revoked()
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
        let grants_read =
            !(policy.read_only_paths.is_empty() && policy.executable_paths.is_empty());
        if grants_read && !self.granted_caps.flags.fs_read {
            return Err(LspError::InvalidPolicy {
                server_id: self.server_id.clone(),
                reason: "confinement policy grants read_only_paths or executable_paths without granted fs_read"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Attach a confined child handle so [`Self::revoke_parent`] immediately kills its process tree.
    pub async fn attach_child(&self, child_slot: ChildSlot) -> Result<(), LspError> {
        self.children
            .attach(child_slot)
            .await
            .map_err(|Revoked| self.revoked_error())
    }

    /// Attach an unconfined child so [`Self::revoke_parent`] immediately kills its process tree.
    pub async fn attach_unconfined_child(&self, tree_slot: TreeSlot) -> Result<(), LspError> {
        self.children
            .attach_tree(tree_slot)
            .await
            .map_err(|Revoked| self.revoked_error())
    }

    fn revoked_error(&self) -> LspError {
        LspError::Revoked {
            server_id: self.server_id.clone(),
            session_id: self.session_id,
        }
    }

    /// Revoke parent authority and immediately terminate all attached LSP server process trees.
    ///
    /// Every child is tried. If any kill fails, the first error is returned and the children
    /// that failed stay attached, so calling this again retries them.
    pub async fn revoke_parent(&self) -> Result<Vec<ExitStatus>, LspError> {
        self.children.revoke().await.map_err(|error| {
            LspError::Io(format!("kill_tree failed during LSP revocation: {error}"))
        })
    }
}
