//! Configuration of the LSP tool and its language servers.

use std::{path::PathBuf, time::Duration};

use oms_kernel::{AuthorityLayers, CapabilitySet, ResourceScope};

use crate::{
    catalog::DiscoveredServer, framing::DEFAULT_MAX_FRAME_BYTES, mux::DEFAULT_LSP_REQUEST_TIMEOUT,
};

/// Execution backend mode for language server subprocesses spawned by [`LspTool`](super::LspTool).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LspExecutionMode {
    /// Unconfined process in its own process tree, with a clean environment. The server has the
    /// full access of the user, so this must be an explicit choice.
    CleanEnvProcess,
    /// The sandbox of the system with read access to the workspace, and without
    /// network, file writes or subprocesses. If the system cannot confine the server, it is not
    /// started.
    #[default]
    OsConfined,
}

/// A language server and the files it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageServer {
    /// Absolute path of the executable.
    pub program: PathBuf,
    pub args: Vec<String>,
    /// LSP language IDs (`rust`, `typescript`) or file extensions. Empty for every language that no
    /// other server names.
    pub languages: Vec<String>,
    pub execution_mode: LspExecutionMode,
    /// Environment of the server. `None` for a minimal one without the user's `HOME` and `PATH`.
    pub env: Option<Vec<(String, String)>>,
}

impl LanguageServer {
    pub(super) fn handles(&self, language: &str, extension: Option<&str>) -> bool {
        self.languages.iter().any(|name| {
            name.eq_ignore_ascii_case(language)
                || extension.is_some_and(|extension| name.eq_ignore_ascii_case(extension))
        })
    }
}

/// Configuration for [`LspTool`](super::LspTool).
#[derive(Debug, Clone)]
pub struct LspToolConfig {
    /// Authorized workspace root directory.
    pub workspace_dir: PathBuf,
    /// Language server executable path (if `None`, spawn requests fail closed unless configured).
    pub server_program: Option<PathBuf>,
    /// Command-line arguments passed to the language server executable.
    pub server_args: Vec<String>,
    /// Servers for certain languages. `server_program` is used for all others.
    pub language_servers: Vec<LanguageServer>,
    /// Per-request JSON-RPC timeout.
    pub request_timeout: Duration,
    /// Maximum `Content-Length` frame size in bytes (checked pre-allocation).
    pub max_frame_bytes: usize,
    /// Subprocess execution & confinement backend mode.
    pub execution_mode: LspExecutionMode,
    /// Workspace [`ResourceScope`] used for `oms-kernel` capability attenuation checks.
    pub workspace_scope: ResourceScope,
    /// Optional parent session [`CapabilitySet`] used for transitive attenuation via
    /// [`oms_kernel::delegate_capabilities`].
    pub parent_capabilities: Option<CapabilitySet>,
    /// Optional 6-layer [`AuthorityLayers`] evaluated via [`oms_kernel::admit_capability`].
    pub authority_layers: Option<AuthorityLayers>,
    /// When `true`, empty `invocation.granted_capabilities` is also denied for confined server
    /// starts and queries. Starting an unconfined (`CleanEnvProcess`) server always requires
    /// explicit full invocation grants regardless of this flag.
    pub require_invocation_grants: bool,
    /// Additional LSP method names permitted for `request` beyond
    /// [`crate::DEFAULT_ALLOWED_RAW_LSP_METHODS`] (still subject to
    /// [`crate::DENIED_RAW_LSP_METHODS`]).
    pub extra_allowed_raw_methods: Vec<String>,
}

impl LspToolConfig {
    /// Create a new [`LspToolConfig`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            server_program: None,
            server_args: Vec::new(),
            language_servers: Vec::new(),
            request_timeout: DEFAULT_LSP_REQUEST_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            execution_mode: LspExecutionMode::default(),
            workspace_scope: ResourceScope::Single(1),
            parent_capabilities: None,
            authority_layers: None,
            require_invocation_grants: false,
            extra_allowed_raw_methods: Vec::new(),
        }
    }

    /// Configure the language server executable path and arguments.
    pub fn with_server_command<I, S>(mut self, program: impl Into<PathBuf>, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.server_program = Some(program.into());
        self.server_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Add a server for certain languages.
    pub fn with_language_server(mut self, server: LanguageServer) -> Self {
        self.language_servers.push(server);
        self
    }

    /// Override per-request JSON-RPC timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Override maximum `Content-Length` frame cap in bytes.
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(64);
        self
    }

    /// Set the execution mode of `server_program` (`OsConfined` by default, `CleanEnvProcess` to
    /// start the server unconfined).
    pub fn with_execution_mode(mut self, mode: LspExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }

    /// Enforce transitive capability attenuation from `parent_caps` on every spawn/call.
    pub fn with_parent_capabilities(
        mut self,
        parent_caps: CapabilitySet,
        workspace_scope: ResourceScope,
    ) -> Self {
        self.parent_capabilities = Some(parent_caps);
        self.workspace_scope = workspace_scope;
        self
    }

    /// Enforce 6-layer kernel capability admission via [`oms_kernel::admit_capability`].
    pub fn with_authority_layers(
        mut self,
        layers: AuthorityLayers,
        workspace_scope: ResourceScope,
    ) -> Self {
        self.authority_layers = Some(layers);
        self.workspace_scope = workspace_scope;
        self
    }

    /// Require explicit capability grants on every `ToolInvocation`.
    pub fn with_require_invocation_grants(mut self, require: bool) -> Self {
        self.require_invocation_grants = require;
        self
    }

    /// Allow additional safe LSP method names for raw `request` calls.
    pub fn with_extra_allowed_raw_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_allowed_raw_methods
            .extend(methods.into_iter().map(Into::into));
        self
    }

    /// Add all resolved servers from [`crate::discover_workspace_servers`] using the configured
    /// [`Self::execution_mode`].
    pub fn with_discovered_servers(mut self, discovered: &[DiscoveredServer]) -> Self {
        for server in discovered {
            if let Some(lang_server) = server.to_language_server(self.execution_mode) {
                self.language_servers.push(lang_server);
            }
        }
        self
    }
}
