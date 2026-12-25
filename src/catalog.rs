//! Built-in default LSP server catalog and root-marker project auto-discovery
//! (faithful to upstream `src/lsp/defaults.json` and `src/lsp/config.ts`).

use std::{
    collections::BTreeSet,
    env,
    path::{Component, Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError, glob_match};
use serde::{Deserialize, Serialize};

use crate::{
    error::LspError,
    tool::{LanguageServer, LspExecutionMode},
    uri::WorkspaceRoot,
};

/// Maximum number of root directory entries scanned during workspace marker auto-discovery.
pub const MAX_DISCOVERY_ROOT_ENTRIES: usize = 4096;

/// Specification for one built-in language server in [`BUILTIN_LSP_SERVERS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinServerSpec {
    pub id: &'static str,
    pub command: &'static str,
    pub args: &'static [&'static str],
    pub file_extensions: &'static [&'static str],
    pub language_ids: &'static [&'static str],
    pub root_markers: &'static [&'static str],
    pub is_linter: bool,
}

impl BuiltinServerSpec {
    /// Whether this built-in server handles the file extension of `path`.
    pub fn handles_file(&self, path: &Path) -> bool {
        let Some(ext) = path.extension().and_then(|value| value.to_str()) else {
            return false;
        };
        self.file_extensions
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(ext))
    }

    /// Whether this built-in server handles the LSP `language_id`.
    pub fn handles_language(&self, language_id: &str) -> bool {
        self.language_ids
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(language_id))
    }
}

/// Canonical built-in default language server catalog (16 primary language servers).
pub const BUILTIN_LSP_SERVERS: &[BuiltinServerSpec] = &[
    BuiltinServerSpec {
        id: "rust-analyzer",
        command: "rust-analyzer",
        args: &[],
        file_extensions: &["rs"],
        language_ids: &["rust"],
        root_markers: &["Cargo.toml", "rust-analyzer.toml"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "typescript-language-server",
        command: "typescript-language-server",
        args: &["--stdio"],
        file_extensions: &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
        language_ids: &[
            "typescript",
            "typescriptreact",
            "javascript",
            "javascriptreact",
        ],
        root_markers: &["package.json", "tsconfig.json", "jsconfig.json"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "gopls",
        command: "gopls",
        args: &["serve"],
        file_extensions: &["go"],
        language_ids: &["go"],
        root_markers: &["go.mod", "go.work", "go.sum"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "pyright-langserver",
        command: "pyright-langserver",
        args: &["--stdio"],
        file_extensions: &["py", "pyi"],
        language_ids: &["python"],
        root_markers: &[
            "pyproject.toml",
            "pyrightconfig.json",
            "setup.py",
            "setup.cfg",
            "requirements.txt",
            "Pipfile",
        ],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "clangd",
        command: "clangd",
        args: &[
            "--background-index",
            "--clang-tidy",
            "--header-insertion=iwyu",
        ],
        file_extensions: &["c", "cpp", "cc", "cxx", "h", "hpp", "hxx", "hh", "m", "mm"],
        language_ids: &["c", "cpp"],
        root_markers: &[
            "compile_commands.json",
            "CMakeLists.txt",
            ".clangd",
            ".clang-format",
            "Makefile",
        ],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "zls",
        command: "zls",
        args: &[],
        file_extensions: &["zig"],
        language_ids: &["zig"],
        root_markers: &["build.zig", "build.zig.zon", "zls.json"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "lua-language-server",
        command: "lua-language-server",
        args: &[],
        file_extensions: &["lua"],
        language_ids: &["lua"],
        root_markers: &[
            ".luarc.json",
            ".luarc.jsonc",
            ".luacheckrc",
            ".stylua.toml",
            "stylua.toml",
        ],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "nil",
        command: "nil",
        args: &[],
        file_extensions: &["nix"],
        language_ids: &["nix"],
        root_markers: &["flake.nix", "default.nix", "shell.nix"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "marksman",
        command: "marksman",
        args: &["server"],
        file_extensions: &["md", "markdown"],
        language_ids: &["markdown"],
        root_markers: &[".marksman.toml", ".git"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "taplo",
        command: "taplo",
        args: &["lsp", "stdio"],
        file_extensions: &["toml"],
        language_ids: &["toml"],
        root_markers: &["taplo.toml", ".taplo.toml", "Cargo.toml", "pyproject.toml"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "yaml-language-server",
        command: "yaml-language-server",
        args: &["--stdio"],
        file_extensions: &["yaml", "yml"],
        language_ids: &["yaml"],
        root_markers: &[
            ".yamllint",
            ".yamllint.yml",
            ".yamllint.yaml",
            ".github",
            "docker-compose.yml",
            "docker-compose.yaml",
            ".git",
        ],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "vscode-json-language-server",
        command: "vscode-json-language-server",
        args: &["--stdio"],
        file_extensions: &["json", "jsonc"],
        language_ids: &["json", "jsonc"],
        root_markers: &["package.json", "tsconfig.json", ".git"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "sourcekit-lsp",
        command: "sourcekit-lsp",
        args: &[],
        file_extensions: &["swift"],
        language_ids: &["swift"],
        root_markers: &[
            "Package.swift",
            "*.xcodeproj",
            "*.xcworkspace",
            "project.yml",
            ".swiftpm",
        ],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "jdtls",
        command: "jdtls",
        args: &[],
        file_extensions: &["java"],
        language_ids: &["java"],
        root_markers: &[
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            ".project",
        ],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "ruby-lsp",
        command: "ruby-lsp",
        args: &[],
        file_extensions: &["rb", "rake", "gemspec", "erb"],
        language_ids: &["ruby"],
        root_markers: &["Gemfile", ".ruby-version", ".ruby-gemset"],
        is_linter: false,
    },
    BuiltinServerSpec {
        id: "elixir-ls",
        command: "elixir-ls",
        args: &[],
        file_extensions: &["ex", "exs", "heex", "eex"],
        language_ids: &["elixir"],
        root_markers: &["mix.exs", "mix.lock"],
        is_linter: false,
    },
];

/// Look up a built-in server specification by its `id` or `command` name (case-insensitive).
pub fn lookup_builtin_server(id_or_command: &str) -> Option<&'static BuiltinServerSpec> {
    BUILTIN_LSP_SERVERS.iter().find(|spec| {
        spec.id.eq_ignore_ascii_case(id_or_command)
            || spec.command.eq_ignore_ascii_case(id_or_command)
    })
}

/// Return all built-in server specifications whose `file_extensions` match `path`.
pub fn builtin_servers_for_file(path: &Path) -> Vec<&'static BuiltinServerSpec> {
    BUILTIN_LSP_SERVERS
        .iter()
        .filter(|spec| spec.handles_file(path))
        .collect()
}

/// Options controlling workspace server discovery and binary resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerDiscoveryOptions {
    /// Explicit search directories checked instead of `PATH`. When `None`, reads `PATH`.
    pub search_paths: Option<Vec<PathBuf>>,
    /// When `true`, also checks project-local bin directories (`node_modules/.bin`, `.venv/bin`,
    /// `vendor/bundle/bin`) inside the workspace before `PATH`. Disabled (`false`) by default so
    /// untrusted repositories cannot hijack server binaries automatically.
    pub allow_project_local_bins: bool,
}

/// One built-in language server matched by workspace root markers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredServer {
    pub id: String,
    pub command: String,
    pub args: Vec<String>,
    pub languages: Vec<String>,
    pub file_extensions: Vec<String>,
    pub matched_markers: Vec<String>,
    pub resolved_program: Option<PathBuf>,
}

impl DiscoveredServer {
    /// Convert this discovered server into a [`LanguageServer`] entry when its executable was
    /// resolved on disk.
    pub fn to_language_server(&self, execution_mode: LspExecutionMode) -> Option<LanguageServer> {
        let program = self.resolved_program.clone()?;
        let mut languages = self.languages.clone();
        for ext in &self.file_extensions {
            if !languages
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(ext))
            {
                languages.push(ext.clone());
            }
        }
        Some(LanguageServer {
            program,
            args: self.args.clone(),
            languages,
            execution_mode,
            env: None,
        })
    }
}

/// Discover built-in language servers whose root markers exist at `workspace_dir`, resolving
/// executables from `search_paths` (or `PATH` when `None`).
pub fn discover_workspace_servers(
    workspace_dir: &Path,
    search_paths: Option<&[PathBuf]>,
) -> Result<Vec<DiscoveredServer>, LspError> {
    let options = ServerDiscoveryOptions {
        search_paths: search_paths.map(<[PathBuf]>::to_vec),
        allow_project_local_bins: false,
    };
    discover_workspace_servers_with_options(workspace_dir, &options)
}

/// Discover built-in language servers at `workspace_dir` using `options`.
///
/// Inspects root markers strictly through [`ConfinedRoot`] without following symlinks outside
/// the workspace.
pub fn discover_workspace_servers_with_options(
    workspace_dir: &Path,
    options: &ServerDiscoveryOptions,
) -> Result<Vec<DiscoveredServer>, LspError> {
    let workspace = WorkspaceRoot::new(workspace_dir)?;
    let root = ConfinedRoot::open(workspace.as_path()).map_err(|error| {
        LspError::Io(format!(
            "failed opening workspace root `{}` for LSP discovery: {error}",
            workspace.as_path().display()
        ))
    })?;
    let listing = root
        .list_dir_page_bounded("", MAX_DISCOVERY_ROOT_ENTRIES)
        .map_err(|error| {
            LspError::Io(format!(
                "failed listing workspace root `{}` for LSP discovery: {error}",
                workspace.as_path().display()
            ))
        })?;
    let root_names: BTreeSet<String> = listing
        .entries
        .into_iter()
        .map(|entry| entry.name)
        .collect();

    let resolved_dirs = build_search_dirs(workspace.as_path(), &root, &root_names, options);
    let mut discovered = Vec::new();

    for spec in BUILTIN_LSP_SERVERS {
        let matched = match_root_markers(&root_names, spec.root_markers);
        if matched.is_empty() {
            continue;
        }
        let resolved_program = resolve_command_in_dirs(spec.command, &resolved_dirs);
        discovered.push(DiscoveredServer {
            id: spec.id.to_owned(),
            command: spec.command.to_owned(),
            args: spec.args.iter().map(|&arg| arg.to_owned()).collect(),
            languages: spec
                .language_ids
                .iter()
                .map(|&lang| lang.to_owned())
                .collect(),
            file_extensions: spec
                .file_extensions
                .iter()
                .map(|&ext| ext.to_owned())
                .collect(),
            matched_markers: matched,
            resolved_program,
        });
    }

    Ok(discovered)
}

fn match_root_markers(root_names: &BTreeSet<String>, markers: &[&str]) -> Vec<String> {
    let mut matched = Vec::new();
    for &marker in markers {
        if marker.contains(['*', '?', '[']) {
            if let Some(found) = root_names.iter().find(|name| glob_match(marker, name)) {
                matched.push(found.clone());
            }
        } else if root_names.contains(marker) {
            matched.push(marker.to_owned());
        }
    }
    matched
}

const PROJECT_LOCAL_BIN_CANDIDATES: &[(&[&str], &str)] = &[
    (
        &[
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        ],
        "node_modules/.bin",
    ),
    (
        &[
            "pyproject.toml",
            "pyrightconfig.json",
            "requirements.txt",
            "setup.py",
            "Pipfile",
        ],
        ".venv/bin",
    ),
    (
        &[
            "pyproject.toml",
            "pyrightconfig.json",
            "requirements.txt",
            "setup.py",
            "Pipfile",
        ],
        ".venv/Scripts",
    ),
    (&["Gemfile", "Gemfile.lock"], "vendor/bundle/bin"),
];

fn build_search_dirs(
    workspace_dir: &Path,
    confined_root: &ConfinedRoot,
    root_names: &BTreeSet<String>,
    options: &ServerDiscoveryOptions,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if options.allow_project_local_bins {
        for &(markers, rel_bin_dir) in PROJECT_LOCAL_BIN_CANDIDATES {
            let has_marker = markers.iter().any(|&marker| root_names.contains(marker));
            if has_marker {
                match confined_root.stat_entry(rel_bin_dir) {
                    Ok(entry) if entry.kind == oms_platform_fs_safe::EntryKind::Directory => {
                        dirs.push(workspace_dir.join(rel_bin_dir));
                    }
                    Ok(_) | Err(FsSafeError::NotFound { .. } | _) => {}
                }
            }
        }
    }

    if let Some(ref explicit) = options.search_paths {
        dirs.extend(explicit.iter().cloned());
    } else if let Some(path_var) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_var));
    }
    dirs
}

/// Resolve a bare executable name across absolute directories in `search_dirs`, checking
/// platform executable extensions. Non-absolute `PATH` entries (such as `""` or `"."`) are
/// skipped so commands are never resolved relative to the current working directory.
pub(crate) fn resolve_command_in_dirs(command: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    let candidate_path = Path::new(command);
    if candidate_path.is_absolute() {
        return is_executable_file(candidate_path).then(|| candidate_path.to_path_buf());
    }
    let mut components = candidate_path.components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return None;
    }

    for dir in search_dirs {
        if !dir.is_absolute() {
            continue;
        }
        let direct = dir.join(command);
        if is_executable_file(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{command}.{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_command_in_dirs_skips_relative_and_empty_path_entries() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let abs_bin = tmp.path().join("abs-bin");
        std::fs::create_dir_all(&abs_bin).expect("mkdir abs-bin");

        let exe_name = if cfg!(windows) {
            "sample-tool.exe"
        } else {
            "sample-tool"
        };
        let abs_exe = abs_bin.join(exe_name);
        std::fs::write(&abs_exe, b"bin").expect("write abs_exe");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&abs_exe, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }

        // Empty and relative search directories must be ignored completely.
        let relative_only = vec![
            PathBuf::new(),
            PathBuf::from("."),
            PathBuf::from("./target"),
            PathBuf::from("relative/bin"),
        ];
        assert_eq!(resolve_command_in_dirs("Cargo.toml", &relative_only), None);
        assert_eq!(resolve_command_in_dirs("sample-tool", &relative_only), None);

        // Multi-component relative command names must be rejected even with an absolute search dir.
        assert_eq!(
            resolve_command_in_dirs("./sample-tool", std::slice::from_ref(&abs_bin)),
            None
        );
        assert_eq!(
            resolve_command_in_dirs("../abs-bin/sample-tool", std::slice::from_ref(&abs_bin)),
            None
        );

        // Absolute search dir after skipped relative entries resolves cleanly.
        let mixed = vec![PathBuf::new(), PathBuf::from("."), abs_bin];
        assert_eq!(
            resolve_command_in_dirs("sample-tool", &mixed),
            Some(abs_exe)
        );

        // If the current test binary lives beneath CWD, verify its relative parent is skipped
        // while its absolute parent resolves.
        if let (Ok(cwd), Ok(exe)) = (env::current_dir(), env::current_exe()) {
            if let (Some(abs_parent), Some(file_name)) =
                (exe.parent(), exe.file_name().and_then(|name| name.to_str()))
            {
                if let Ok(rel_parent) = abs_parent.strip_prefix(&cwd) {
                    if !rel_parent.as_os_str().is_empty() {
                        assert_eq!(
                            resolve_command_in_dirs(file_name, &[rel_parent.to_path_buf()]),
                            None
                        );
                        assert_eq!(
                            resolve_command_in_dirs(file_name, &[abs_parent.to_path_buf()]),
                            Some(exe)
                        );
                    }
                }
            }
        }
    }
}
