//! Strict fail-closed `file://` URI and workspace path containment utilities
//! (RFC-0001 v5 §4.3, R6, R15; faithful to upstream `src/lsp/uri.ts`).
//!
//! # Security Invariants
//! - Only `file://` URIs (with empty or `localhost` authority) or workspace-relative paths
//!   without `..` (`ParentDir`), backslashes, or NUL bytes are accepted.
//! - Percent-encoding is decoded BEFORE inspecting path components so `%2e%2e` (`..`) or
//!   `%00` cannot bypass lexical traversal checks.
//! - Every resolved path must be lexically contained beneath the normalized `workspace_root`,
//!   and if `workspace_root` exists on disk, the deepest existing ancestor is canonicalized
//!   to prevent symlink escape outside the authorized workspace.
//! - `WorkspaceEditProposal` targets additionally forbid reserved `.git`, `.oms`, and `.oms-*`
//!   metadata components so a malicious LSP server cannot propose edits to `.git/config`,
//!   `.git/hooks/*`, `.oms/config.toml`, or `.oms-*` metadata files.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::path::{Component, Path, PathBuf};

use oms_platform_fs_safe::{
    WorkspaceBoundary, WorkspacePathError, check_path_text, is_reserved_metadata_component,
    normalize_without_parent,
};
use oms_platform_user::canonicalize;

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;
use crate::error::LspError;

/// Normalized workspace root anchor used for fail-closed URI/path containment checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRoot {
    boundary: WorkspaceBoundary,
}

impl WorkspaceRoot {
    /// Construct a [`WorkspaceRoot`] from an absolute workspace directory path.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, LspError> {
        let boundary = WorkspaceBoundary::new(root.as_ref())
            .map_err(|error| path_error(error, "workspace_root"))?;
        Ok(Self { boundary })
    }

    /// Lexical absolute path of the workspace root.
    pub fn as_path(&self) -> &Path {
        self.boundary.as_path()
    }

    /// Canonical `file://` URI for the workspace root.
    pub fn root_uri(&self) -> String {
        path_to_file_uri(self.as_path())
    }

    /// Validate an input argument (either a `file://` URI or a relative/absolute file path)
    /// and return `(canonical_file_uri, normalized_abs_path, workspace_relative_slash_path)`.
    ///
    /// Fails closed with [`LspError::OutsideWorkspace`] if the path uses `..`, uses a
    /// non-`file://` scheme, resolves outside `workspace_root`, or escapes via symlink
    /// (including dangling symlinks).
    pub fn resolve_contained(&self, raw_uri_or_path: &str) -> Result<ContainedUri, LspError> {
        let trimmed =
            check_path_text(raw_uri_or_path).map_err(|error| path_error(error, raw_uri_or_path))?;
        let path = parse_uri_or_path(raw_uri_or_path, trimmed)?;
        let contained = self
            .boundary
            .resolve(&path)
            .map_err(|error| path_error(error, raw_uri_or_path))?;
        Ok(ContainedUri {
            uri: path_to_file_uri(&contained.absolute),
            relative_path: components_to_slash_string(&contained.relative),
            abs_path: contained.absolute,
        })
    }

    /// Workspace-relative form of a file path or `file://` URI, without looking at the filesystem.
    /// [`Self::resolve_contained`] still has to check it for symlinks.
    ///
    /// # Errors
    ///
    /// If the path uses `..` or lies outside the workspace.
    pub fn relative_without_io(&self, raw_uri_or_path: &str) -> Result<String, LspError> {
        let text =
            check_path_text(raw_uri_or_path).map_err(|error| path_error(error, raw_uri_or_path))?;
        let path = parse_uri_or_path(raw_uri_or_path, text)?;
        self.boundary
            .relative_without_io(&path)
            .map(|relative| components_to_slash_string(&relative))
            .map_err(|error| match error {
                WorkspacePathError::OutsideRoot { .. } => LspError::OutsideWorkspace {
                    target: raw_uri_or_path.to_owned(),
                    reason: "use a path relative to the workspace".to_owned(),
                },
                other => path_error(other, raw_uri_or_path),
            })
    }

    /// Strictly validate a server-supplied target URI inside a `WorkspaceEdit`.
    ///
    /// Requires an explicit `file://` URI contained within `workspace_root`, forbids `..`,
    /// forbids editing the workspace root directory itself, and forbids reserved `.git`, `.oms`,
    /// and `.oms-*` metadata paths (such as `.git/config`, `.git/hooks/*`, `.oms/config.toml`,
    /// or `.oms-meta.json`) on BOTH lexical and canonicalized paths so intra-workspace symlinks
    /// cannot target protected metadata.
    pub fn validate_edit_target_uri(&self, raw_uri: &str) -> Result<ContainedUri, LspError> {
        let trimmed = raw_uri.trim();
        if !trimmed.starts_with("file://") {
            return Err(LspError::OutsideWorkspace {
                target: raw_uri.to_owned(),
                reason: "WorkspaceEdit target must be an explicit `file://` URI".to_owned(),
            });
        }
        let contained = self.resolve_contained(trimmed)?;
        if contained.relative_path.is_empty() {
            return Err(LspError::InvalidWorkspaceEdit(
                "WorkspaceEdit target cannot be the workspace root directory itself".to_owned(),
            ));
        }
        check_no_reserved_metadata_segment(&contained.relative_path, raw_uri)?;

        if let Some(canon_root) = self.boundary.canonical_root() {
            let canon_full =
                resolve_canonical_with_tail(&contained.abs_path, &canon_root, raw_uri)?;
            let canon_rel =
                canon_full
                    .strip_prefix(&canon_root)
                    .map_err(|_| LspError::OutsideWorkspace {
                        target: raw_uri.to_owned(),
                        reason: format!(
                            "canonicalized target `{}` is outside canonical workspace root `{}`",
                            canon_full.display(),
                            canon_root.display()
                        ),
                    })?;
            let canon_rel_slash = components_to_slash_string(canon_rel);
            if canon_rel_slash.is_empty() {
                return Err(LspError::InvalidWorkspaceEdit(
                    "WorkspaceEdit target canonicalizes to workspace root directory".to_owned(),
                ));
            }
            check_no_reserved_metadata_segment(&canon_rel_slash, raw_uri)?;
        }

        Ok(contained)
    }
}

/// Validated, workspace-contained `file://` URI and its normalized paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedUri {
    /// Canonical percent-encoded `file:///...` URI.
    pub uri: String,
    /// Normalized absolute filesystem path inside the workspace.
    pub abs_path: PathBuf,
    /// Slash-separated path relative to the workspace root.
    pub relative_path: String,
}

/// Convert an absolute [`Path`] to a canonical percent-encoded `file://` URI.
pub fn path_to_file_uri(path: &Path) -> String {
    let raw = system::uri_path(path);
    let mut out = String::with_capacity("file://".len() + raw.len() + 8);
    out.push_str("file://");
    if !raw.starts_with('/') {
        out.push('/');
    }
    for &byte in raw.as_bytes() {
        if is_uri_path_unreserved(byte) || byte == b'/' {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0f));
        }
    }
    out
}

/// Convert a `file://` URI into an absolute [`PathBuf`], rejecting traversal (`..`),
/// bad authority, NUL bytes, or invalid UTF-8.
pub fn file_uri_to_path(uri: &str) -> Result<PathBuf, LspError> {
    let Some(rest) = uri.strip_prefix("file://") else {
        return Err(LspError::OutsideWorkspace {
            target: uri.to_owned(),
            reason: "expected `file://` URI scheme".to_owned(),
        });
    };
    parse_file_uri_body(uri, rest)
}

/// Returns `true` when `text` begins with the RFC 3986 `file:` URI scheme in any ASCII case.
pub(crate) fn has_file_scheme(text: &str) -> bool {
    text.as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"file:"))
}

fn parse_uri_or_path(raw_uri_or_path: &str, trimmed: &str) -> Result<PathBuf, LspError> {
    if let Some(rest) = trimmed.strip_prefix("file://") {
        parse_file_uri_body(trimmed, rest)
    } else if has_file_scheme(trimmed) || trimmed.contains("://") {
        Err(LspError::OutsideWorkspace {
            target: raw_uri_or_path.to_owned(),
            reason: "only canonical lowercase `file://` URIs are permitted".to_owned(),
        })
    } else {
        Ok(PathBuf::from(trimmed))
    }
}

fn parse_file_uri_body(full_uri: &str, after_scheme: &str) -> Result<PathBuf, LspError> {
    // Reject query `?` or fragment `#` tricks that could smuggle path suffixes.
    if after_scheme.contains('?') || after_scheme.contains('#') {
        return Err(LspError::OutsideWorkspace {
            target: full_uri.to_owned(),
            reason: "query strings and fragments are not permitted in file:// URIs".to_owned(),
        });
    }

    let raw_path_part = if after_scheme.starts_with('/') {
        after_scheme
    } else if let Some(local_path) = after_scheme
        .strip_prefix("localhost")
        .filter(|rest| rest.starts_with('/'))
    {
        local_path
    } else {
        return Err(LspError::OutsideWorkspace {
            target: full_uri.to_owned(),
            reason: "remote host authorities are forbidden in file:// URIs".to_owned(),
        });
    };

    let decoded = percent_decode_utf8(raw_path_part, full_uri)?;
    if decoded.contains('\0') || decoded.contains('\\') {
        return Err(LspError::OutsideWorkspace {
            target: full_uri.to_owned(),
            reason: "decoded URI contains forbidden NUL byte or backslash".to_owned(),
        });
    }

    let path = system::local_path(&decoded);
    if !path.is_absolute() {
        return Err(LspError::OutsideWorkspace {
            target: full_uri.to_owned(),
            reason: "decoded file:// URI is not an absolute path".to_owned(),
        });
    }

    normalize_without_parent(&path).map_err(|error| path_error(error, full_uri))
}

fn path_error(error: WorkspacePathError, target: &str) -> LspError {
    let reason = match error {
        WorkspacePathError::RootNotAbsolute { .. } => {
            return LspError::InvalidArgument(error.to_string());
        }
        WorkspacePathError::Empty => {
            return LspError::InvalidArgument("file path or URI must not be empty".to_owned());
        }
        WorkspacePathError::HomeDirectory => {
            "home-directory tilde expansion is outside workspace".to_owned()
        }
        other => other.to_string(),
    };
    LspError::OutsideWorkspace {
        target: target.to_owned(),
        reason,
    }
}

pub(crate) fn check_no_reserved_metadata_segment(
    relative_slash: &str,
    raw_uri: &str,
) -> Result<(), LspError> {
    for segment in relative_slash.split('/') {
        let stripped = segment
            .split(':')
            .next()
            .unwrap_or(segment)
            .trim_end_matches(['.', ' ']);
        if is_reserved_metadata_component(segment) || is_reserved_metadata_component(stripped) {
            return Err(LspError::ProtectedWorkspacePath {
                target: raw_uri.to_owned(),
                reason: "WorkspaceEdit proposals targeting reserved `.git`/`.oms` metadata are forbidden"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn resolve_canonical_with_tail(
    candidate: &Path,
    canonical_root: &Path,
    label: &str,
) -> Result<PathBuf, LspError> {
    let mut missing_segments: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor: Option<&Path> = Some(candidate);
    while let Some(current) = cursor {
        match std::fs::symlink_metadata(current) {
            Ok(_) => {
                let mut canon =
                    canonicalize(current).map_err(|error| LspError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: format!(
                            "failed canonicalizing `{}` (possible dangling symlink): {error}",
                            current.display()
                        ),
                    })?;
                if !canon.starts_with(canonical_root) {
                    return Err(LspError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: format!(
                            "symlink escapes workspace root (`{}` -> `{}`)",
                            current.display(),
                            canon.display()
                        ),
                    });
                }
                for seg in missing_segments.into_iter().rev() {
                    canon.push(seg);
                }
                return Ok(canon);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(name) = current.file_name() {
                    missing_segments.push(name.to_os_string());
                }
                cursor = current.parent();
            }
            Err(err) => {
                return Err(LspError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: format!("failed inspecting `{}`: {err}", current.display()),
                });
            }
        }
    }
    Ok(candidate.to_path_buf())
}

fn components_to_slash_string(rel: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(segment) = comp {
            parts.push(segment.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

fn percent_decode_utf8(input: &str, label: &str) -> Result<String, LspError> {
    let mut remaining = input.as_bytes();
    let mut out = Vec::with_capacity(remaining.len());
    while let Some((&byte, tail)) = remaining.split_first() {
        if byte == b'%' {
            let [high, low, after @ ..] = tail else {
                return Err(LspError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: "truncated percent-encoding in file:// URI".to_owned(),
                });
            };
            let hi = from_hex(*high).ok_or_else(|| LspError::OutsideWorkspace {
                target: label.to_owned(),
                reason: "invalid hex digit in percent-encoded file:// URI".to_owned(),
            })?;
            let lo = from_hex(*low).ok_or_else(|| LspError::OutsideWorkspace {
                target: label.to_owned(),
                reason: "invalid hex digit in percent-encoded file:// URI".to_owned(),
            })?;
            out.push((hi << 4) | lo);
            remaining = after;
        } else {
            out.push(byte);
            remaining = tail;
        }
    }
    String::from_utf8(out).map_err(|error| LspError::OutsideWorkspace {
        target: label.to_owned(),
        reason: format!("non-UTF-8 percent-decoded path: {error}"),
    })
}

const fn is_uri_path_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':')
}

const fn hex_upper(nibble: u8) -> char {
    match nibble & 0x0f {
        0..=9 => (b'0' + (nibble & 0x0f)) as char,
        n => (b'A' + (n - 10)) as char,
    }
}

const fn from_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Infer an LSP `languageId` from a file extension when the caller omits `language_id`.
pub fn infer_language_id(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
    {
        "rs" => "rust",
        "ts" | "mts" | "cts" => "typescript",
        "tsx" => "typescriptreact",
        "js" | "mjs" | "cjs" => "javascript",
        "jsx" => "javascriptreact",
        "py" | "pyi" => "python",
        "go" => "go",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" | "mm" => "cpp",
        "java" => "java",
        "kt" | "kts" => "kotlin",
        "cs" => "csharp",
        "swift" => "swift",
        "rb" | "rake" | "gemspec" | "erb" => "ruby",
        "ex" | "exs" | "heex" | "eex" => "elixir",
        "nix" => "nix",
        "php" => "php",
        "lua" => "lua",
        "zig" => "zig",
        "sh" | "bash" => "shellscript",
        "html" => "html",
        "css" => "css",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "json" => "json",
        "jsonc" => "jsonc",
        "md" | "markdown" => "markdown",
        _ => "plaintext",
    }
}
