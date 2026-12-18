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
//! - `WorkspaceEditProposal` targets additionally forbid `.git` repository metadata components
//!   so a malicious LSP server cannot propose edits to `.git/config` or `.git/hooks/*`.

use crate::error::LspError;
use std::path::{Component, Path, PathBuf};

/// Normalized workspace root anchor used for fail-closed URI/path containment checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRoot {
    lexical_root: PathBuf,
    canonical_root: Option<PathBuf>,
}

impl WorkspaceRoot {
    /// Construct a [`WorkspaceRoot`] from an absolute workspace directory path.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, LspError> {
        let raw = root.as_ref();
        if !raw.is_absolute() {
            return Err(LspError::InvalidArgument(format!(
                "workspace_root `{}` must be an absolute path",
                raw.display()
            )));
        }
        let lexical_root = normalize_lexical_no_parent(raw, "workspace_root")?;
        let canonical_root = std::fs::canonicalize(&lexical_root).ok();
        Ok(Self {
            lexical_root,
            canonical_root,
        })
    }

    /// Lexical absolute path of the workspace root.
    pub fn as_path(&self) -> &Path {
        &self.lexical_root
    }

    /// Canonical `file://` URI for the workspace root.
    pub fn root_uri(&self) -> String {
        path_to_file_uri(&self.lexical_root)
    }

    /// Validate an input argument (either a `file://` URI or a relative/absolute file path)
    /// and return `(canonical_file_uri, normalized_abs_path, workspace_relative_slash_path)`.
    ///
    /// Fails closed with [`LspError::OutsideWorkspace`] if the path uses `..`, uses a
    /// non-`file://` scheme, resolves outside `workspace_root`, or escapes via symlink.
    pub fn resolve_contained(&self, raw_uri_or_path: &str) -> Result<ContainedUri, LspError> {
        let trimmed = raw_uri_or_path.trim();
        if trimmed.is_empty() {
            return Err(LspError::InvalidArgument(
                "file path or URI must not be empty".to_owned(),
            ));
        }
        if trimmed.contains('\0') || trimmed.contains('\\') {
            return Err(LspError::OutsideWorkspace {
                target: raw_uri_or_path.to_owned(),
                reason: "NUL byte or backslash is forbidden".to_owned(),
            });
        }
        if trimmed.starts_with('~') {
            return Err(LspError::OutsideWorkspace {
                target: raw_uri_or_path.to_owned(),
                reason: "home-directory tilde expansion is outside workspace".to_owned(),
            });
        }

        let candidate_path = if let Some(rest) = trimmed.strip_prefix("file://") {
            parse_file_uri_body(trimmed, rest)?
        } else if trimmed.contains("://") {
            return Err(LspError::OutsideWorkspace {
                target: raw_uri_or_path.to_owned(),
                reason: "only `file://` URIs are permitted".to_owned(),
            });
        } else {
            let p = Path::new(trimmed);
            if p.is_absolute() {
                normalize_lexical_no_parent(p, raw_uri_or_path)?
            } else {
                let rel_checked = normalize_relative_no_parent(p, raw_uri_or_path)?;
                self.lexical_root.join(rel_checked)
            }
        };

        // Check lexical containment first (`Path::starts_with` compares whole path components).
        let (effective_root, effective_path) =
            if candidate_path.starts_with(&self.lexical_root) {
                (&self.lexical_root, candidate_path)
            } else if let Some(ref canon_root) = self.canonical_root {
                if candidate_path.starts_with(canon_root) {
                    (canon_root, candidate_path)
                } else {
                    return Err(LspError::OutsideWorkspace {
                        target: raw_uri_or_path.to_owned(),
                        reason: format!(
                            "resolved path `{}` is outside workspace root `{}`",
                            candidate_path.display(),
                            self.lexical_root.display()
                        ),
                    });
                }
            } else {
                return Err(LspError::OutsideWorkspace {
                    target: raw_uri_or_path.to_owned(),
                    reason: format!(
                        "resolved path `{}` is outside workspace root `{}`",
                        candidate_path.display(),
                        self.lexical_root.display()
                    ),
                });
            };

        // If workspace exists on disk, verify no existing ancestor symlink escapes canonical root.
        if let Some(ref canon_root) = self.canonical_root {
            verify_no_symlink_escape(&effective_path, canon_root, raw_uri_or_path)?;
        }

        let rel_path = effective_path
            .strip_prefix(effective_root)
            .map_err(|_| LspError::OutsideWorkspace {
                target: raw_uri_or_path.to_owned(),
                reason: "path is not beneath workspace root".to_owned(),
            })?;

        let relative_slash = components_to_slash_string(rel_path);
        // Normalize output path onto `lexical_root` so URIs have a single canonical spelling.
        let normalized_abs = if rel_path.as_os_str().is_empty() {
            self.lexical_root.clone()
        } else {
            self.lexical_root.join(rel_path)
        };
        let uri = path_to_file_uri(&normalized_abs);

        Ok(ContainedUri {
            uri,
            abs_path: normalized_abs,
            relative_path: relative_slash,
        })
    }

    /// Strictly validate a server-supplied target URI inside a `WorkspaceEdit`.
    ///
    /// Requires an explicit `file://` URI contained within `workspace_root`, forbids `..`,
    /// forbids editing the workspace root directory itself, and forbids `.git` metadata paths
    /// (such as `.git/config` or `.git/hooks/*`).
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
        for segment in contained.relative_path.split('/') {
            if segment.eq_ignore_ascii_case(".git") {
                return Err(LspError::ProtectedWorkspacePath {
                    target: raw_uri.to_owned(),
                    reason: "WorkspaceEdit proposals targeting `.git` metadata are forbidden"
                        .to_owned(),
                });
            }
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
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity("file://".len() + raw.len() + 8);
    out.push_str("file://");
    if !raw.starts_with('/') {
        out.push('/');
    }
    for &b in raw.as_bytes() {
        if is_uri_path_unreserved(b) || b == b'/' {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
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
    } else if after_scheme.starts_with("localhost/") {
        &after_scheme["localhost".len()..]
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

    let path = Path::new(&decoded);
    if !path.is_absolute() {
        return Err(LspError::OutsideWorkspace {
            target: full_uri.to_owned(),
            reason: "decoded file:// URI is not an absolute path".to_owned(),
        });
    }

    normalize_lexical_no_parent(path, full_uri)
}

fn normalize_lexical_no_parent(path: &Path, label: &str) -> Result<PathBuf, LspError> {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => normalized.push("/"),
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg == ".." {
                    return Err(LspError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: "parent directory traversal `..` is forbidden".to_owned(),
                    });
                }
                normalized.push(seg);
            }
            Component::ParentDir => {
                return Err(LspError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: "parent directory traversal `..` is forbidden".to_owned(),
                });
            }
            Component::Prefix(_) => {
                return Err(LspError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: "platform prefix components are unsupported".to_owned(),
                });
            }
        }
    }
    Ok(normalized)
}

fn normalize_relative_no_parent(path: &Path, label: &str) -> Result<PathBuf, LspError> {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg == ".." {
                    return Err(LspError::OutsideWorkspace {
                        target: label.to_owned(),
                        reason: "parent directory traversal `..` is forbidden".to_owned(),
                    });
                }
                normalized.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(LspError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: "parent directory traversal `..` is forbidden".to_owned(),
                });
            }
        }
    }
    Ok(normalized)
}

fn verify_no_symlink_escape(
    candidate: &Path,
    canonical_root: &Path,
    label: &str,
) -> Result<(), LspError> {
    let mut cursor: Option<&Path> = Some(candidate);
    while let Some(p) = cursor {
        if p.exists() {
            let canon = std::fs::canonicalize(p).map_err(|e| LspError::OutsideWorkspace {
                target: label.to_owned(),
                reason: format!("failed canonicalizing `{}`: {e}", p.display()),
            })?;
            if !canon.starts_with(canonical_root) {
                return Err(LspError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: format!(
                        "symlink escapes workspace root (`{}` -> `{}`)",
                        p.display(),
                        canon.display()
                    ),
                });
            }
            return Ok(());
        }
        cursor = p.parent();
    }
    Ok(())
}

fn components_to_slash_string(rel: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(s) = comp {
            parts.push(s.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

fn percent_decode_utf8(input: &str, label: &str) -> Result<String, LspError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(LspError::OutsideWorkspace {
                    target: label.to_owned(),
                    reason: "truncated percent-encoding in file:// URI".to_owned(),
                });
            }
            let hi = from_hex(bytes[i + 1]).ok_or_else(|| LspError::OutsideWorkspace {
                target: label.to_owned(),
                reason: "invalid hex digit in percent-encoded file:// URI".to_owned(),
            })?;
            let lo = from_hex(bytes[i + 2]).ok_or_else(|| LspError::OutsideWorkspace {
                target: label.to_owned(),
                reason: "invalid hex digit in percent-encoded file:// URI".to_owned(),
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| LspError::OutsideWorkspace {
        target: label.to_owned(),
        reason: format!("non-UTF-8 percent-decoded path: {e}"),
    })
}

const fn is_uri_path_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':')
}

const fn hex_upper(nibble: u8) -> char {
    match nibble & 0x0f {
        0..=9 => (b'0' + (nibble & 0x0f)) as char,
        n => (b'A' + (n - 10)) as char,
    }
}

const fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Infer an LSP `languageId` from a file extension when the caller omits `language_id`.
pub fn infer_language_id(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
    {
        "rs" => "rust",
        "ts" | "mts" | "cts" => "typescript",
        "tsx" => "typescriptreact",
        "js" | "mjs" | "cjs" => "javascript",
        "jsx" => "javascriptreact",
        "py" => "python",
        "go" => "go",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" => "cpp",
        "toml" => "toml",
        "json" => "json",
        "md" => "markdown",
        _ => "plaintext",
    }
}
