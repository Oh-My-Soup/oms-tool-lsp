//! The path in a `file://` URI is the path itself.

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

pub(super) fn uri_path(path: &Path) -> Cow<'_, str> {
    path.to_string_lossy()
}

/// The path that `decoded`, the part of a URI after the host, names.
pub(super) fn local_path(decoded: &str) -> PathBuf {
    PathBuf::from(decoded)
}
