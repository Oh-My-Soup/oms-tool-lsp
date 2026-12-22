//! `C:\work` is `/C:/work` in a `file://` URI.

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

use oms_platform_user::shell_path;

pub(super) fn uri_path(path: &Path) -> Cow<'_, str> {
    Cow::Owned(shell_path(path).to_string_lossy().replace('\\', "/"))
}

/// The path that `decoded`, the part of a URI after the host, names. Without a drive it stays a
/// path that is not absolute.
pub(super) fn local_path(decoded: &str) -> PathBuf {
    let path = decoded
        .strip_prefix('/')
        .filter(|path| {
            matches!(path.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
        })
        .unwrap_or(decoded);
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::{WorkspaceRoot, file_uri_to_path, path_to_file_uri};

    #[test]
    fn drive_paths_become_uris_and_come_back() {
        let path = Path::new(r"C:\work dir\src\a#1.rs");
        let uri = path_to_file_uri(path);
        assert_eq!(uri, "file:///C:/work%20dir/src/a%231.rs");
        assert_eq!(file_uri_to_path(&uri).unwrap(), path);
        assert_eq!(
            path_to_file_uri(Path::new(r"\\?\C:\work")),
            "file:///C:/work"
        );
    }

    #[test]
    fn servers_can_spell_the_drive_in_other_ways() {
        let root = WorkspaceRoot::new(r"C:\oms-no-such-dir\work").unwrap();
        for text in [
            "file:///c%3A/oms-no-such-dir/work/src/a.rs",
            "file:///c:/oms-no-such-dir/work/src/a.rs",
            "file://localhost/C:/oms-no-such-dir/work/src/a.rs",
            r"C:\oms-no-such-dir\work\src\a.rs",
            "C:/oms-no-such-dir/work/src/a.rs",
            r"\\?\C:\oms-no-such-dir\work\src\a.rs",
            r"src\a.rs",
            "src/a.rs",
        ] {
            let contained = root.resolve_contained(text).unwrap();
            assert_eq!(contained.uri, "file:///C:/oms-no-such-dir/work/src/a.rs");
            assert_eq!(contained.relative_path, "src/a.rs", "{text}");
            assert_eq!(
                root.relative_without_io(text).unwrap(),
                "src/a.rs",
                "{text}"
            );
        }
    }

    #[test]
    fn paths_outside_the_workspace_are_rejected() {
        let root = WorkspaceRoot::new(r"C:\oms-no-such-dir\work").unwrap();
        for text in [
            "file:///etc/passwd",
            "file:///C:/Windows/win.ini",
            "file:///D:/oms-no-such-dir/work/a.rs",
            "file:///C:/oms-no-such-dir/work/../a.rs",
            "file:///C:/oms-no-such-dir/work/%2e%2e/a.rs",
            "file:///C:/oms-no-such-dir/work/..%5Ca.rs",
            "file:///C:/oms-no-such-dir/work/a.rs%3Astream",
            "file:///C:a.rs",
            "file://server/share/a.rs",
            r"..\a.rs",
            r"D:\a.rs",
            r"D:a.rs",
            r"\Windows\win.ini",
            r"\\server\share\a.rs",
            r"\\.\C:\oms-no-such-dir\work\a.rs",
            "a.rs:stream",
            "src/NUL",
            "src/a.rs.",
        ] {
            assert!(root.resolve_contained(text).is_err(), "{text}");
            assert!(root.relative_without_io(text).is_err(), "{text}");
        }
    }

    #[test]
    fn every_spelling_of_the_git_folder_is_protected() {
        let root = WorkspaceRoot::new(r"C:\oms-no-such-dir\work").unwrap();
        for folder in [".git", ".GIT", "GIT~1"] {
            let uri = format!("file:///C:/oms-no-such-dir/work/{folder}/config");
            assert!(root.validate_edit_target_uri(&uri).is_err(), "{folder}");
        }
    }
}
