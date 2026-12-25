//! Unit tests for transactional confined workspace edit planning and rollback.

use super::*;
use crate::{types::Range, uri::path_to_file_uri};

#[test]
fn commit_plan_failure_on_concurrent_create_rolls_back_prior_mutations_without_deleting_preexisting_file()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("existing.rs"), "pub fn original() {}\n").expect("write existing");
    std::fs::write(src.join("delete_me.rs"), "// remove\n").expect("write delete_me");

    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");
    let root = open_confined_workspace(&ws).expect("confined root");

    let proposal = WorkspaceEditProposal {
        operations: vec![
            ProposedFileOperation::TextEdits {
                uri: path_to_file_uri(&src.join("existing.rs")),
                relative_path: "src/existing.rs".to_owned(),
                version: None,
                edits: vec![TextEdit {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 7,
                        },
                        end: Position {
                            line: 0,
                            character: 15,
                        },
                    },
                    new_text: "modified".to_owned(),
                    insert_text_format: None,
                }],
            },
            ProposedFileOperation::CreateFile {
                uri: path_to_file_uri(&src.join("created_first.rs")),
                relative_path: "src/created_first.rs".to_owned(),
                overwrite: false,
                ignore_if_exists: false,
            },
            ProposedFileOperation::DeleteFile {
                uri: path_to_file_uri(&src.join("delete_me.rs")),
                relative_path: "src/delete_me.rs".to_owned(),
                recursive: false,
                ignore_if_not_exists: false,
            },
            ProposedFileOperation::CreateFile {
                uri: path_to_file_uri(&src.join("concurrent.rs")),
                relative_path: "src/concurrent.rs".to_owned(),
                overwrite: false,
                ignore_if_exists: false,
            },
        ],
        touched_files: vec![
            "src/concurrent.rs".to_owned(),
            "src/created_first.rs".to_owned(),
            "src/delete_me.rs".to_owned(),
            "src/existing.rs".to_owned(),
        ],
        total_text_edits: 1,
    };

    // Planning succeeds while `src/concurrent.rs` does not exist yet.
    let plan = plan_proposal(&ws, &root, &proposal, true).expect("plan succeeds");

    // Concurrent writer creates `src/concurrent.rs` before commit runs.
    let concurrent_path = src.join("concurrent.rs");
    std::fs::write(&concurrent_path, "precious concurrent content\n").expect("write concurrent");

    let err = commit_plan(&root, &plan).expect_err("commit must fail on AlreadyExists");
    assert!(matches!(err, LspError::Io(_)), "unexpected error: {err:?}");

    // Prior mutations must be rolled back completely.
    assert_eq!(
        std::fs::read_to_string(src.join("existing.rs")).expect("read existing"),
        "pub fn original() {}\n"
    );
    assert!(
        !src.join("created_first.rs").exists(),
        "created_first.rs must be removed during rollback"
    );
    assert_eq!(
        std::fs::read_to_string(src.join("delete_me.rs")).expect("read delete_me"),
        "// remove\n"
    );

    // Pre-existing concurrent file that `overwrite: false` refused to touch MUST remain intact!
    assert_eq!(
        std::fs::read_to_string(&concurrent_path).expect("concurrent file must survive"),
        "precious concurrent content\n"
    );
}

#[test]
fn commit_plan_failure_on_concurrent_rename_target_rolls_back_without_deleting_preexisting_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("keep.rs"), "pub const V: u32 = 1;\n").expect("write keep");
    std::fs::write(src.join("source.rs"), "pub fn source() {}\n").expect("write source");

    let ws = WorkspaceRoot::new(tmp.path()).expect("workspace");
    let root = open_confined_workspace(&ws).expect("confined root");

    let proposal = WorkspaceEditProposal {
        operations: vec![
            ProposedFileOperation::TextEdits {
                uri: path_to_file_uri(&src.join("keep.rs")),
                relative_path: "src/keep.rs".to_owned(),
                version: None,
                edits: vec![TextEdit {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 19,
                        },
                        end: Position {
                            line: 0,
                            character: 20,
                        },
                    },
                    new_text: "2".to_owned(),
                    insert_text_format: None,
                }],
            },
            ProposedFileOperation::RenameFile {
                old_uri: path_to_file_uri(&src.join("source.rs")),
                old_relative_path: "src/source.rs".to_owned(),
                new_uri: path_to_file_uri(&src.join("dest.rs")),
                new_relative_path: "src/dest.rs".to_owned(),
                overwrite: false,
                ignore_if_exists: false,
            },
        ],
        touched_files: vec![
            "src/dest.rs".to_owned(),
            "src/keep.rs".to_owned(),
            "src/source.rs".to_owned(),
        ],
        total_text_edits: 1,
    };

    let plan = plan_proposal(&ws, &root, &proposal, true).expect("plan succeeds");

    // Concurrent writer populates destination before commit.
    let dest_path = src.join("dest.rs");
    std::fs::write(&dest_path, "do not overwrite or delete\n").expect("write dest");

    let err = commit_plan(&root, &plan).expect_err("rename with overwrite=false must fail");
    assert!(matches!(err, LspError::Io(_)), "unexpected error: {err:?}");

    assert_eq!(
        std::fs::read_to_string(src.join("keep.rs")).expect("read keep"),
        "pub const V: u32 = 1;\n"
    );
    assert_eq!(
        std::fs::read_to_string(src.join("source.rs")).expect("read source"),
        "pub fn source() {}\n"
    );
    assert_eq!(
        std::fs::read_to_string(&dest_path).expect("dest file must survive"),
        "do not overwrite or delete\n"
    );
}
