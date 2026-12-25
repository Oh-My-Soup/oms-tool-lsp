//! Transactional confined application and deterministic previewing of immutable
//! [`WorkspaceEditProposal`]s (edit-bridge integration).
//!
//! All filesystem reads and writes go through [`oms_platform_fs_safe::ConfinedRoot`] so symlinks,
//! traversal, and `.git`/`.oms` metadata targets are refused fail-closed, and any mid-commit I/O
//! error rolls back earlier mutations from pre-commit snapshots.

use std::collections::{BTreeMap, BTreeSet};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use serde::{Deserialize, Serialize};

use crate::{
    error::LspError,
    position::byte_offset_for_utf16_col,
    types::{
        Position, ProposedFileOperation, TextEdit, WorkspaceEditProposal,
        sort_and_validate_text_edits,
    },
    uri::WorkspaceRoot,
};

/// Hard upper bound on operations in a single [`WorkspaceEditProposal`] application.
pub const MAX_PROPOSAL_OPERATIONS: usize = 1024;

/// Hard upper bound on a single file read/written during proposal application (16 MiB).
pub const MAX_EDIT_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Classification of how a file was changed in a [`WorkspaceEditPreview`] or
/// [`AppliedWorkspaceEditReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PatchedFileKind {
    Modified,
    Created,
    Renamed { old_relative_path: String },
    Deleted,
}

/// Deterministic before/after content snapshot for one file touched by a proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchedFilePreview {
    pub uri: String,
    pub relative_path: String,
    pub kind: PatchedFileKind,
    pub original_content: Option<String>,
    pub patched_content: Option<String>,
    pub edits_applied: usize,
}

/// Non-mutating deterministic preview of applying a [`WorkspaceEditProposal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEditPreview {
    pub patched_files: Vec<PatchedFilePreview>,
    pub summaries: Vec<String>,
    pub total_text_edits: usize,
}

/// Single filesystem mutation actually performed during [`apply_workspace_edit_proposal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppliedFileOperation {
    TextEdits {
        uri: String,
        relative_path: String,
        edits_applied: usize,
    },
    CreateFile {
        uri: String,
        relative_path: String,
    },
    RenameFile {
        old_uri: String,
        old_relative_path: String,
        new_uri: String,
        new_relative_path: String,
    },
    DeleteFile {
        uri: String,
        relative_path: String,
    },
}

/// Report returned by [`apply_workspace_edit_proposal`] after transactional commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedWorkspaceEditReport {
    pub applied_operations: Vec<AppliedFileOperation>,
    pub patched_files: Vec<PatchedFilePreview>,
    pub summaries: Vec<String>,
    pub total_text_edits: usize,
}

/// Apply LSP [`TextEdit`]s to `content` in memory using UTF-16 code-unit positions.
///
/// Validates non-overlap, non-inverted ranges, and rejects snippet edits before mutating text.
pub fn apply_text_edits_to_string(content: &str, edits: &[TextEdit]) -> Result<String, LspError> {
    let sorted = sort_and_validate_text_edits(edits.to_vec())?;
    if sorted.is_empty() {
        return Ok(content.to_owned());
    }

    let spans = compute_line_spans(content);
    let mut byte_edits: Vec<(usize, usize, &str)> = Vec::with_capacity(sorted.len());
    for edit in &sorted {
        let start_byte = position_to_byte_offset(content, &spans, edit.range.start);
        let end_byte = position_to_byte_offset(content, &spans, edit.range.end);
        if start_byte > end_byte || end_byte > content.len() {
            return Err(LspError::InvalidWorkspaceEdit(format!(
                "invalid UTF-16 byte range {start_byte}..{end_byte} for edit"
            )));
        }
        byte_edits.push((start_byte, end_byte, edit.new_text.as_str()));
    }

    let mut result = content.to_owned();
    for (start_byte, end_byte, replacement) in byte_edits {
        if !result.is_char_boundary(start_byte) || !result.is_char_boundary(end_byte) {
            return Err(LspError::InvalidWorkspaceEdit(format!(
                "edit range {start_byte}..{end_byte} does not align to UTF-8 boundaries"
            )));
        }
        result.replace_range(start_byte..end_byte, replacement);
    }

    Ok(result)
}

/// Compute deterministic patched contents and summaries for `proposal` without mutating disk.
///
/// Re-validates every target URI against `workspace` and reads files strictly via [`ConfinedRoot`].
pub fn preview_workspace_edit_proposal(
    workspace: &WorkspaceRoot,
    proposal: &WorkspaceEditProposal,
) -> Result<WorkspaceEditPreview, LspError> {
    let root = open_confined_workspace(workspace)?;
    let plan = plan_proposal(workspace, &root, proposal)?;
    Ok(WorkspaceEditPreview {
        patched_files: plan.patched_files,
        summaries: plan.summaries,
        total_text_edits: plan.total_text_edits,
    })
}

/// Apply `proposal` transactionally through [`ConfinedRoot`] confined filesystem I/O.
///
/// The planning stage validates all URIs, text edits, file sizes, and preconditions before writing
/// a single byte. The commit stage applies mutations atomically; if any filesystem step fails, all
/// prior mutations are rolled back from pre-commit snapshots before the error is returned.
pub fn apply_workspace_edit_proposal(
    workspace: &WorkspaceRoot,
    proposal: &WorkspaceEditProposal,
) -> Result<AppliedWorkspaceEditReport, LspError> {
    let root = open_confined_workspace(workspace)?;
    let plan = plan_proposal(workspace, &root, proposal)?;
    commit_plan(&root, &plan)?;
    Ok(AppliedWorkspaceEditReport {
        applied_operations: plan.applied_operations,
        patched_files: plan.patched_files,
        summaries: plan.summaries,
        total_text_edits: plan.total_text_edits,
    })
}

#[derive(Debug, Clone)]
enum DiskMutation {
    Write {
        relative_path: String,
        content: Vec<u8>,
        overwrite: bool,
    },
    Rename {
        old_relative_path: String,
        new_relative_path: String,
        overwrite: bool,
    },
    Delete {
        relative_path: String,
    },
}

struct PlannedProposal {
    mutations: Vec<DiskMutation>,
    originals: BTreeMap<String, Option<Vec<u8>>>,
    applied_operations: Vec<AppliedFileOperation>,
    patched_files: Vec<PatchedFilePreview>,
    summaries: Vec<String>,
    total_text_edits: usize,
}

fn open_confined_workspace(workspace: &WorkspaceRoot) -> Result<ConfinedRoot, LspError> {
    ConfinedRoot::open(workspace.as_path()).map_err(|error| map_fs_error(error, "workspace root"))
}

fn map_fs_error(error: FsSafeError, target: &str) -> LspError {
    match error {
        FsSafeError::ReservedMetadataPath { .. } => LspError::ProtectedWorkspacePath {
            target: target.to_owned(),
            reason: error.to_string(),
        },
        FsSafeError::SymlinkBlocked { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::InvalidPath { .. } => LspError::OutsideWorkspace {
            target: target.to_owned(),
            reason: error.to_string(),
        },
        other => LspError::Io(format!(
            "confined workspace I/O failed for `{target}`: {other}"
        )),
    }
}

fn load_disk_state(
    root: &ConfinedRoot,
    relative_path: &str,
    originals: &mut BTreeMap<String, Option<Vec<u8>>>,
    staged: &mut BTreeMap<String, Option<Vec<u8>>>,
) -> Result<(), LspError> {
    if staged.contains_key(relative_path) {
        return Ok(());
    }
    let state = match root.stat_entry(relative_path) {
        Ok(entry) => match entry.kind {
            EntryKind::File => {
                let bounded = root
                    .read_file_bounded(relative_path, MAX_EDIT_FILE_BYTES)
                    .map_err(|error| map_fs_error(error, relative_path))?;
                if bounded.truncated {
                    return Err(LspError::InvalidWorkspaceEdit(format!(
                        "file `{relative_path}` exceeds MAX_EDIT_FILE_BYTES ({MAX_EDIT_FILE_BYTES})"
                    )));
                }
                Some(bounded.bytes)
            }
            EntryKind::Symlink => {
                return Err(LspError::OutsideWorkspace {
                    target: relative_path.to_owned(),
                    reason: "symlink target blocked during workspace edit application".to_owned(),
                });
            }
            EntryKind::Directory | EntryKind::Other => {
                return Err(LspError::InvalidWorkspaceEdit(format!(
                    "target `{relative_path}` is not a regular file"
                )));
            }
        },
        Err(FsSafeError::NotFound { .. }) => None,
        Err(other) => return Err(map_fs_error(other, relative_path)),
    };
    originals.insert(relative_path.to_owned(), state.clone());
    staged.insert(relative_path.to_owned(), state);
    Ok(())
}

fn plan_proposal(
    workspace: &WorkspaceRoot,
    root: &ConfinedRoot,
    proposal: &WorkspaceEditProposal,
) -> Result<PlannedProposal, LspError> {
    if proposal.operations.len() > MAX_PROPOSAL_OPERATIONS {
        return Err(LspError::InvalidWorkspaceEdit(format!(
            "proposal has {} operations, exceeding MAX_PROPOSAL_OPERATIONS ({MAX_PROPOSAL_OPERATIONS})",
            proposal.operations.len()
        )));
    }

    let mut originals: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut staged: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut mutations: Vec<DiskMutation> = Vec::new();
    let mut applied_operations: Vec<AppliedFileOperation> = Vec::new();
    let mut summaries: Vec<String> = Vec::new();
    let mut edit_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut rename_origins: BTreeMap<String, String> = BTreeMap::new();
    let mut touched_paths: BTreeSet<String> = BTreeSet::new();
    let mut total_text_edits: usize = 0;

    for operation in &proposal.operations {
        match operation {
            ProposedFileOperation::TextEdits { uri, edits, .. } => {
                let contained = workspace.validate_edit_target_uri(uri)?;
                let validated = sort_and_validate_text_edits(edits.clone())?;
                if validated.is_empty() {
                    continue;
                }
                load_disk_state(root, &contained.relative_path, &mut originals, &mut staged)?;
                let current_bytes = staged
                    .get(&contained.relative_path)
                    .and_then(Option::as_ref)
                    .ok_or_else(|| {
                        LspError::InvalidWorkspaceEdit(format!(
                            "cannot apply text edits to missing file `{}`",
                            contained.relative_path
                        ))
                    })?;
                let current_text = std::str::from_utf8(current_bytes).map_err(|error| {
                    LspError::InvalidWorkspaceEdit(format!(
                        "file `{}` is not valid UTF-8: {error}",
                        contained.relative_path
                    ))
                })?;
                let patched = apply_text_edits_to_string(current_text, &validated)?;
                if patched.len() > MAX_EDIT_FILE_BYTES {
                    return Err(LspError::InvalidWorkspaceEdit(format!(
                        "patched file `{}` exceeds MAX_EDIT_FILE_BYTES ({MAX_EDIT_FILE_BYTES})",
                        contained.relative_path
                    )));
                }
                let patched_bytes = patched.into_bytes();
                staged.insert(contained.relative_path.clone(), Some(patched_bytes.clone()));
                mutations.push(DiskMutation::Write {
                    relative_path: contained.relative_path.clone(),
                    content: patched_bytes,
                    overwrite: true,
                });
                let count = validated.len();
                total_text_edits = total_text_edits.saturating_add(count);
                let entry = edit_counts
                    .entry(contained.relative_path.clone())
                    .or_insert(0);
                *entry = entry.saturating_add(count);
                touched_paths.insert(contained.relative_path.clone());
                summaries.push(format!(
                    "Applied {count} edit(s) to {}",
                    contained.relative_path
                ));
                applied_operations.push(AppliedFileOperation::TextEdits {
                    uri: contained.uri,
                    relative_path: contained.relative_path,
                    edits_applied: count,
                });
            }
            ProposedFileOperation::CreateFile {
                uri,
                overwrite,
                ignore_if_exists,
                ..
            } => {
                let contained = workspace.validate_edit_target_uri(uri)?;
                load_disk_state(root, &contained.relative_path, &mut originals, &mut staged)?;
                let exists = staged
                    .get(&contained.relative_path)
                    .is_some_and(Option::is_some);
                if exists && !*overwrite {
                    if *ignore_if_exists {
                        continue;
                    }
                    return Err(LspError::InvalidWorkspaceEdit(format!(
                        "CreateFile target `{}` already exists",
                        contained.relative_path
                    )));
                }
                staged.insert(contained.relative_path.clone(), Some(Vec::new()));
                mutations.push(DiskMutation::Write {
                    relative_path: contained.relative_path.clone(),
                    content: Vec::new(),
                    overwrite: *overwrite,
                });
                touched_paths.insert(contained.relative_path.clone());
                summaries.push(format!("Created {}", contained.relative_path));
                applied_operations.push(AppliedFileOperation::CreateFile {
                    uri: contained.uri,
                    relative_path: contained.relative_path,
                });
            }
            ProposedFileOperation::RenameFile {
                old_uri,
                new_uri,
                overwrite,
                ignore_if_exists,
                ..
            } => {
                let old_c = workspace.validate_edit_target_uri(old_uri)?;
                let new_c = workspace.validate_edit_target_uri(new_uri)?;
                load_disk_state(root, &old_c.relative_path, &mut originals, &mut staged)?;
                load_disk_state(root, &new_c.relative_path, &mut originals, &mut staged)?;
                let source_bytes = staged
                    .get(&old_c.relative_path)
                    .and_then(Option::as_ref)
                    .cloned()
                    .ok_or_else(|| {
                        LspError::InvalidWorkspaceEdit(format!(
                            "RenameFile source `{}` does not exist",
                            old_c.relative_path
                        ))
                    })?;
                if old_c.relative_path != new_c.relative_path {
                    let dest_exists = staged
                        .get(&new_c.relative_path)
                        .is_some_and(Option::is_some);
                    if dest_exists && !*overwrite {
                        if *ignore_if_exists {
                            continue;
                        }
                        return Err(LspError::InvalidWorkspaceEdit(format!(
                            "RenameFile destination `{}` already exists",
                            new_c.relative_path
                        )));
                    }
                    staged.insert(old_c.relative_path.clone(), None);
                    staged.insert(new_c.relative_path.clone(), Some(source_bytes));
                    mutations.push(DiskMutation::Rename {
                        old_relative_path: old_c.relative_path.clone(),
                        new_relative_path: new_c.relative_path.clone(),
                        overwrite: *overwrite,
                    });
                    rename_origins.insert(new_c.relative_path.clone(), old_c.relative_path.clone());
                }
                touched_paths.insert(old_c.relative_path.clone());
                touched_paths.insert(new_c.relative_path.clone());
                summaries.push(format!(
                    "Renamed {} -> {}",
                    old_c.relative_path, new_c.relative_path
                ));
                applied_operations.push(AppliedFileOperation::RenameFile {
                    old_uri: old_c.uri,
                    old_relative_path: old_c.relative_path,
                    new_uri: new_c.uri,
                    new_relative_path: new_c.relative_path,
                });
            }
            ProposedFileOperation::DeleteFile {
                uri,
                recursive,
                ignore_if_not_exists,
                ..
            } => {
                if *recursive {
                    return Err(LspError::InvalidWorkspaceEdit(
                        "recursive directory deletion is not permitted through confined WorkspaceEdit application"
                            .to_owned(),
                    ));
                }
                let contained = workspace.validate_edit_target_uri(uri)?;
                load_disk_state(root, &contained.relative_path, &mut originals, &mut staged)?;
                let exists = staged
                    .get(&contained.relative_path)
                    .is_some_and(Option::is_some);
                if !exists {
                    if *ignore_if_not_exists {
                        continue;
                    }
                    return Err(LspError::InvalidWorkspaceEdit(format!(
                        "DeleteFile target `{}` does not exist",
                        contained.relative_path
                    )));
                }
                staged.insert(contained.relative_path.clone(), None);
                mutations.push(DiskMutation::Delete {
                    relative_path: contained.relative_path.clone(),
                });
                touched_paths.insert(contained.relative_path.clone());
                summaries.push(format!("Deleted {}", contained.relative_path));
                applied_operations.push(AppliedFileOperation::DeleteFile {
                    uri: contained.uri,
                    relative_path: contained.relative_path,
                });
            }
        }
    }

    let mut patched_files = Vec::with_capacity(touched_paths.len());
    for rel_path in touched_paths {
        let contained = workspace.resolve_contained(&rel_path)?;
        let original_content = originals
            .get(&rel_path)
            .and_then(Option::as_ref)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        let patched_content = staged
            .get(&rel_path)
            .and_then(Option::as_ref)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        let kind = if let Some(old_rel) = rename_origins.get(&rel_path) {
            PatchedFileKind::Renamed {
                old_relative_path: old_rel.clone(),
            }
        } else {
            match (&original_content, &patched_content) {
                (None, Some(_)) => PatchedFileKind::Created,
                (Some(_), None) => PatchedFileKind::Deleted,
                _ => PatchedFileKind::Modified,
            }
        };
        let edits_applied = edit_counts.get(&rel_path).copied().unwrap_or(0);
        patched_files.push(PatchedFilePreview {
            uri: contained.uri,
            relative_path: rel_path,
            kind,
            original_content,
            patched_content,
            edits_applied,
        });
    }

    Ok(PlannedProposal {
        mutations,
        originals,
        applied_operations,
        patched_files,
        summaries,
        total_text_edits,
    })
}

fn commit_plan(root: &ConfinedRoot, plan: &PlannedProposal) -> Result<(), LspError> {
    let mut mutated_paths: Vec<String> = Vec::new();
    for mutation in &plan.mutations {
        let step_result = match mutation {
            DiskMutation::Write {
                relative_path,
                content,
                overwrite,
            } => {
                let res = root
                    .write_file_atomic(relative_path, content, true, *overwrite)
                    .map_err(|error| map_fs_error(error, relative_path));
                if res.is_ok() {
                    mutated_paths.push(relative_path.clone());
                }
                res
            }
            DiskMutation::Rename {
                old_relative_path,
                new_relative_path,
                overwrite,
            } => {
                let res = root
                    .rename_file(old_relative_path, new_relative_path, true, *overwrite)
                    .map_err(|error| map_fs_error(error, old_relative_path));
                if res.is_ok() {
                    mutated_paths.push(old_relative_path.clone());
                    mutated_paths.push(new_relative_path.clone());
                }
                res
            }
            DiskMutation::Delete { relative_path } => {
                let res = root
                    .remove_file(relative_path)
                    .map_err(|error| map_fs_error(error, relative_path));
                if res.is_ok() {
                    mutated_paths.push(relative_path.clone());
                }
                res
            }
        };

        if let Err(error) = step_result {
            rollback_mutated_paths(root, &mutated_paths, &plan.originals);
            return Err(error);
        }
    }
    Ok(())
}

fn rollback_mutated_paths(
    root: &ConfinedRoot,
    mutated_paths: &[String],
    originals: &BTreeMap<String, Option<Vec<u8>>>,
) {
    let unique: BTreeSet<&str> = mutated_paths.iter().map(String::as_str).collect();
    for rel_path in unique {
        match originals.get(rel_path) {
            Some(Some(original_bytes)) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort transactional rollback; original error is returned to caller"
                )]
                let _ = root.write_file_atomic(rel_path, original_bytes, true, true);
            }
            Some(None) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort transactional rollback; original error is returned to caller"
                )]
                let _ = root.remove_file(rel_path);
            }
            None => {}
        }
    }
}

/// Compute `(start_byte, content_end_byte)` for every `\n`-delimited line in `content`,
/// stripping optional trailing `\r` from `content_end_byte`.
fn compute_line_spans(content: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut line_start: usize = 0;
    for (byte_idx, byte) in content.bytes().enumerate() {
        if byte == b'\n' {
            let line_end = if byte_idx > line_start
                && content.as_bytes().get(byte_idx.saturating_sub(1)) == Some(&b'\r')
            {
                byte_idx.saturating_sub(1)
            } else {
                byte_idx
            };
            spans.push((line_start, line_end));
            line_start = byte_idx.saturating_add(1);
        }
    }
    let last_end = if content.len() > line_start
        && content.as_bytes().get(content.len().saturating_sub(1)) == Some(&b'\r')
    {
        content.len().saturating_sub(1)
    } else {
        content.len()
    };
    spans.push((line_start, last_end));
    spans
}

fn position_to_byte_offset(content: &str, spans: &[(usize, usize)], pos: Position) -> usize {
    let Some(&(line_start, line_end)) = spans.get(pos.line as usize) else {
        return content.len();
    };
    let line_slice = content.get(line_start..line_end).unwrap_or("");
    let col_offset = byte_offset_for_utf16_col(line_slice, pos.character);
    line_start.saturating_add(col_offset)
}

#[cfg(test)]
mod tests {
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
        let plan = plan_proposal(&ws, &root, &proposal).expect("plan succeeds");

        // Concurrent writer creates `src/concurrent.rs` before commit runs.
        let concurrent_path = src.join("concurrent.rs");
        std::fs::write(&concurrent_path, "precious concurrent content\n")
            .expect("write concurrent");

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
    fn commit_plan_failure_on_concurrent_rename_target_rolls_back_without_deleting_preexisting_file()
     {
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

        let plan = plan_proposal(&ws, &root, &proposal).expect("plan succeeds");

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
}
