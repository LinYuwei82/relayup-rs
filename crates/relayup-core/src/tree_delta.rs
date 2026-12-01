//! Experimental tree-level delta package.
//!
//! This module is a design-validation experiment, not a production update
//! feature. It packages per-file RLDP2 patches and full-file replacements for
//! a whole install tree, then applies them to a copy of the current tree and
//! verifies the deterministic tree hash before returning.
//!
//! Package layout (a directory, optionally tar.gz-wrapped by the caller):
//!
//! ```text
//! delta.json
//! blobs/000001.bin
//! blobs/000002.bin
//! ```
//!
//! `delta.json` binds the package to the base and target tree hashes. A client
//! must compute `sha256_tree(current)` first; a mismatch means the delta chain
//! is broken and the caller must fall back to the full artifact.

use crate::delta;
use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{
    copy_tree_limited, path_to_slash, read_limited, remove_any, safe_join, safe_relative_path,
};
use crate::hash::{is_lower_sha256_hex, sha256_file, sha256_tree};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const TREE_DELTA_SCHEMA: u32 = 1;
pub const TREE_DELTA_FORMAT: &str = "tree-rldp2";

const MANIFEST_NAME: &str = "delta.json";
const MANIFEST_LIMIT: u64 = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeDeltaOp {
    AddDir,
    AddFile,
    ModifyFile,
    DeleteFile,
    DeleteDir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDeltaEntry {
    pub path: String,
    pub op: TreeDeltaOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256: Option<String>,
    #[serde(default)]
    pub target_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// `full` or `rldp2`; absent for directories and deletions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_kind: Option<String>,
    #[serde(default)]
    pub payload_size: u64,
    /// Unix permission bits of the target file. Ignored on non-Unix hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDeltaManifest {
    pub schema: u32,
    pub format: String,
    pub base_tree_sha256: String,
    pub target_tree_sha256: String,
    pub target_size: u64,
    pub entries: Vec<TreeDeltaEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct BuildSummary {
    pub base_tree_sha256: String,
    pub target_tree_sha256: String,
    /// Sum of `delta.json` and all blobs, uncompressed.
    pub package_bytes: u64,
    pub blob_bytes: u64,
    pub entries: usize,
    pub dirs_added: usize,
    pub added_files: usize,
    pub modified_files: usize,
    pub deleted_files: usize,
    pub patched_files: usize,
    pub full_files: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ApplySummary {
    pub base_tree_sha256: String,
    pub target_tree_sha256: String,
    pub package_bytes: u64,
    pub files_written: usize,
    pub files_deleted: usize,
    pub dirs_created: usize,
    pub patched_files: usize,
    pub full_files: usize,
}

enum Node {
    Dir,
    File {
        size: u64,
        sha256: String,
        mode: u32,
    },
}

/// Builds a tree delta package from `base` to `target` into `out`.
pub fn build(base: &Path, target: &Path, out: &Path) -> Result<BuildSummary> {
    let base_entries = scan(base)?;
    let target_entries = scan(target)?;
    let base_tree_sha256 = sha256_tree(base)?;
    let target_tree_sha256 = sha256_tree(target)?;

    if out.exists() {
        remove_any(out)?;
    }
    fs::create_dir_all(out.join("blobs"))?;

    let mut summary = BuildSummary {
        base_tree_sha256: base_tree_sha256.clone(),
        target_tree_sha256: target_tree_sha256.clone(),
        ..BuildSummary::default()
    };
    let mut entries = Vec::new();
    let mut blob_index = 0usize;

    for (path, node) in &target_entries {
        match node {
            Node::Dir => {
                if !matches!(base_entries.get(path), Some(Node::Dir)) {
                    entries.push(TreeDeltaEntry {
                        path: path.clone(),
                        op: TreeDeltaOp::AddDir,
                        target_sha256: None,
                        target_size: 0,
                        payload: None,
                        payload_kind: None,
                        payload_size: 0,
                        mode: None,
                    });
                    summary.dirs_added += 1;
                }
            }
            Node::File { size, sha256, mode } => {
                let base_file = match base_entries.get(path) {
                    Some(Node::File {
                        size: base_size,
                        sha256: base_sha256,
                        ..
                    }) => Some((base_size, base_sha256)),
                    _ => None,
                };
                match base_file {
                    Some((_, base_sha256)) if base_sha256 == sha256 => continue,
                    Some(_) => {
                        let base_bytes = read_limited(&safe_join(base, path)?, MAX_FILE_BYTES)?;
                        let target_bytes = read_limited(&safe_join(target, path)?, MAX_FILE_BYTES)?;
                        let patch = delta::create(&base_bytes, &target_bytes)?;
                        if patch.len() < target_bytes.len() {
                            let payload = write_blob(out, &mut blob_index, &patch)?;
                            entries.push(file_entry(
                                FileSpec {
                                    path,
                                    op: TreeDeltaOp::ModifyFile,
                                    sha256,
                                    size: *size,
                                    mode: *mode,
                                    kind: "rldp2",
                                    payload_size: patch.len() as u64,
                                },
                                payload,
                            ));
                            summary.patched_files += 1;
                        } else {
                            let payload = write_blob(out, &mut blob_index, &target_bytes)?;
                            entries.push(file_entry(
                                FileSpec {
                                    path,
                                    op: TreeDeltaOp::ModifyFile,
                                    sha256,
                                    size: *size,
                                    mode: *mode,
                                    kind: "full",
                                    payload_size: target_bytes.len() as u64,
                                },
                                payload,
                            ));
                            summary.full_files += 1;
                        }
                        summary.modified_files += 1;
                    }
                    None => {
                        let target_bytes = read_limited(&safe_join(target, path)?, MAX_FILE_BYTES)?;
                        let payload = write_blob(out, &mut blob_index, &target_bytes)?;
                        entries.push(file_entry(
                            FileSpec {
                                path,
                                op: TreeDeltaOp::AddFile,
                                sha256,
                                size: *size,
                                mode: *mode,
                                kind: "full",
                                payload_size: target_bytes.len() as u64,
                            },
                            payload,
                        ));
                        summary.added_files += 1;
                        summary.full_files += 1;
                    }
                }
            }
        }
    }

    for (path, node) in &base_entries {
        if target_entries.contains_key(path) {
            continue;
        }
        let op = match node {
            Node::Dir => TreeDeltaOp::DeleteDir,
            Node::File { .. } => {
                summary.deleted_files += 1;
                TreeDeltaOp::DeleteFile
            }
        };
        entries.push(TreeDeltaEntry {
            path: path.clone(),
            op,
            target_sha256: None,
            target_size: 0,
            payload: None,
            payload_kind: None,
            payload_size: 0,
            mode: None,
        });
    }

    entries.sort_by(|left, right| left.path.cmp(&right.path));
    summary.entries = entries.len();
    let target_size = target_entries.values().try_fold(0u64, |total, node| {
        if let Node::File { size, .. } = node {
            total.checked_add(*size).ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidState,
                    "tree-delta",
                    "target tree is too large",
                )
            })
        } else {
            Ok(total)
        }
    })?;
    let manifest = TreeDeltaManifest {
        schema: TREE_DELTA_SCHEMA,
        format: TREE_DELTA_FORMAT.to_string(),
        base_tree_sha256,
        target_tree_sha256,
        target_size,
        entries,
    };
    manifest.validate()?;
    let json = serde_json::to_vec_pretty(&manifest)?;
    fs::write(out.join(MANIFEST_NAME), &json)?;

    summary.blob_bytes = directory_size(&out.join("blobs"))?;
    summary.package_bytes = json.len() as u64 + summary.blob_bytes;
    Ok(summary)
}

/// Applies a tree delta to a copy of `current` and verifies the target tree.
///
/// The original `current` tree is never modified. On any error the partial
/// `out` tree is removed and the error is returned, so the caller can fall back
/// to the full artifact without touching the install root.
pub fn apply(current: &Path, delta_dir: &Path, out: &Path) -> Result<ApplySummary> {
    let result = apply_inner(current, delta_dir, out);
    if result.is_err() {
        let _ = remove_any(out);
    }
    result
}

fn apply_inner(current: &Path, delta_dir: &Path, out: &Path) -> Result<ApplySummary> {
    let manifest = load_manifest(delta_dir)?;
    let current_hash = sha256_tree(current)?;
    if current_hash != manifest.base_tree_sha256 {
        return Err(Error::new(
            ErrorCode::InvalidPatch,
            "tree-delta",
            format!(
                "current tree {} does not match delta base {}; full update required",
                current_hash, manifest.base_tree_sha256
            ),
        ));
    }
    if out.exists() {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "tree-delta",
            format!("output tree already exists: {}", out.display()),
        ));
    }
    copy_tree_limited(current, out, MAX_TOTAL_BYTES, MAX_ENTRIES as u64)?;

    let mut summary = ApplySummary {
        base_tree_sha256: manifest.base_tree_sha256.clone(),
        target_tree_sha256: manifest.target_tree_sha256.clone(),
        package_bytes: package_size(delta_dir)?,
        ..ApplySummary::default()
    };

    let mut deletes: Vec<&TreeDeltaEntry> = manifest
        .entries
        .iter()
        .filter(|entry| matches!(entry.op, TreeDeltaOp::DeleteFile | TreeDeltaOp::DeleteDir))
        .collect();
    deletes.sort_by_key(|entry| Reverse(entry.path.matches('/').count()));
    for entry in deletes {
        let path = safe_join(out, &entry.path)?;
        match entry.op {
            TreeDeltaOp::DeleteDir => {
                if path.exists() {
                    remove_any(&path)?;
                }
            }
            TreeDeltaOp::DeleteFile => match fs::remove_file(&path) {
                Ok(()) => summary.files_deleted += 1,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            },
            _ => {}
        }
    }

    let mut dirs: Vec<&TreeDeltaEntry> = manifest
        .entries
        .iter()
        .filter(|entry| entry.op == TreeDeltaOp::AddDir)
        .collect();
    dirs.sort_by_key(|entry| entry.path.matches('/').count());
    for entry in dirs {
        fs::create_dir_all(safe_join(out, &entry.path)?)?;
        summary.dirs_created += 1;
    }

    for entry in &manifest.entries {
        if !matches!(entry.op, TreeDeltaOp::AddFile | TreeDeltaOp::ModifyFile) {
            continue;
        }
        let destination = safe_join(out, &entry.path)?;
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        let payload = entry.payload.as_deref().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidManifest,
                "tree-delta",
                format!("missing payload for {}", entry.path),
            )
        })?;
        let payload_path = safe_join(delta_dir, payload)?;
        let bytes = match entry.payload_kind.as_deref() {
            Some("rldp2") => {
                let base = read_limited(&destination, MAX_FILE_BYTES)?;
                let patch = read_limited(&payload_path, entry.payload_size)?;
                summary.patched_files += 1;
                delta::apply(&base, &patch, MAX_FILE_BYTES)?
            }
            Some("full") => {
                summary.full_files += 1;
                read_limited(&payload_path, entry.payload_size)?
            }
            other => {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "tree-delta",
                    format!("unsupported payload kind: {other:?}"),
                ))
            }
        };
        let actual_size = bytes.len() as u64;
        let actual_hash = crate::hash::sha256_bytes(&bytes);
        let expected_hash = entry.target_sha256.as_deref().unwrap_or_default();
        if actual_size != entry.target_size || actual_hash != expected_hash {
            return Err(Error::new(
                ErrorCode::HashMismatch,
                "tree-delta",
                format!(
                    "payload for {} does not match the declared target",
                    entry.path
                ),
            ));
        }
        fs::write(&destination, &bytes)?;
        set_mode(&destination, entry.mode)?;
        summary.files_written += 1;
    }

    let actual = sha256_tree(out)?;
    if actual != manifest.target_tree_sha256 {
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "tree-delta",
            format!(
                "patched tree {} does not match target {}",
                actual, manifest.target_tree_sha256
            ),
        ));
    }
    Ok(summary)
}

fn load_manifest(delta_dir: &Path) -> Result<TreeDeltaManifest> {
    let bytes = read_limited(&delta_dir.join(MANIFEST_NAME), MANIFEST_LIMIT)?;
    let manifest: TreeDeltaManifest = serde_json::from_slice(&bytes).map_err(|error| {
        Error::new(
            ErrorCode::InvalidManifest,
            "tree-delta",
            format!("invalid delta.json: {error}"),
        )
    })?;
    manifest.validate()?;
    Ok(manifest)
}

impl TreeDeltaManifest {
    fn validate(&self) -> Result<()> {
        if self.schema != TREE_DELTA_SCHEMA || self.format != TREE_DELTA_FORMAT {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "tree-delta",
                format!(
                    "unsupported tree delta schema/format: {}/{}",
                    self.schema, self.format
                ),
            ));
        }
        if !is_lower_sha256_hex(&self.base_tree_sha256)
            || !is_lower_sha256_hex(&self.target_tree_sha256)
        {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "tree-delta",
                "base and target tree hashes must be 64 lowercase hex characters",
            ));
        }
        if self.entries.len() > MAX_ENTRIES || self.target_size > MAX_TOTAL_BYTES {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "tree-delta",
                "tree delta exceeds the experiment limits",
            ));
        }
        let mut paths = BTreeSet::new();
        for entry in &self.entries {
            safe_relative_path(&entry.path)?;
            if !paths.insert(&entry.path) {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "tree-delta",
                    format!("duplicate tree delta entry: {}", entry.path),
                ));
            }
            match entry.op {
                TreeDeltaOp::AddDir | TreeDeltaOp::DeleteDir | TreeDeltaOp::DeleteFile => {
                    if entry.payload.is_some() {
                        return Err(Error::new(
                            ErrorCode::InvalidManifest,
                            "tree-delta",
                            format!("unexpected payload for {}", entry.path),
                        ));
                    }
                }
                TreeDeltaOp::AddFile | TreeDeltaOp::ModifyFile => {
                    if !is_lower_sha256_hex(entry.target_sha256.as_deref().unwrap_or_default())
                        || entry.target_size > MAX_FILE_BYTES
                    {
                        return Err(Error::new(
                            ErrorCode::InvalidManifest,
                            "tree-delta",
                            format!("invalid target metadata for {}", entry.path),
                        ));
                    }
                    let payload = entry.payload.as_deref().ok_or_else(|| {
                        Error::new(
                            ErrorCode::InvalidManifest,
                            "tree-delta",
                            format!("missing payload for {}", entry.path),
                        )
                    })?;
                    safe_relative_path(payload)?;
                    if !matches!(entry.payload_kind.as_deref(), Some("full") | Some("rldp2"))
                        || entry.payload_size > MAX_FILE_BYTES
                    {
                        return Err(Error::new(
                            ErrorCode::InvalidManifest,
                            "tree-delta",
                            format!("invalid payload metadata for {}", entry.path),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn package_size(delta_dir: &Path) -> Result<u64> {
    let manifest = fs::metadata(delta_dir.join(MANIFEST_NAME))?.len();
    Ok(manifest + directory_size(&delta_dir.join("blobs"))?)
}

struct FileSpec<'a> {
    path: &'a str,
    op: TreeDeltaOp,
    sha256: &'a str,
    size: u64,
    mode: u32,
    kind: &'a str,
    payload_size: u64,
}

fn file_entry(spec: FileSpec<'_>, payload: String) -> TreeDeltaEntry {
    TreeDeltaEntry {
        path: spec.path.to_string(),
        op: spec.op,
        target_sha256: Some(spec.sha256.to_string()),
        target_size: spec.size,
        payload: Some(payload),
        payload_kind: Some(spec.kind.to_string()),
        payload_size: spec.payload_size,
        mode: Some(spec.mode),
    }
}

fn write_blob(out: &Path, index: &mut usize, bytes: &[u8]) -> Result<String> {
    *index += 1;
    let relative = format!("blobs/{index:06}.bin");
    fs::write(safe_join(out, &relative)?, bytes)?;
    Ok(relative)
}

fn scan(root: &Path) -> Result<BTreeMap<String, Node>> {
    let mut entries = BTreeMap::new();
    walk(root, root, &mut entries)?;
    Ok(entries)
}

fn walk(root: &Path, dir: &Path, entries: &mut BTreeMap<String, Node>) -> Result<()> {
    let mut children: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let path = child.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "tree-delta",
                format!("symbolic link is not supported: {}", path.display()),
            ));
        }
        let relative = path_to_slash(path.strip_prefix(root).map_err(|_| {
            Error::new(ErrorCode::Internal, "tree-delta", "tree walk escaped root")
        })?)?;
        safe_relative_path(&relative)?;
        if meta.is_dir() {
            entries.insert(relative, Node::Dir);
            walk(root, &path, entries)?;
        } else if meta.is_file() {
            entries.insert(
                relative,
                Node::File {
                    size: meta.len(),
                    sha256: sha256_file(&path)?,
                    mode: file_mode(&meta),
                },
            );
        } else {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "tree-delta",
                format!("unsupported file type: {}", path.display()),
            ));
        }
    }
    Ok(())
}

fn directory_size(dir: &Path) -> Result<u64> {
    let mut total = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if !meta.is_file() {
            return Err(Error::new(
                ErrorCode::Internal,
                "tree-delta",
                "blob directory contains a non-file entry",
            ));
        }
        total = total.checked_add(meta.len()).ok_or_else(|| {
            Error::new(ErrorCode::Internal, "tree-delta", "package size overflow")
        })?;
    }
    Ok(total)
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode(_meta: &fs::Metadata) -> u32 {
    0
}

fn set_mode(path: &Path, mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, relative: &str, bytes: &[u8]) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let target = dir.path().join("target");
        write(&base, "unchanged.bin", &vec![1u8; 64 * 1024]);
        write(&base, "modified.bin", &vec![2u8; 128 * 1024]);
        write(&base, "deleted/old.bin", &vec![3u8; 32 * 1024]);
        write(&target, "unchanged.bin", &vec![1u8; 64 * 1024]);
        let mut modified = vec![2u8; 128 * 1024];
        modified[4096..8192].fill(9);
        write(&target, "modified.bin", &modified);
        write(&target, "added/new.bin", &vec![4u8; 48 * 1024]);
        write(&target, "added/empty/.keep", &[]);
        fs::create_dir_all(target.join("empty-dir")).unwrap();
        dir
    }

    #[test]
    fn roundtrip_add_modify_delete() {
        let dir = fixture();
        let base = dir.path().join("base");
        let target = dir.path().join("target");
        let package = dir.path().join("package");
        let out = dir.path().join("out");
        let built = build(&base, &target, &package).unwrap();
        assert!(built.patched_files >= 1);
        assert_eq!(built.added_files, 2);
        assert_eq!(built.deleted_files, 1);
        let applied = apply(&base, &package, &out).unwrap();
        assert_eq!(applied.patched_files, 1);
        assert_eq!(sha256_tree(&out).unwrap(), built.target_tree_sha256);
        assert_eq!(sha256_tree(&out).unwrap(), sha256_tree(&target).unwrap());
    }

    #[test]
    fn roundtrip_with_chinese_paths_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let target = dir.path().join("target");
        let package = dir.path().join("package");
        let out = dir.path().join("out");

        let original = vec![7u8; 128 * 1024];
        let mut updated = original.clone();
        updated[4096..8192].fill(9);
        updated.extend_from_slice(b"tail");
        write(&base, "中文目录/待更新.txt", &original);
        write(&base, "要删除的文件.txt", b"delete me");
        write(&base, "保留.txt", b"keep");
        write(&target, "中文目录/待更新.txt", &updated);
        write(&target, "保留.txt", b"keep");
        write(&target, "新增目录/新增文件.txt", b"added");

        let built = build(&base, &target, &package).unwrap();
        assert!(built.patched_files >= 1);
        assert!(built.deleted_files >= 1);
        let applied = apply(&base, &package, &out).unwrap();
        assert_eq!(applied.patched_files, 1);
        assert!(applied.files_deleted >= 1);
        assert_eq!(
            fs::read(out.join("中文目录").join("待更新.txt")).unwrap(),
            updated
        );
        assert!(!out.join("要删除的文件.txt").exists());
        assert_eq!(
            fs::read(out.join("新增目录").join("新增文件.txt")).unwrap(),
            b"added"
        );
        assert_eq!(sha256_tree(&out).unwrap(), built.target_tree_sha256);
        assert_eq!(sha256_tree(&out).unwrap(), sha256_tree(&target).unwrap());
    }

    #[test]
    fn rejects_a_broken_delta_chain() {
        let dir = fixture();
        let base = dir.path().join("base");
        let other = dir.path().join("other");
        write(&other, "different.bin", b"other");
        let package = dir.path().join("package");
        let out = dir.path().join("out");
        build(&base, &dir.path().join("target"), &package).unwrap();
        let error = apply(&other, &package, &out).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidPatch);
        assert!(!out.exists());
    }

    #[test]
    fn corrupt_payload_removes_output_and_keeps_current() {
        let dir = fixture();
        let base = dir.path().join("base");
        let target = dir.path().join("target");
        let package = dir.path().join("package");
        let out = dir.path().join("out");
        let built = build(&base, &target, &package).unwrap();
        let original = sha256_tree(&base).unwrap();
        let blob = fs::read_dir(package.join("blobs"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| fs::metadata(path).unwrap().len() > 8)
            .expect("at least one non-empty blob");
        let mut bytes = fs::read(&blob).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&blob, bytes).unwrap();
        let error = apply(&base, &package, &out).unwrap_err();
        assert!(matches!(
            error.code,
            ErrorCode::HashMismatch | ErrorCode::InvalidPatch
        ));
        assert!(!out.exists());
        assert_eq!(sha256_tree(&base).unwrap(), original);
        assert_eq!(built.base_tree_sha256, original);
    }
}
