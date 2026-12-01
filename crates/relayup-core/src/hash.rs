use crate::error::{Error, ErrorCode, Result};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn is_lower_sha256_hex(value: &str) -> bool {
    is_sha256_hex(value) && value.bytes().all(|byte| !byte.is_ascii_uppercase())
}

/// Deterministic directory tree hash shared by feed payload, staging, transaction
/// `new` and the installed tree.
///
/// The canonical definition is `docs/tree-hash-protocol.md`; C++ `sha256_tree`
/// and this function must produce byte-identical input for SHA-256. The byte
/// stream is:
///
/// ```text
/// "updater-tree-v1\n"
/// for each file/symlink, sorted by raw relative path bytes:
///   <relative-path>\0<sha256-hex>\n
///   <relative-path>\0link:<target>\n
/// ```
///
/// Directories are not recorded. Paths are handled as bytes, so non-UTF-8
/// file names participate in the hash instead of failing; other layers may
/// still keep their own UTF-8 validation.
pub fn sha256_tree(root: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "hash",
            format!("{} is not a directory", root.display()),
        ));
    }
    let mut entries = Vec::new();
    collect(root, root, &mut entries)?;
    entries.sort_by(|left, right| left.relative.cmp(&right.relative));

    let mut hasher = Sha256::new();
    hasher.update(b"updater-tree-v1\n");
    for entry in entries {
        hasher.update(&entry.relative);
        hasher.update([0]);
        match entry.kind {
            EntryKind::File(digest) => hasher.update(digest.as_bytes()),
            EntryKind::Link(target) => {
                // "link:" 前缀与 64 位十六进制文件摘要不会冲突。
                hasher.update(b"link:");
                hasher.update(&target);
            }
        }
        hasher.update(b"\n");
    }
    Ok(hex::encode(hasher.finalize()))
}

struct Entry {
    relative: Vec<u8>,
    kind: EntryKind,
}

enum EntryKind {
    File(String),
    Link(Vec<u8>),
}

fn collect(root: &Path, current: &Path, entries: &mut Vec<Entry>) -> Result<()> {
    let mut children: Vec<PathBuf> = fs::read_dir(current)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    children.sort();
    for child in children {
        let meta = fs::symlink_metadata(&child)?;
        let relative_path = child
            .strip_prefix(root)
            .map_err(|_| Error::new(ErrorCode::Internal, "hash", "failed to strip tree root"))?;
        let relative = generic_bytes(relative_path);
        if meta.file_type().is_symlink() {
            if !crate::links::PAYLOAD_SYMLINKS_ALLOWED {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "hash",
                    format!("symbolic link is not allowed: {}", child.display()),
                ));
            }
            let target = fs::read_link(&child)?;
            crate::links::validate_link_target(relative_path, &target, "hash")?;
            entries.push(Entry {
                relative,
                kind: EntryKind::Link(generic_bytes(&target)),
            });
        } else if meta.is_dir() {
            // 目录不参与哈希，与 C++ 约定一致；但仍需递归。
            collect(root, &child, entries)?;
        } else if meta.is_file() {
            entries.push(Entry {
                relative,
                kind: EntryKind::File(sha256_file(&child)?),
            });
        } else {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "hash",
                format!("unsupported file type: {}", child.display()),
            ));
        }
    }
    Ok(())
}

/// Generic path bytes: `/`-separated, preserving `..`/`.` and all other bytes.
/// On Unix this is the raw bytes (a literal `\` in a file name is preserved);
/// on Windows separators are normalized to `/` and components encoded as UTF-8.
fn generic_bytes(path: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for component in path.components() {
        let part: Vec<u8> = match component {
            Component::Normal(part) => os_str_bytes(part),
            Component::ParentDir => b"..".to_vec(),
            Component::CurDir => b".".to_vec(),
            Component::RootDir => Vec::new(),
            Component::Prefix(prefix) => os_str_bytes(prefix.as_os_str()),
        };
        if part.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(&part);
    }
    out
}

#[cfg(unix)]
fn os_str_bytes(value: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().to_vec()
}

#[cfg(windows)]
fn os_str_bytes(value: &OsStr) -> Vec<u8> {
    value.to_string_lossy().into_owned().into_bytes()
}

/// Hash of a tree or a single file, depending on the install mode.
pub fn sha256_entity(path: &Path, tree: bool) -> Result<String> {
    if tree {
        sha256_tree(path)
    } else {
        sha256_file(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn tree_hash_is_deterministic_and_content_sensitive() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("bin")).unwrap();
        let mut file = fs::File::create(root.path().join("bin/app")).unwrap();
        file.write_all(b"hello").unwrap();
        fs::write(root.path().join("version.txt"), b"1.0.0").unwrap();

        let first = sha256_tree(root.path()).unwrap();
        let second = sha256_tree(root.path()).unwrap();
        assert_eq!(first, second);

        fs::write(root.path().join("version.txt"), b"2.0.0").unwrap();
        let third = sha256_tree(root.path()).unwrap();
        assert_ne!(first, third);
    }

    #[test]
    fn empty_directories_do_not_change_the_hash() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("app"), b"binary").unwrap();
        let without_dir = sha256_tree(root.path()).unwrap();
        fs::create_dir(root.path().join("empty")).unwrap();
        assert_eq!(without_dir, sha256_tree(root.path()).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn safe_relative_links_are_hashed_and_escaping_links_rejected() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("app"), b"binary").unwrap();
        let without_link = sha256_tree(root.path()).unwrap();
        std::os::unix::fs::symlink("app", root.path().join("app-link")).unwrap();
        let with_link = sha256_tree(root.path()).unwrap();
        assert_ne!(without_link, with_link);

        std::os::unix::fs::symlink("/etc/passwd", root.path().join("escape")).unwrap();
        assert!(sha256_tree(root.path()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_names_are_hashed_as_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let root = tempfile::tempdir().unwrap();
        let name = std::ffi::OsString::from_vec(b"bad-\xff.txt".to_vec());
        fs::write(root.path().join(&name), b"x").unwrap();
        let hash = sha256_tree(root.path()).expect("non-UTF-8 names must hash");
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn file_hash_matches_bytes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("payload");
        fs::write(&path, b"abc").unwrap();
        assert_eq!(sha256_file(&path).unwrap(), sha256_bytes(b"abc"));
    }
}
