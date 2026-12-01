use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::path_to_slash;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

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
    entries.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));

    let mut hasher = Sha256::new();
    for entry in entries {
        match entry.kind {
            EntryKind::Dir => {
                hasher.update(b"D\0");
                hasher.update(entry.path.as_bytes());
                hasher.update([0]);
            }
            EntryKind::File => {
                hasher.update(b"F\0");
                hasher.update(entry.path.as_bytes());
                hasher.update([0]);
                hasher.update(entry.size.to_string().as_bytes());
                hasher.update([0]);
                hasher.update(entry.hash.as_bytes());
                hasher.update([0]);
            }
            EntryKind::Link(target) => {
                // 链接以 `L` 前缀单独成项，不影响无链接目录树的旧哈希。
                hasher.update(b"L\0");
                hasher.update(entry.path.as_bytes());
                hasher.update([0]);
                hasher.update(b"link:");
                hasher.update(target.as_bytes());
                hasher.update([0]);
            }
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

struct Entry {
    path: String,
    kind: EntryKind,
    size: u64,
    hash: String,
}

enum EntryKind {
    Dir,
    File,
    Link(String),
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
        let relative =
            path_to_slash(child.strip_prefix(root).map_err(|_| {
                Error::new(ErrorCode::Internal, "hash", "failed to strip tree root")
            })?)?;
        if meta.file_type().is_symlink() {
            if !crate::links::PAYLOAD_SYMLINKS_ALLOWED {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "hash",
                    format!("symbolic link is not allowed: {}", child.display()),
                ));
            }
            let target = fs::read_link(&child)?;
            crate::links::validate_link_target(Path::new(&relative), &target, "hash")?;
            entries.push(Entry {
                path: relative,
                kind: EntryKind::Link(path_to_slash(&target)?),
                size: 0,
                hash: String::new(),
            });
            continue;
        }
        if meta.is_dir() {
            entries.push(Entry {
                path: relative,
                kind: EntryKind::Dir,
                size: 0,
                hash: String::new(),
            });
            collect(root, &child, entries)?;
        } else if meta.is_file() {
            entries.push(Entry {
                path: relative,
                kind: EntryKind::File,
                size: meta.len(),
                hash: sha256_file(&child)?,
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

    #[test]
    fn file_hash_matches_bytes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("payload");
        fs::write(&path, b"abc").unwrap();
        assert_eq!(sha256_file(&path).unwrap(), sha256_bytes(b"abc"));
    }
}
