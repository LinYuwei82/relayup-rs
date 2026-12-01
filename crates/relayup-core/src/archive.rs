use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::safe_relative_path;
use flate2::read::GzDecoder;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Controlled archive expansion. Only regular files and directories are
/// accepted; symlinks, hard links, devices and absolute/parent paths are
/// rejected. Expansion is bounded by file count and total bytes.
pub fn unpack(
    archive: &Path,
    destination: &Path,
    max_bytes: u64,
    max_files: u64,
    expanded_size: Option<u64>,
) -> Result<u64> {
    let name = archive
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    fs::create_dir_all(destination)?;
    let limit = expanded_size
        .map(|value| value.min(max_bytes))
        .unwrap_or(max_bytes);

    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let file = fs::File::open(archive)?;
        return unpack_tar(GzDecoder::new(file), destination, limit, max_files);
    }
    if name.ends_with(".tar") {
        let file = fs::File::open(archive)?;
        return unpack_tar(file, destination, limit, max_files);
    }
    Err(Error::new(
        ErrorCode::Unsupported,
        "archive",
        format!(
            "unsupported archive format (tar.gz/tar only): {}",
            archive.display()
        ),
    ))
}

fn unpack_tar<R: Read>(
    reader: R,
    destination: &Path,
    max_bytes: u64,
    max_files: u64,
) -> Result<u64> {
    let mut tar = tar::Archive::new(reader);
    let mut files = 0u64;
    let mut bytes = 0u64;
    let entries = tar.entries().map_err(archive_error)?;
    for entry in entries {
        let mut entry = entry.map_err(archive_error)?;
        let header = entry.header().clone();
        let raw_path = entry.path().map_err(archive_error)?;
        let relative = normalize_path(&raw_path)?;
        if relative.as_os_str().is_empty() {
            continue;
        }
        let target = destination.join(&relative);
        if header.entry_type().is_dir() {
            fs::create_dir_all(&target)?;
            set_mode(&target, header.mode().unwrap_or(0o755) & 0o777);
            continue;
        }
        if header.entry_type().is_symlink() {
            if !crate::links::PAYLOAD_SYMLINKS_ALLOWED {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "archive",
                    format!("当前平台归档不允许符号链接: {}", relative.display()),
                ));
            }
            let link = entry
                .link_name()
                .map_err(archive_error)?
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidManifest,
                        "archive",
                        format!("符号链接缺少目标: {}", relative.display()),
                    )
                })?;
            files += 1;
            if files > max_files {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "archive",
                    format!("archive exceeds {max_files} files"),
                ));
            }
            if fs::symlink_metadata(&target).is_ok() {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "archive",
                    format!("archive symlink already exists: {}", relative.display()),
                ));
            }
            crate::links::make_symlink(&relative, &link, &target, "archive")?;
            continue;
        }
        if header.entry_type().is_hard_link() || !header.entry_type().is_file() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "archive",
                format!("unsupported archive entry type: {}", relative.display()),
            ));
        }
        let size = header.size().map_err(archive_error)?;
        files += 1;
        if files > max_files {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "archive",
                format!("archive exceeds {max_files} files"),
            ));
        }
        bytes = bytes
            .checked_add(size)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "archive", "size overflow"))?;
        if bytes > max_bytes {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "archive",
                format!("expanded payload exceeds {max_bytes} bytes"),
            ));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut output = fs::File::create(&target)?;
        let copied = io::copy(&mut entry, &mut output).map_err(archive_error)?;
        if copied != size {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "archive",
                format!(
                    "archive entry {} declared {size} bytes but produced {copied}",
                    relative.display()
                ),
            ));
        }
        drop(output);
        set_mode(&target, header.mode().unwrap_or(0o644) & 0o777);
    }
    Ok(bytes)
}

fn normalize_path(path: &Path) -> Result<PathBuf> {
    let value = path.to_str().ok_or_else(|| {
        Error::new(
            ErrorCode::Unsupported,
            "archive",
            "archive entry path is not UTF-8",
        )
    })?;
    safe_relative_path(value.trim_start_matches("./"))
}

fn archive_error(error: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::InvalidManifest, "archive", error.to_string())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tar::{Builder, Header};

    fn build_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = Builder::new(&mut encoder);
            for (path, contents) in files {
                let mut header = Header::new_gnu();
                header.set_size(contents.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, *contents).unwrap();
            }
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    #[test]
    fn expands_tar_gz_and_preserves_tree() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("payload.tar.gz");
        fs::write(
            &archive,
            build_tar_gz(&[("bin/app", b"one"), ("version.txt", b"2")]),
        )
        .unwrap();
        let destination = root.path().join("out");
        let bytes = unpack(&archive, &destination, 1024, 10, Some(1024)).unwrap();
        assert_eq!(bytes, 4);
        assert_eq!(fs::read(destination.join("bin/app")).unwrap(), b"one");
        assert_eq!(fs::read(destination.join("version.txt")).unwrap(), b"2");
    }

    #[test]
    fn enforces_file_and_size_limits() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("payload.tar.gz");
        fs::write(&archive, build_tar_gz(&[("a", b"1"), ("b", b"2")])).unwrap();
        let destination = root.path().join("out");
        assert_eq!(
            unpack(&archive, &destination, 1024, 1, None)
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        fs::remove_dir_all(&destination).unwrap();
        assert_eq!(
            unpack(&archive, &destination, 1024, 10, Some(1))
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
    }

    #[test]
    fn rejects_unknown_format() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("payload.zip");
        fs::write(&archive, b"PK\x03\x04").unwrap();
        assert_eq!(
            unpack(&archive, &root.path().join("out"), 1024, 10, None)
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
    }

    #[test]
    fn rejects_absolute_symlink_entries() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("payload.tar.gz");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = Builder::new(&mut encoder);
            let mut header = Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder
                .append_link(&mut header, "link", "/etc/passwd")
                .unwrap();
            builder.finish().unwrap();
        }
        fs::write(&archive, encoder.finish().unwrap()).unwrap();
        let code = unpack(&archive, &root.path().join("out"), 1024, 10, None)
            .unwrap_err()
            .code;
        // Windows 必须明确返回 Unsupported；POSIX 上是目标校验失败。
        #[cfg(windows)]
        assert_eq!(code, ErrorCode::Unsupported);
        #[cfg(unix)]
        assert_eq!(code, ErrorCode::InvalidManifest);
        let _ = io::sink().flush();
    }

    #[cfg(unix)]
    #[test]
    fn extracts_safe_relative_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("payload.tar.gz");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = Builder::new(&mut encoder);
            let mut file = Header::new_gnu();
            file.set_size(1);
            file.set_mode(0o644);
            file.set_cksum();
            builder.append_data(&mut file, "target", &b"x"[..]).unwrap();
            let mut link = Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            link.set_mode(0o777);
            link.set_cksum();
            builder
                .append_link(&mut link, "link", "target")
                .unwrap();
            builder.finish().unwrap();
        }
        fs::write(&archive, encoder.finish().unwrap()).unwrap();
        let out = root.path().join("out");
        unpack(&archive, &out, 1024, 10, Some(1)).unwrap();
        let meta = fs::symlink_metadata(out.join("link")).unwrap();
        assert!(meta.file_type().is_symlink());
        assert_eq!(fs::read(out.join("link")).unwrap(), b"x");
    }
}
