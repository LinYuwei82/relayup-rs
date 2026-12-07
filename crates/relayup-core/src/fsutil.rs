use crate::error::{Error, ErrorCode, Result};
use rand::RngCore;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// Cap on the decoded manifest payload of a v3 unified envelope
/// (C++ `kMaxManifestBytes`). The envelope text cap lives in
/// `crate::envelope::MAX_ENVELOPE_BYTES`.
pub const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

pub fn remove_any(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
            make_tree_removable(path);
            fs::remove_dir_all(path).map_err(|error| {
                Error::new(ErrorCode::Internal, "remove", error.to_string())
                    .with_sys_error(error.raw_os_error().unwrap_or(0))
            })
        }
        Ok(_) => fs::remove_file(path).map_err(|error| {
            Error::new(ErrorCode::Internal, "remove", error.to_string())
                .with_sys_error(error.raw_os_error().unwrap_or(0))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Payload and preserved directories can be read-only. `remove_dir_all` needs
/// write+execute permission on every parent directory it unlinks from, so make
/// a best-effort bottom-up pass before deletion. Failures are deliberately
/// ignored here; the actual remove returns the authoritative OS error.
fn make_tree_removable(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            make_tree_removable(&path);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(root) {
            let mode = meta.permissions().mode();
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(mode | 0o700));
        }
    }
}

pub fn read_limited(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if meta.len() > max_bytes {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "read",
            format!(
                "{} is {} bytes, limit is {} bytes",
                path.display(),
                meta.len(),
                max_bytes
            ),
        ));
    }
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// 读取必须在验签前处理的受信文件（更新清单、detached 签名）。
/// 与 C++ relayup 的 FileSystemProvider 对齐：入口本身不能是符号链接，
/// 且必须是普通文件，避免把读取带到 provider 根目录之外。
pub fn read_regular_limited(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "read",
            format!("{} must not be a symbolic link", path.display()),
        ));
    }
    if !meta.is_file() {
        return Err(Error::new(
            ErrorCode::NotFound,
            "read",
            format!("{} is not a regular file", path.display()),
        ));
    }
    read_limited(path, max_bytes)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidState,
            "write",
            format!("{} has no parent directory", path.display()),
        )
    })?;
    fs::create_dir_all(parent)?;

    let mut salt = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut salt);
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("journal");
    let temp = parent.join(format!(
        ".{}.tmp-{}-{}",
        file_name,
        std::process::id(),
        hex::encode(salt)
    ));

    let result = (|| -> Result<()> {
        let mut file = fs::File::create(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        sync_parent(parent);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(unix)]
fn sync_parent(parent: &Path) {
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent(_parent: &Path) {}

pub fn safe_relative_path(value: &str) -> Result<PathBuf> {
    if value.trim().is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "path",
            "relative path must not be empty",
        ));
    }
    if value.contains('\\') {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "path",
            format!("relative path must use '/' separators: {value}"),
        ));
    }
    let path = Path::new(value);
    if path.is_absolute() {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "path",
            format!("absolute path is not allowed: {value}"),
        ));
    }
    for component in path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "path",
                    format!("parent directory escape is not allowed: {value}"),
                ))
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "path",
                    format!("rooted path is not allowed: {value}"),
                ))
            }
        }
    }
    Ok(path.to_path_buf())
}

pub fn safe_join(root: &Path, relative: &str) -> Result<PathBuf> {
    Ok(root.join(safe_relative_path(relative)?))
}

pub fn sanitize_product(product: &str) -> String {
    let mut value: String = product
        .chars()
        .take(48)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if value.is_empty() {
        value.push_str("product");
    }
    value
}

pub fn sanitize_nonce(nonce: &str) -> String {
    let mut value: String = nonce
        .chars()
        .take(32)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if value.is_empty() {
        value.push_str("run");
    }
    value
}

pub fn copy_file_limited(src: &Path, dst: &Path, max_bytes: u64) -> Result<u64> {
    copy_file_limited_cancellable(src, dst, max_bytes, None, &|_| {})
}

pub fn copy_file_limited_cancellable(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
    token: Option<&crate::provider::CancelToken>,
    progress: &dyn Fn(u64),
) -> Result<u64> {
    if let Some(token) = token {
        token.check("materialize")?;
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "materialize",
            format!("{} must not be a symbolic link", src.display()),
        ));
    }
    if !meta.is_file() {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "materialize",
            format!("{} is not a regular file", src.display()),
        ));
    }
    if meta.len() > max_bytes {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "limits",
            format!(
                "{} is {} bytes, payload limit is {} bytes",
                src.display(),
                meta.len(),
                max_bytes
            ),
        ));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut input = fs::File::open(src)?;
    let mut output = fs::File::create(dst)?;
    let mut buffer = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        if let Some(token) = token {
            token.check("materialize")?;
        }
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
        copied += read as u64;
        progress(copied);
    }
    output.sync_all()?;
    copy_permissions(src, dst)?;
    Ok(copied)
}

pub fn copy_tree_limited(src: &Path, dst: &Path, max_bytes: u64, max_files: u64) -> Result<u64> {
    copy_tree_limited_cancellable(
        src,
        dst,
        max_bytes,
        max_files,
        None,
        &crate::provider::noop_progress(),
    )
}

pub fn copy_tree_limited_cancellable(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
    max_files: u64,
    token: Option<&crate::provider::CancelToken>,
    progress: &crate::provider::ProgressCallback,
) -> Result<u64> {
    // payload 根本身必须是真实目录，避免把复制带出 staging/安装目录。
    let root_meta = fs::symlink_metadata(src)?;
    if root_meta.file_type().is_symlink() {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "materialize",
            format!(
                "payload root must not be a symbolic link: {}",
                src.display()
            ),
        ));
    }
    let mut state = CopyState {
        bytes: 0,
        copied_bytes: 0,
        files: 0,
        max_bytes,
        max_files,
        token,
        progress,
    };
    copy_tree_inner(src, dst, src, &mut state)?;
    Ok(state.bytes)
}

struct CopyState<'a> {
    bytes: u64,
    copied_bytes: u64,
    files: u64,
    max_bytes: u64,
    max_files: u64,
    token: Option<&'a crate::provider::CancelToken>,
    progress: &'a crate::provider::ProgressCallback,
}

fn copy_tree_inner(src: &Path, dst: &Path, root: &Path, state: &mut CopyState<'_>) -> Result<()> {
    if let Some(token) = state.token {
        token.check("materialize")?;
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        if !crate::links::PAYLOAD_SYMLINKS_ALLOWED {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "materialize",
                format!("symbolic link is not allowed: {}", src.display()),
            ));
        }
        let relative = src.strip_prefix(root).map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "materialize",
                "failed to strip payload root",
            )
        })?;
        state.files += 1;
        if state.files > state.max_files {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "limits",
                format!("payload exceeds {} files", state.max_files),
            ));
        }
        crate::links::copy_symlink(src, dst, relative, "materialize")?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        copy_permissions(src, dst)?;
        let mut entries: Vec<_> = fs::read_dir(src)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            copy_tree_inner(&entry.path(), &dst.join(entry.file_name()), root, state)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "materialize",
            format!("unsupported file type: {}", src.display()),
        ));
    }
    state.files += 1;
    if state.files > state.max_files {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "limits",
            format!("payload exceeds {} files", state.max_files),
        ));
    }
    state.bytes = state
        .bytes
        .checked_add(meta.len())
        .ok_or_else(|| Error::new(ErrorCode::Internal, "limits", "payload size overflow"))?;
    if state.bytes > state.max_bytes {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "limits",
            format!("payload exceeds {} bytes", state.max_bytes),
        ));
    }
    let token = state.token;
    let base = state.copied_bytes;
    let progress = state.progress;
    let copied = copy_file_limited_cancellable(src, dst, state.max_bytes, token, &|done| {
        progress(base + done, state.bytes);
    })?;
    state.copied_bytes = base + copied;
    Ok(())
}

#[cfg(unix)]
fn copy_permissions(src: &Path, dst: &Path) -> Result<()> {
    let permissions = fs::metadata(src)?.permissions();
    fs::set_permissions(dst, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn copy_permissions(_src: &Path, _dst: &Path) -> Result<()> {
    Ok(())
}

pub fn path_to_slash(path: &Path) -> Result<String> {
    let value = path.to_str().ok_or_else(|| {
        Error::new(
            ErrorCode::Unsupported,
            "path",
            format!("non-UTF-8 path is not supported: {}", path.display()),
        )
    })?;
    Ok(value.replace('\\', "/"))
}

/// Whether two paths live on the same filesystem volume. The transaction swap
/// is only atomic within one volume, so callers assert this before renaming.
/// Missing paths are resolved through their nearest existing ancestor.
pub fn same_volume(a: &Path, b: &Path) -> Result<bool> {
    let a = nearest_existing(a)?;
    let b = nearest_existing(b)?;
    volume_id(&a).and_then(|left| volume_id(&b).map(|right| left == right))
}

fn nearest_existing(path: &Path) -> Result<PathBuf> {
    let mut current = path.to_path_buf();
    loop {
        if current.exists() {
            return Ok(current);
        }
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent.to_path_buf(),
            _ => {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    "path",
                    format!("no existing ancestor for {}", path.display()),
                ));
            }
        }
    }
}

#[cfg(unix)]
fn volume_id(path: &Path) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(path)?.dev())
}

#[cfg(windows)]
fn volume_id(path: &Path) -> Result<u32> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
    };
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(info.dwVolumeSerialNumber)
}

#[cfg(not(any(unix, windows)))]
fn volume_id(_path: &Path) -> Result<u64> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_relative_paths() {
        assert!(safe_relative_path("payload").is_ok());
        assert!(safe_relative_path("a/b").is_ok());
        assert!(safe_relative_path("../escape").is_err());
        assert!(safe_relative_path("/absolute").is_err());
        assert!(safe_relative_path("a\\b").is_err());
        assert!(safe_relative_path("").is_err());
    }

    #[test]
    fn atomic_write_replaces_content() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.json");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"two");
    }

    #[test]
    fn paths_in_one_tempdir_share_a_volume() {
        let root = tempfile::tempdir().unwrap();
        assert!(same_volume(root.path(), &root.path().join("missing/child")).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn separate_filesystems_are_different_volumes() {
        let root = tempfile::tempdir().unwrap();
        assert!(!same_volume(root.path(), Path::new("/dev")).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn regular_reader_rejects_symlink_entries() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("real.json");
        fs::write(&target, b"{}").unwrap();
        let link = root.path().join("manifest.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = read_regular_limited(&link, MAX_MANIFEST_BYTES).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
        assert!(read_regular_limited(&target, MAX_MANIFEST_BYTES).is_ok());
    }

    #[test]
    fn regular_reader_enforces_size_limit() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("manifest.json");
        fs::write(&path, vec![b'a'; 32]).unwrap();
        assert_eq!(
            read_regular_limited(&path, 16).unwrap_err().code,
            ErrorCode::InvalidManifest
        );
    }

    #[cfg(unix)]
    #[test]
    fn copy_tree_preserves_safe_links_and_rejects_escaping_ones() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("app"), b"binary").unwrap();
        std::os::unix::fs::symlink("app", src.join("app-link")).unwrap();
        let dst = root.path().join("dst");
        copy_tree_limited(&src, &dst, 1024, 10).unwrap();
        assert!(fs::symlink_metadata(dst.join("app-link"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(dst.join("app-link")).unwrap(), b"binary");

        let bad = root.path().join("bad");
        fs::create_dir_all(&bad).unwrap();
        std::os::unix::fs::symlink("../../escape", bad.join("link")).unwrap();
        assert!(copy_tree_limited(&bad, &root.path().join("bad-out"), 1024, 10).is_err());
    }
}
