use crate::error::{Error, ErrorCode, Result};
use fs2::FileExt;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct InstanceLock {
    file: File,
    path: PathBuf,
}

impl InstanceLock {
    pub fn acquire(path: impl Into<PathBuf>) -> Result<Self> {
        Self::acquire_with_timeout(path, Duration::ZERO)
    }

    pub fn acquire_with_timeout(path: impl Into<PathBuf>, timeout: Duration) -> Result<Self> {
        let path = path.into();
        if path.is_dir() {
            return Err(already_running(&path));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)?;
            match file.try_lock_exclusive() {
                Ok(()) => {
                    let _ = file.set_len(0);
                    use std::io::Write;
                    let mut file = file;
                    let _ = writeln!(file, "{}", std::process::id());
                    let _ = file.flush();
                    return Ok(Self { file, path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(Error::new(
                            ErrorCode::AlreadyRunning,
                            "lock",
                            format!("another updater holds {}: {error}", path.display()),
                        )
                        .retryable());
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => {
                    return Err(Error::new(
                        ErrorCode::PermissionDenied,
                        "lock",
                        format!("cannot lock {}: {error}", path.display()),
                    ));
                }
            }
        }
    }

    /// Compatibility with the old directory-shaped lock. An absent or dead
    /// pid is stale; a live pid is never removed. If liveness cannot be
    /// established, fail closed rather than deleting a potentially live lock.
    pub fn acquire_recovering_stale(path: impl Into<PathBuf>, timeout: Duration) -> Result<Self> {
        let path = path.into();
        if path.is_dir() && !legacy_directory_held(&path)? {
            fs::remove_dir_all(&path)?;
        }
        Self::acquire_with_timeout(path, timeout)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn already_running(path: &Path) -> Error {
    Error::new(
        ErrorCode::AlreadyRunning,
        "lock",
        format!("another updater holds {}", path.display()),
    )
    .retryable()
}

fn legacy_directory_held(path: &Path) -> Result<bool> {
    if !path.is_dir() {
        return Ok(false);
    }
    let pid = fs::read_to_string(path.join("pid"))
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if pid == 0 {
        // C++ treats a missing/unreadable pid as stale and removes the old
        // directory. A live pid, including one we cannot open, is held.
        return Ok(false);
    }
    Ok(crate::process::is_alive(pid))
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}
