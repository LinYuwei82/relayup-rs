use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{safe_relative_path, same_volume, sanitize_nonce, sanitize_product};
use crate::journal::{is_safe_preserved_relative, normalize_preserved};
use crate::manifest::InstallMode;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The only trusted installation policy. In production this must come from the
/// host's own configuration or a protected HelperConfig, never from a journal.
#[derive(Debug, Clone)]
pub struct ApplyPolicy {
    pub product: String,
    pub install_root: PathBuf,
    pub work_root: PathBuf,
    pub relaunch_exe: String,
    pub relaunch_args: Vec<String>,
    /// Trusted maximum set of relative paths that an update may carry across
    /// the directory swap. Never sourced from the journal.
    pub preserved_paths: Vec<String>,
    pub manifest_public_keys: Vec<String>,
    pub health_timeout: Duration,
    pub health_grace: Duration,
    pub keep_backups: u32,
    pub max_payload_bytes: u64,
    pub max_payload_files: u64,
    pub require_platform_signature: bool,
    pub require_notarization: bool,
    /// Trusted local record of notarized macOS CDHashes; never taken from a
    /// manifest or journal request.
    pub notarized_cdhashes: PathBuf,
    pub require_signing_identity: bool,
    pub allow_untrusted_platform_signature: bool,
    /// Windows service mode: relaunch the GUI application in the active user
    /// session instead of the service's Session 0. Ignored on Unix.
    pub relaunch_in_active_session: bool,
    /// Non-owning primary token borrowed from the authorized Windows pipe
    /// client for one apply request. Never serialized or sent across threads.
    #[cfg(windows)]
    pub relaunch_token: windows_sys::Win32::Foundation::HANDLE,
}

impl ApplyPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.product.trim().is_empty() || self.product.len() > 128 {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "product must be 1-128 characters",
            ));
        }
        if !self.install_root.is_absolute() || !self.work_root.is_absolute() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "install_root and work_root must be absolute paths",
            ));
        }
        if self.install_root == Path::new("/") || self.install_root.parent().is_none() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "install_root must not be a filesystem root",
            ));
        }
        let meta = match fs::metadata(&self.install_root) {
            Ok(meta) => Some(meta),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    "policy",
                    format!(
                        "install_root {} is not accessible: {error}",
                        self.install_root.display()
                    ),
                ))
            }
        };
        if let Some(meta) = meta {
            if !meta.is_dir() {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "policy",
                    "install_root must be a directory",
                ));
            }
        }
        // During a crash between the two swap renames the install root is
        // temporarily absent; its parent must still exist and be writable.
        let parent = self.install_root.parent().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidState,
                "policy",
                "install_root has no parent directory",
            )
        })?;
        let parent_meta = fs::metadata(parent).map_err(|error| {
            Error::new(
                ErrorCode::NotFound,
                "policy",
                format!(
                    "install_root parent {} is not accessible: {error}",
                    parent.display()
                ),
            )
        })?;
        if !parent_meta.is_dir() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "install_root parent must be a directory",
            ));
        }
        safe_relative_path(&self.relaunch_exe).map_err(|_| {
            Error::new(
                ErrorCode::InvalidState,
                "policy",
                "relaunch_exe must be a safe relative path",
            )
        })?;
        reject_links_along(&self.install_root, Path::new(&self.relaunch_exe))?;
        for (index, relative) in self.preserved_paths.iter().enumerate() {
            if !is_safe_preserved_relative(relative) {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "policy",
                    format!("preserved_paths item {index} is not a safe relative path"),
                ));
            }
            reject_links_along(&self.install_root, Path::new(relative)).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidState,
                    "policy",
                    format!("preserved_paths item {index} contains a link/reparse point"),
                )
            })?;
        }
        if nested_within(&self.install_root, &self.work_root) {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "work_root must not be inside install_root",
            ));
        }
        if self.manifest_public_keys.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "at least one manifest public key is required",
            ));
        }
        if self.health_timeout.is_zero() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "health timeout must be greater than zero",
            ));
        }
        if self.max_payload_bytes == 0 || self.max_payload_files == 0 {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "payload limits must be greater than zero",
            ));
        }
        Ok(())
    }

    /// Root of the swap area. The handoff nonce keeps one update run from
    /// reusing a previous run's journal directory: `update_id` only covers the
    /// manifest and signature, so identical feeds produce identical ids across
    /// runs, and a stale committed mirror would otherwise hide the new handoff.
    pub fn transaction_root(&self, update_id: &str, handoff_nonce: &str) -> PathBuf {
        let parent = if same_volume(&self.work_root, &self.install_root).unwrap_or(false) {
            self.work_root.clone()
        } else {
            self.install_root
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.install_root.clone())
        };
        parent.join(format!(
            ".relayup-rs-{}-{}-{}",
            sanitize_product(&self.product),
            update_id,
            sanitize_nonce(handoff_nonce)
        ))
    }

    pub fn staging_root(&self, update_id: &str) -> PathBuf {
        self.work_root.join(format!("stage-{update_id}"))
    }

    pub fn staging_payload(&self, update_id: &str) -> PathBuf {
        self.staging_root(update_id).join("payload")
    }

    /// The concrete staging directory is checked after it has been selected;
    /// this closes the same dangerous nesting direction without inventing a
    /// synthetic update id during policy validation.
    pub fn validate_staging_root(&self, staging_root: &Path) -> Result<()> {
        if !staging_root.is_absolute() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "staging_root must be an absolute path",
            ));
        }
        if nested_within(&self.install_root, staging_root) {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "policy",
                "staging_root must not be inside install_root",
            ));
        }
        Ok(())
    }

    /// Entity that is swapped as a whole: the install tree, or the single file.
    pub fn install_entity(&self, mode: InstallMode) -> PathBuf {
        match mode {
            InstallMode::Tree => self.install_root.clone(),
            InstallMode::File => self.relaunch_path(),
        }
    }

    pub fn relaunch_path(&self) -> PathBuf {
        self.install_root.join(&self.relaunch_exe)
    }

    /// Journal entries are self-declared; only this trusted ceiling grants
    /// permission to carry them across the swap.
    pub fn authorize_preserved(&self, requested: &[String]) -> Result<()> {
        let ceiling = normalize_preserved(&self.preserved_paths);
        for (index, relative) in requested.iter().enumerate() {
            if ceiling.binary_search(relative).is_err() {
                return Err(Error::new(
                    ErrorCode::InvalidJournal,
                    "apply",
                    format!("journal preserved_paths item {index} exceeds trusted policy"),
                ));
            }
        }
        Ok(())
    }
}

/// Lexical containment with same-directory included. Component comparison
/// avoids `C:\app` matching `C:\application`; `.`/`..` are resolved lexically
/// so an apparent inner path cannot actually escape the install root.
pub fn nested_within(install_root: &Path, candidate: &Path) -> bool {
    if candidate.as_os_str().is_empty() {
        return false;
    }
    let root = normalize_lexically(install_root);
    let candidate = normalize_lexically(candidate);
    let mut candidate_components = candidate.components();
    for root_component in root.components() {
        let Some(candidate_component) = candidate_components.next() else {
            return false;
        };
        if !path_components_equal(root_component, candidate_component) {
            return false;
        }
    }
    true
}

#[cfg(windows)]
fn path_components_equal(left: std::path::Component<'_>, right: std::path::Component<'_>) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};

    fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    let left = wide(left.as_os_str());
    let right = wide(right.as_os_str());
    // Ordinal ignore-case matches the usual case-insensitive Windows volume
    // semantics without depending on the current locale. If the OS comparison
    // is unavailable, fail closed for this containment check.
    unsafe { CompareStringOrdinal(left.as_ptr(), -1, right.as_ptr(), -1, 1) == CSTR_EQUAL }
}

#[cfg(target_os = "macos")]
fn path_components_equal(left: std::path::Component<'_>, right: std::path::Component<'_>) -> bool {
    // APFS commonly uses case-insensitive lookup. Treat different casing as
    // the same directory even on a case-sensitive volume: a false positive
    // only rejects an unusual but safe configuration, while a false negative
    // could put the work directory inside the entity being swapped.
    left == right
        || left.as_os_str().to_string_lossy().to_lowercase()
            == right.as_os_str().to_string_lossy().to_lowercase()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn path_components_equal(left: std::path::Component<'_>, right: std::path::Component<'_>) -> bool {
    left == right
}

#[cfg(not(any(windows, unix)))]
fn path_components_equal(left: std::path::Component<'_>, right: std::path::Component<'_>) -> bool {
    left == right
}

pub(crate) fn normalize_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            std::path::Component::RootDir => normalized.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::ParentDir => {
                if !normalized.pop() && !path.is_absolute() {
                    normalized.push("..");
                }
            }
        }
    }
    normalized
}

pub(crate) fn reject_links_along(root: &Path, relative: &Path) -> Result<()> {
    let mut current = root.to_path_buf();
    if path_is_link(&current)? {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "policy",
            "install_root must not be a link/reparse point",
        ));
    }
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => current.push(part),
            std::path::Component::CurDir => continue,
            _ => {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "policy",
                    "installation path contains a forbidden component",
                ))
            }
        }
        match path_is_link(&current) {
            Ok(true) => {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "policy",
                    "installation path must not contain a link/reparse point",
                ))
            }
            Ok(false) => {}
            Err(error) if error.code == ErrorCode::NotFound => break,
            Err(error) => return Err(error),
        }
        if !fs::symlink_metadata(&current)
            .map(|meta| meta.file_type().is_dir() || meta.file_type().is_file())
            .unwrap_or(false)
        {
            break;
        }
    }
    Ok(())
}

pub(crate) fn path_is_link(path: &Path) -> Result<bool> {
    path_is_link_platform(path)
}

#[cfg(unix)]
fn path_is_link_platform(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_symlink()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn path_is_link_platform(path: &Path) -> Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attributes = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        let error = std::io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(2 | 3)) {
            return Ok(false);
        }
        return Err(error.into());
    }
    Ok(attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(any(unix, windows)))]
fn path_is_link_platform(_path: &Path) -> Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_workspace_uses_components_not_string_prefixes() {
        let root = Path::new("/tmp/app");
        assert!(nested_within(root, root));
        assert!(nested_within(root, &root.join("work")));
        assert!(!nested_within(root, Path::new("/tmp/application")));
        assert!(!nested_within(root, Path::new("/tmp")));
        assert!(!nested_within(root, Path::new("/other/app/work")));
        assert!(nested_within(root, Path::new("/tmp/app/sub/../work")));
        assert!(!nested_within(root, Path::new("/tmp/app/../outside")));
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn case_variation_does_not_hide_nested_workspace() {
        let root = Path::new("/tmp/App");
        assert!(nested_within(root, Path::new("/tmp/app/work")));
        assert!(nested_within(root, Path::new("/TMP/APP")));
        assert!(!nested_within(root, Path::new("/tmp/Application/work")));
        #[cfg(windows)]
        {
            assert!(nested_within(
                Path::new(r"C:\App"),
                Path::new(r"c:\App\work")
            ));
            assert!(!nested_within(
                Path::new(r"C:\App"),
                Path::new(r"D:\App\work")
            ));
        }
    }

    #[test]
    fn authorization_compares_exact_canonical_entries() {
        let policy = ApplyPolicy {
            product: "demo".into(),
            install_root: PathBuf::from("/tmp/app"),
            work_root: PathBuf::from("/tmp/work"),
            relaunch_exe: "app".into(),
            relaunch_args: vec![],
            preserved_paths: vec!["data".into(), "settings/db".into()],
            manifest_public_keys: vec!["key".into()],
            health_timeout: Duration::from_secs(1),
            health_grace: Duration::from_secs(1),
            keep_backups: 1,
            max_payload_bytes: 1,
            max_payload_files: 1,
            require_platform_signature: false,
            require_notarization: false,
            notarized_cdhashes: PathBuf::new(),
            require_signing_identity: false,
            allow_untrusted_platform_signature: false,
            relaunch_in_active_session: false,
            #[cfg(windows)]
            relaunch_token: std::ptr::null_mut(),
        };
        assert!(policy.authorize_preserved(&["data".into()]).is_ok());
        assert!(policy.authorize_preserved(&["settings/db".into()]).is_ok());
        assert_eq!(
            policy
                .authorize_preserved(&["other".into()])
                .unwrap_err()
                .code,
            ErrorCode::InvalidJournal
        );
        assert!(policy.authorize_preserved(&["./data".into()]).is_err());
    }
}
