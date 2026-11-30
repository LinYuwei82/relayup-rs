use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{safe_relative_path, sanitize_nonce, sanitize_product};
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
    pub manifest_public_keys: Vec<String>,
    pub health_timeout: Duration,
    pub health_grace: Duration,
    pub keep_backups: u32,
    pub max_payload_bytes: u64,
    pub max_payload_files: u64,
    /// Windows service mode: relaunch the GUI application in the active user
    /// session instead of the service's Session 0. Ignored on Unix.
    pub relaunch_in_active_session: bool,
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
                format!("unsafe relaunch_exe: {}", self.relaunch_exe),
            )
        })?;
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
        let parent = self
            .install_root
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.install_root.clone());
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
}
