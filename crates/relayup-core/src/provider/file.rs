use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{
    copy_file_limited, copy_tree_limited, read_limited, remove_any, safe_join, MAX_MANIFEST_BYTES,
};
use crate::hash::{sha256_file, sha256_tree};
use crate::manifest::{Artifact, InstallMode, Manifest};
use crate::provider::{resolve_signature, ManifestBundle, StageLimits, UpdateProvider};
use std::fs;
use std::path::{Path, PathBuf};

/// Local directory feed used by demos, tests and internal file shares.
/// `artifact.url` is a safe relative path under the feed root.
pub struct FileProvider {
    root: PathBuf,
}

impl FileProvider {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let meta = fs::metadata(&root).map_err(|error| {
            Error::new(
                ErrorCode::NotFound,
                "provider",
                format!(
                    "feed directory {} is not accessible: {error}",
                    root.display()
                ),
            )
        })?;
        if !meta.is_dir() {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "provider",
                format!("feed root {} is not a directory", root.display()),
            ));
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl UpdateProvider for FileProvider {
    fn fetch_manifest(&self) -> Result<ManifestBundle> {
        let path = self.root.join("manifest.json");
        let raw = read_limited(&path, MAX_MANIFEST_BYTES)?;
        let manifest = Manifest::parse(&raw)?;
        manifest.validate()?;
        let signature = resolve_signature(&self.root, &manifest)?;
        Ok(ManifestBundle {
            raw,
            manifest,
            signature,
        })
    }

    fn stage_artifact(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<PathBuf> {
        if artifact.archive {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "stage",
                "archive payloads are not implemented in the skeleton",
            ));
        }
        let source = safe_join(&self.root, &artifact.url)?;
        let destination = staging_root.join("payload");
        fs::create_dir_all(staging_root)?;
        remove_any(&destination)?;

        match artifact.install_mode {
            InstallMode::Tree => {
                let meta = fs::metadata(&source).map_err(|error| {
                    Error::new(
                        ErrorCode::NotFound,
                        "stage",
                        format!("payload {} is not accessible: {error}", source.display()),
                    )
                })?;
                if !meta.is_dir() {
                    return Err(Error::new(
                        ErrorCode::InvalidManifest,
                        "stage",
                        format!("tree payload {} is not a directory", source.display()),
                    ));
                }
                copy_tree_limited(&source, &destination, limits.max_bytes, limits.max_files)?;
                let actual = sha256_tree(&destination)?;
                if actual != artifact.sha256 {
                    let _ = remove_any(&destination);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "stage",
                        format!(
                            "tree hash mismatch: expected {}, got {}",
                            artifact.sha256, actual
                        ),
                    ));
                }
            }
            InstallMode::File => {
                let copied = copy_file_limited(&source, &destination, limits.max_bytes)?;
                if copied != artifact.size {
                    let _ = remove_any(&destination);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "stage",
                        format!(
                            "file size mismatch: expected {}, got {}",
                            artifact.size, copied
                        ),
                    ));
                }
                let actual = sha256_file(&destination)?;
                if actual != artifact.sha256 {
                    let _ = remove_any(&destination);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "stage",
                        format!(
                            "file hash mismatch: expected {}, got {}",
                            artifact.sha256, actual
                        ),
                    ));
                }
            }
        }
        Ok(destination)
    }
}
