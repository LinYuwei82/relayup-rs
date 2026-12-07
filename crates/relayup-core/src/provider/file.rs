use crate::envelope::MAX_ENVELOPE_BYTES;
use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{
    copy_file_limited_cancellable, copy_tree_limited_cancellable, read_regular_limited, remove_any,
    safe_join,
};
use crate::hash::{sha256_file, sha256_tree};
use crate::manifest::{Artifact, InstallMode, Manifest};
use crate::provider::{CancelToken, ManifestBundle, ProgressCallback, StageLimits, UpdateProvider};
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

    fn stage_archive(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<PathBuf> {
        let source = safe_join(&self.root, &artifact.url)?;
        let archive_name = Path::new(&artifact.url)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("payload.tar");
        let archive_path = staging_root.join(format!("archive-{archive_name}"));
        let destination = staging_root.join("payload");
        fs::create_dir_all(staging_root)?;
        remove_any(&destination)?;
        let expected = if artifact.size > 0 {
            artifact.size
        } else {
            fs::metadata(&source)?.len()
        };
        copy_file_limited_cancellable(
            &source,
            &archive_path,
            limits.max_bytes,
            Some(token),
            &|done| {
                progress(done, expected);
            },
        )?;
        if artifact.size != 0 {
            let actual = fs::metadata(&archive_path)?.len();
            if actual != artifact.size {
                let _ = remove_any(&archive_path);
                return Err(Error::new(
                    ErrorCode::HashMismatch,
                    "stage",
                    format!(
                        "archive size mismatch: expected {}, got {actual}",
                        artifact.size
                    ),
                ));
            }
        }
        token.check("stage")?;
        crate::archive::unpack(
            &archive_path,
            &destination,
            limits.max_bytes,
            limits.max_files,
            artifact.expanded_size,
        )?;
        token.check("verify")?;
        let actual = sha256_tree(&destination)?;
        if actual != artifact.sha256 {
            let _ = remove_any(&destination);
            return Err(Error::new(
                ErrorCode::HashMismatch,
                "stage",
                format!(
                    "expanded tree hash mismatch: expected {}, got {}",
                    artifact.sha256, actual
                ),
            ));
        }
        Ok(destination)
    }

    fn stage_delta_payload(
        &self,
        artifact: &Artifact,
        base: &Path,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<Option<PathBuf>> {
        if artifact.install_mode != InstallMode::File || artifact.deltas.is_empty() {
            return Ok(None);
        }
        if !base.is_file() {
            return Ok(None);
        }
        let base_hash = match sha256_file(base) {
            Ok(hash) => hash,
            Err(_) => return Ok(None),
        };
        for delta in &artifact.deltas {
            if !delta.format.is_empty() && delta.format != "rldp2" {
                continue;
            }
            if delta.from_sha256 != base_hash || delta.to_sha256 != artifact.sha256 {
                continue;
            }
            let patch_path = match safe_join(&self.root, &delta.url) {
                Ok(path) => path,
                Err(_) => continue,
            };
            let patch_size = match fs::metadata(&patch_path) {
                Ok(metadata) if metadata.is_file() => metadata.len(),
                _ => continue,
            };
            if patch_size > limits.max_bytes || (delta.size != 0 && patch_size != delta.size) {
                continue;
            }
            fs::create_dir_all(staging_root)?;
            let destination = staging_root.join("payload");
            let temporary = staging_root.join("payload.part");
            let _ = remove_any(&temporary);
            match crate::delta::apply_file(base, &patch_path, &temporary, limits.max_bytes) {
                Ok(()) => {
                    let actual = sha256_file(&temporary)?;
                    if actual != artifact.sha256 {
                        let _ = remove_any(&temporary);
                        continue;
                    }
                    remove_any(&destination)?;
                    fs::rename(&temporary, &destination)?;
                    if let Ok(metadata) = fs::metadata(base) {
                        let _ = fs::set_permissions(&destination, metadata.permissions());
                    }
                    return Ok(Some(destination));
                }
                Err(_) => {
                    let _ = remove_any(&temporary);
                    continue;
                }
            }
        }
        Ok(None)
    }
}

impl UpdateProvider for FileProvider {
    fn fetch_manifest(&self) -> Result<ManifestBundle> {
        self.fetch_manifest_with_context(&CancelToken::new())
    }

    fn fetch_manifest_with_context(&self, token: &CancelToken) -> Result<ManifestBundle> {
        token.check("check")?;
        let path = self.root.join("manifest.json");
        // manifest.json is the v3 unified envelope; the envelope text is
        // capped by MAX_ENVELOPE_BYTES and the decoded payload by the
        // manifest cap inside the parser.
        let envelope_text = read_regular_limited(&path, MAX_ENVELOPE_BYTES)?;
        let envelope = crate::envelope::parse_envelope(&envelope_text)?;
        let manifest = Manifest::parse(&envelope.payload)?;
        manifest.validate()?;
        Ok(ManifestBundle {
            raw: envelope.payload,
            manifest,
            signature: envelope.signature_b64,
            key_id: envelope.key_id,
        })
    }

    fn stage_artifact(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<PathBuf> {
        self.stage_artifact_with_context(
            artifact,
            staging_root,
            limits,
            &CancelToken::new(),
            &crate::provider::noop_progress(),
        )
    }

    fn stage_artifact_with_context(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<PathBuf> {
        token.check("download")?;
        if artifact.archive {
            return self.stage_archive(artifact, staging_root, limits, token, progress);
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
                copy_tree_limited_cancellable(
                    &source,
                    &destination,
                    limits.max_bytes,
                    limits.max_files,
                    Some(token),
                    progress,
                )?;
                token.check("verify")?;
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
                let expected = if artifact.size > 0 {
                    artifact.size
                } else {
                    fs::metadata(&source)?.len()
                };
                let copied = copy_file_limited_cancellable(
                    &source,
                    &destination,
                    limits.max_bytes,
                    Some(token),
                    &|done| progress(done, expected),
                )?;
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
                token.check("verify")?;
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

    fn stage_delta(
        &self,
        artifact: &Artifact,
        base: &Path,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<Option<PathBuf>> {
        self.stage_delta_payload(artifact, base, staging_root, limits)
    }
}
