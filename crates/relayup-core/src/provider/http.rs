use crate::error::{Error, ErrorCode, Result};
use crate::manifest::Artifact;
use crate::provider::{ManifestBundle, StageLimits, UpdateProvider};
use std::path::{Path, PathBuf};

/// HTTP transport placeholder. The trait and manifest semantics are shared with
/// `FileProvider`, so a future HTTPS implementation only needs to fill in this
/// type. The skeleton deliberately returns `Unsupported`.
pub struct HttpProvider {
    pub manifest_url: String,
}

impl HttpProvider {
    pub fn new(manifest_url: impl Into<String>) -> Self {
        Self {
            manifest_url: manifest_url.into(),
        }
    }
}

impl UpdateProvider for HttpProvider {
    fn fetch_manifest(&self) -> Result<ManifestBundle> {
        let _ = &self.manifest_url;
        Err(Error::new(
            ErrorCode::Unsupported,
            "provider",
            "HTTP provider is not implemented in the skeleton",
        ))
    }

    fn stage_artifact(
        &self,
        _artifact: &Artifact,
        _staging_root: &Path,
        _limits: StageLimits,
    ) -> Result<PathBuf> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "provider",
            "HTTP provider is not implemented in the skeleton",
        ))
    }
}
