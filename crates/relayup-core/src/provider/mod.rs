pub mod file;
pub mod http;

use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{read_regular_limited, safe_join, MAX_SIGNATURE_BYTES};
use crate::manifest::{Artifact, Manifest};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ManifestBundle {
    pub raw: Vec<u8>,
    pub manifest: Manifest,
    pub signature: String,
}

#[derive(Debug, Clone, Copy)]
pub struct StageLimits {
    pub max_bytes: u64,
    pub max_files: u64,
}

impl Default for StageLimits {
    fn default() -> Self {
        Self {
            max_bytes: 8 * 1024 * 1024 * 1024,
            max_files: 100_000,
        }
    }
}

/// Provider contract, kept intentionally close to relayup:
/// - `fetch_manifest` returns the exact manifest bytes plus the resolved
///   detached signature. Signature verification belongs to the manager.
/// - `stage_artifact` copies/downloads into `staging_root` and verifies
///   size/SHA-256. The staged payload is always `staging_root/payload`.
pub trait UpdateProvider {
    fn fetch_manifest(&self) -> Result<ManifestBundle>;
    fn stage_artifact(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<PathBuf>;

    /// Optional delta path. Returning `Ok(None)` means "no usable delta, fall
    /// back to the full artifact". Implementations must verify the target hash
    /// before returning a payload.
    fn stage_delta(
        &self,
        _artifact: &Artifact,
        _base: &Path,
        _staging_root: &Path,
        _limits: StageLimits,
    ) -> Result<Option<PathBuf>> {
        Ok(None)
    }
}

pub fn resolve_signature(root: &Path, manifest: &Manifest) -> Result<String> {
    if let Some(inline) = manifest
        .signature
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Ok(inline.to_string());
    }
    let url = manifest
        .signature_url
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidManifest,
                "signature",
                "manifest does not declare a signature",
            )
        })?;
    let path = safe_join(root, url)?;
    let bytes = read_regular_limited(&path, MAX_SIGNATURE_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|error| {
        Error::new(
            ErrorCode::SignatureInvalid,
            "signature",
            format!("signature file is not UTF-8: {error}"),
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorCode::SignatureInvalid,
            "signature",
            "signature file is empty",
        ));
    }
    Ok(trimmed.to_string())
}
