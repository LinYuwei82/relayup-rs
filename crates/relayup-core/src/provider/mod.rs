pub mod file;
pub mod http;

use crate::error::Result;
use crate::manifest::{Artifact, Manifest};
use std::path::{Path, PathBuf};

/// One fetched v3 feed: the unified envelope decoded on the provider side.
/// `raw` holds the *decoded manifest payload bytes* (the update_id and journal
/// binding domain), `signature` the canonical signature base64 text and
/// `key_id` the envelope's optional declared key id (empty when unsealed).
#[derive(Debug, Clone)]
pub struct ManifestBundle {
    pub raw: Vec<u8>,
    pub manifest: Manifest,
    pub signature: String,
    pub key_id: String,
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
/// - `fetch_manifest` reads `manifest.json` as a v3 unified envelope,
///   parses it and returns the decoded payload bytes, the manifest body and
///   the canonical signature text. Signature verification belongs to the
///   manager.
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
