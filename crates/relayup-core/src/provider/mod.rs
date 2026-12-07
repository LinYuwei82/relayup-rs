pub mod file;
pub mod http;

use crate::error::Result;
use crate::manifest::{Artifact, Manifest};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Shared cancellation flag for one manager operation. `cancel()` is safe to
/// call from another thread; built-in providers check it between I/O chunks.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub fn check(&self, stage: &str) -> Result<()> {
        if self.is_cancelled() {
            Err(cancelled(stage))
        } else {
            Ok(())
        }
    }
}

pub fn cancelled(stage: &str) -> crate::Error {
    crate::Error::new(
        crate::ErrorCode::Cancelled,
        stage,
        "the update operation was cancelled",
    )
}

/// `(bytes done, total bytes)`; total can be zero when the size is unknown.
pub type ProgressCallback = Arc<dyn Fn(u64, u64) + Send + Sync>;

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
pub trait UpdateProvider: Send + Sync {
    fn fetch_manifest(&self) -> Result<ManifestBundle>;

    fn fetch_manifest_with_context(&self, _token: &CancelToken) -> Result<ManifestBundle> {
        self.fetch_manifest()
    }

    fn stage_artifact(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<PathBuf>;

    fn stage_artifact_with_context(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
        _token: &CancelToken,
        _progress: &ProgressCallback,
    ) -> Result<PathBuf> {
        self.stage_artifact(artifact, staging_root, limits)
    }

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

    #[allow(clippy::too_many_arguments)]
    fn stage_delta_with_context(
        &self,
        artifact: &Artifact,
        base: &Path,
        staging_root: &Path,
        limits: StageLimits,
        _token: &CancelToken,
        _progress: &ProgressCallback,
    ) -> Result<Option<PathBuf>> {
        self.stage_delta(artifact, base, staging_root, limits)
    }
}

pub(crate) fn noop_progress() -> ProgressCallback {
    Arc::new(|_, _| {})
}
