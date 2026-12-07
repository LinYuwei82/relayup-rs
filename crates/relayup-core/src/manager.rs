use crate::error::{Error, ErrorCode, Result};
use crate::events::{EventSink, UpdateEvent};
use crate::journal::{self, Journal};
use crate::manifest::{InstallMode, Manifest};
use crate::policy::ApplyPolicy;
use crate::process::{self, SpawnOptions};
use crate::provider::{
    noop_progress, CancelToken, ManifestBundle, ProgressCallback, StageLimits, UpdateProvider,
};
use crate::signature::Keyring;
use crate::state;
use crate::version;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available,
    Staging,
    Verifying,
    Staged,
    HandingOff,
    Exited,
    Failed,
    Cancelled,
    Closed,
}

impl UpdateState {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Checking,
            2 => Self::UpToDate,
            3 => Self::Available,
            4 => Self::Staging,
            5 => Self::Verifying,
            6 => Self::Staged,
            7 => Self::HandingOff,
            8 => Self::Exited,
            9 => Self::Failed,
            10 => Self::Cancelled,
            11 => Self::Closed,
            _ => Self::Idle,
        }
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Checking => 1,
            Self::UpToDate => 2,
            Self::Available => 3,
            Self::Staging => 4,
            Self::Verifying => 5,
            Self::Staged => 6,
            Self::HandingOff => 7,
            Self::Exited => 8,
            Self::Failed => 9,
            Self::Cancelled => 10,
            Self::Closed => 11,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Checking => "Checking",
            Self::UpToDate => "UpToDate",
            Self::Available => "Available",
            Self::Staging => "Staging",
            Self::Verifying => "Verifying",
            Self::Staged => "Staged",
            Self::HandingOff => "HandingOff",
            Self::Exited => "Exited",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
            Self::Closed => "Closed",
        }
    }
}

pub struct UpdateManager {
    provider: Box<dyn UpdateProvider>,
    keyring: Keyring,
    work_root: PathBuf,
    state_file: PathBuf,
    product: String,
    channel: String,
    device_id: Option<String>,
    state: AtomicU8,
    shutdown: AtomicU8,
    cancel: Mutex<CancelToken>,
    events: Mutex<Option<Box<dyn EventSink>>>,
    event_seq: AtomicU64,
    checked_update_id: Mutex<Option<String>>,
    last_journal_path: Mutex<Option<PathBuf>>,
}

/// Host-owned update configuration. Field names and defaults follow C++
/// `relayup::UpdateOptions`; platform and updater fields are consumed by the
/// corresponding alignment stages.
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub product: String,
    pub work_root: PathBuf,
    pub state_file: PathBuf,
    pub install_root: PathBuf,
    pub updater_exe: PathBuf,
    pub bootstrap_exe: PathBuf,
    pub relaunch_exe: String,
    pub relaunch_args: Vec<String>,
    pub preserved_paths: Vec<String>,
    pub health_timeout: std::time::Duration,
    pub keep_backups: i32,
    pub max_payload_bytes: u64,
    pub max_payload_files: u64,
    pub channel: String,
    pub device_id: String,
    pub require_platform_signature: bool,
    pub require_notarization: bool,
    pub require_signing_identity: bool,
    pub allow_untrusted_platform_signature: bool,
    pub manifest_public_key: String,
    pub manifest_public_keys: Vec<String>,
    pub updater_manifest: PathBuf,
    pub updater_version: String,
    pub updater_build: u64,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            product: String::new(),
            work_root: PathBuf::new(),
            state_file: PathBuf::new(),
            install_root: PathBuf::new(),
            updater_exe: PathBuf::new(),
            bootstrap_exe: PathBuf::new(),
            relaunch_exe: String::new(),
            relaunch_args: Vec::new(),
            preserved_paths: Vec::new(),
            health_timeout: std::time::Duration::from_secs(30),
            keep_backups: 1,
            max_payload_bytes: 8 * 1024 * 1024 * 1024,
            max_payload_files: 100_000,
            channel: String::new(),
            device_id: String::new(),
            require_platform_signature: false,
            require_notarization: false,
            require_signing_identity: false,
            allow_untrusted_platform_signature: false,
            manifest_public_key: String::new(),
            manifest_public_keys: Vec::new(),
            updater_manifest: PathBuf::new(),
            updater_version: String::new(),
            updater_build: 0,
        }
    }
}

impl UpdateOptions {
    pub fn has_manifest_keys(&self) -> bool {
        !self.manifest_public_key.trim().is_empty()
            || self
                .manifest_public_keys
                .iter()
                .any(|key| !key.trim().is_empty())
    }

    pub fn stage_limits(&self) -> StageLimits {
        StageLimits {
            max_bytes: self.max_payload_bytes,
            max_files: self.max_payload_files,
        }
    }

    /// Trusted host policy used by embedders when preparing and launching a
    /// handoff. Journal values never override these installation constraints.
    pub fn apply_policy(&self) -> ApplyPolicy {
        ApplyPolicy {
            product: self.product.clone(),
            install_root: self.install_root.clone(),
            work_root: self.work_root.clone(),
            relaunch_exe: self.relaunch_exe.clone(),
            relaunch_args: self.relaunch_args.clone(),
            preserved_paths: self.preserved_paths.clone(),
            manifest_public_keys: self.manifest_public_keys.clone(),
            health_timeout: self.health_timeout,
            health_grace: std::time::Duration::from_secs(5),
            keep_backups: if self.keep_backups < 0 {
                u32::MAX
            } else {
                self.keep_backups as u32
            },
            max_payload_bytes: self.max_payload_bytes,
            max_payload_files: self.max_payload_files,
            require_platform_signature: self.require_platform_signature,
            require_notarization: self.require_notarization,
            notarized_cdhashes: PathBuf::new(),
            require_signing_identity: self.require_signing_identity,
            allow_untrusted_platform_signature: self.allow_untrusted_platform_signature,
            relaunch_in_active_session: false,
            #[cfg(windows)]
            relaunch_token: std::ptr::null_mut(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CheckedUpdate {
    pub bundle: ManifestBundle,
    pub update_id: String,
    pub key_id: String,
    pub current_version: String,
    pub current_build: u64,
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub available: bool,
    pub reason: Option<String>,
    pub checked: Option<CheckedUpdate>,
    /// Verified candidate metadata, retained when a channel/rollout/skip gate
    /// makes the update unavailable. Product mismatch has no trusted candidate.
    pub candidate: Option<CheckedUpdate>,
}

#[derive(Debug)]
pub struct StagedUpdate {
    pub checked: CheckedUpdate,
    pub staging_root: PathBuf,
    pub payload: PathBuf,
}

pub struct HandoffReceipt {
    pub journal_path: PathBuf,
    pub updater_pid: u32,
    pub update_id: String,
    pub updater_stderr_log: PathBuf,
    pub updater: std::process::Child,
}

impl UpdateManager {
    pub fn new(
        product: impl Into<String>,
        channel: impl Into<String>,
        work_root: impl Into<PathBuf>,
        provider: Box<dyn UpdateProvider>,
        keyring: Keyring,
        device_id: Option<String>,
    ) -> Result<Self> {
        let work_root = work_root.into();
        std::fs::create_dir_all(&work_root)?;
        Ok(Self {
            state_file: state::state_path(&work_root),
            provider,
            keyring,
            work_root,
            product: product.into(),
            channel: channel.into(),
            device_id,
            state: AtomicU8::new(UpdateState::Idle.as_u8()),
            shutdown: AtomicU8::new(0),
            cancel: Mutex::new(CancelToken::new()),
            events: Mutex::new(None),
            event_seq: AtomicU64::new(0),
            checked_update_id: Mutex::new(None),
            last_journal_path: Mutex::new(None),
        })
    }

    pub fn from_options(
        options: &UpdateOptions,
        provider: Box<dyn UpdateProvider>,
        keyring: Keyring,
    ) -> Result<Self> {
        let device_id = if options.device_id.is_empty() {
            None
        } else {
            Some(options.device_id.clone())
        };
        Self::new(
            options.product.clone(),
            options.channel.clone(),
            options.work_root.clone(),
            provider,
            keyring,
            device_id,
        )
        .map(|manager| manager.with_state_file(options.state_file.clone()))
    }

    pub fn with_state_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_file = path.into();
        self
    }

    pub fn state(&self) -> UpdateState {
        UpdateState::from_u8(self.state.load(Ordering::SeqCst))
    }

    pub fn current_token(&self) -> CancelToken {
        let mut slot = self
            .cancel
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if slot.is_cancelled() {
            *slot = CancelToken::new();
        }
        slot.clone()
    }

    /// Requests cancellation of the current check/download. A later operation
    /// gets a fresh token, matching the C++ FFI reset behaviour.
    pub fn cancel(&self) {
        self.cancel
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .cancel();
    }

    pub fn last_journal_path(&self) -> Option<PathBuf> {
        self.last_journal_path
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn begin(&self, next: UpdateState, allowed: &[UpdateState], stage: &str) -> Result<()> {
        if self.shutdown.load(Ordering::SeqCst) != 0 || self.state() == UpdateState::Closed {
            return Err(Error::new(
                ErrorCode::Cancelled,
                stage,
                "UpdateManager is closed",
            ));
        }
        let current = self.state();
        if !allowed.contains(&current) {
            return Err(Error::new(
                ErrorCode::InvalidState,
                stage,
                format!(
                    "current state {} does not allow this operation",
                    current.as_str()
                ),
            ));
        }
        self.state.store(next.as_u8(), Ordering::SeqCst);
        Ok(())
    }

    fn finish(&self, next: UpdateState) {
        if self.state() != UpdateState::Closed {
            self.state.store(next.as_u8(), Ordering::SeqCst);
        }
    }

    pub fn shutdown(&self) {
        self.shutdown.store(1, Ordering::SeqCst);
        self.cancel();
        self.state
            .store(UpdateState::Closed.as_u8(), Ordering::SeqCst);
    }

    pub fn product(&self) -> &str {
        &self.product
    }

    /// Registers a progress sink for host UIs and console frontends.
    pub fn set_event_sink(&self, sink: Box<dyn EventSink>) {
        *self
            .events
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(sink);
    }

    fn emit(
        &self,
        state: &str,
        message: impl Into<String>,
        update_id: Option<String>,
        progress: Option<u8>,
    ) {
        let mut slot = self
            .events
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(sink) = slot.as_mut() {
            let seq = self.event_seq.fetch_add(1, Ordering::SeqCst) + 1;
            sink.emit(&UpdateEvent::new(
                seq,
                state,
                message.into(),
                update_id,
                progress,
            ));
        }
    }

    pub fn check(&self, current_version: &str, current_build: u64) -> Result<CheckResult> {
        self.check_with_token(current_version, current_build, &self.current_token())
    }

    pub fn check_with_token(
        &self,
        current_version: &str,
        current_build: u64,
        token: &CancelToken,
    ) -> Result<CheckResult> {
        self.emit(
            "checking",
            format!("{} {}+{}", self.product, current_version, current_build),
            None,
            None,
        );
        match self.check_inner(current_version, current_build, token) {
            Ok(result) => {
                if let Some(checked) = &result.checked {
                    self.emit(
                        "available",
                        format!(
                            "{}+{}",
                            checked.bundle.manifest.version, checked.bundle.manifest.build
                        ),
                        Some(checked.update_id.clone()),
                        None,
                    );
                } else {
                    self.emit(
                        "up_to_date",
                        result.reason.clone().unwrap_or_default(),
                        None,
                        None,
                    );
                }
                Ok(result)
            }
            Err(error) => {
                self.emit("failed", error.to_string(), None, None);
                Err(error)
            }
        }
    }

    fn check_inner(
        &self,
        current_version: &str,
        current_build: u64,
        token: &CancelToken,
    ) -> Result<CheckResult> {
        self.begin(
            UpdateState::Checking,
            &[
                UpdateState::Idle,
                UpdateState::UpToDate,
                UpdateState::Available,
                UpdateState::Failed,
                UpdateState::Cancelled,
            ],
            "check",
        )?;
        *self
            .checked_update_id
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = None;
        let result = self.check_verified(current_version, current_build, token);
        match &result {
            Ok(result) => {
                *self
                    .checked_update_id
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = result
                    .checked
                    .as_ref()
                    .map(|checked| checked.update_id.clone());
                self.finish(if result.available {
                    UpdateState::Available
                } else {
                    UpdateState::UpToDate
                });
            }
            Err(error) => self.finish(if error.code == ErrorCode::Cancelled {
                UpdateState::Cancelled
            } else {
                UpdateState::Failed
            }),
        }
        result
    }

    fn check_verified(
        &self,
        current_version: &str,
        current_build: u64,
        token: &CancelToken,
    ) -> Result<CheckResult> {
        token.check("check")?;
        let bundle = self.provider.fetch_manifest_with_context(token)?;
        bundle.manifest.validate()?;
        // v3 trust model: the envelope's declared key id (absent unless
        // explicitly sealed) pins verification; a bare-key keyring accepts any
        // matching signature, unknown declared ids fail closed.
        let key_id = self.keyring.verify_manifest(
            &bundle.raw,
            &bundle.signature,
            (!bundle.key_id.is_empty()).then_some(bundle.key_id.as_str()),
        )?;

        if bundle.manifest.product != self.product {
            return Ok(CheckResult {
                available: false,
                reason: Some(format!(
                    "manifest product {} does not match {}",
                    bundle.manifest.product, self.product
                )),
                checked: None,
                candidate: None,
            });
        }

        let configured_device_id = match self
            .device_id
            .as_ref()
            .filter(|value| !value.trim().is_empty())
        {
            Some(value) => Some(value.clone()),
            None => std::fs::read_to_string(self.work_root.join("device-id"))
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
        };
        let mut state =
            state::load_or_init_at(&self.state_file, &self.product, configured_device_id)?;
        let fallback_device_id = state
            .products
            .get(&self.product)
            .map(|product| product.device_id.clone())
            .unwrap_or_default();
        let device_id = self.resolve_device_id(&fallback_device_id)?;
        if let Some(product) = state.products.get_mut(&self.product) {
            product.device_id = device_id;
        }
        let highest_seen = state
            .products
            .get(&self.product)
            .map(|product| product.highest_build.max(current_build))
            .unwrap_or(current_build);
        if bundle.manifest.build > current_build && bundle.manifest.build < highest_seen {
            return Err(Error::new(
                ErrorCode::DowngradeRejected,
                "check",
                format!(
                    "candidate build {} is newer than current {current_build} but lower than the highest seen build {highest_seen}",
                    bundle.manifest.build
                ),
            ));
        }
        {
            let product = state
                .products
                .get_mut(&self.product)
                .expect("product state");
            if bundle.manifest.build > product.highest_build {
                product.highest_build = bundle.manifest.build;
                product.highest_version = bundle.manifest.version.clone();
            } else if product.highest_build < current_build {
                product.highest_build = current_build;
                product.highest_version = current_version.to_string();
            }
        }
        state::save_product_at(&self.state_file, &state, Some(&self.product))?;

        let update_id =
            journal::derive_update_id(&bundle.manifest.product, &bundle.raw, &bundle.signature);
        let candidate = CheckedUpdate {
            bundle,
            update_id,
            key_id,
            current_version: current_version.to_string(),
            current_build,
        };
        let manifest = &candidate.bundle.manifest;
        let newer = version::is_newer(
            &manifest.version,
            manifest.build,
            current_version,
            current_build,
        );
        let older = version::is_older(
            &manifest.version,
            manifest.build,
            current_version,
            current_build,
        );
        if !newer {
            return Ok(CheckResult {
                available: false,
                reason: older.then(|| {
                    format!(
                        "online version {} build {} is older than local {current_version} build {current_build}; downgrade is disabled",
                        manifest.version, manifest.build
                    )
                }),
                checked: None,
                candidate: Some(candidate.clone()),
            });
        }
        if !self.channel.is_empty()
            && !manifest.channel.is_empty()
            && manifest.channel != self.channel
        {
            return Ok(CheckResult {
                available: false,
                reason: Some(format!(
                    "manifest channel {} does not match {}",
                    manifest.channel, self.channel
                )),
                checked: None,
                candidate: Some(candidate.clone()),
            });
        }
        let device_id = state
            .products
            .get(&self.product)
            .map(|product| product.device_id.clone())
            .unwrap_or_default();
        if !state::rollout_hit(
            &device_id,
            &manifest.version,
            manifest.build,
            manifest.rollout,
        ) {
            return Ok(CheckResult {
                available: false,
                reason: Some("device is outside the rollout bucket".to_string()),
                checked: None,
                candidate: Some(candidate.clone()),
            });
        }
        if let Some(reason) = minimum_os_mismatch(
            manifest.minimum_os.as_deref(),
            &crate::platform::os_version(),
        ) {
            return Ok(CheckResult {
                available: false,
                reason: Some(reason),
                checked: None,
                candidate: Some(candidate.clone()),
            });
        }
        if !architecture_matches(manifest) {
            return Ok(CheckResult {
                available: false,
                reason: Some(format!(
                    "manifest architectures {:?} do not include {}",
                    manifest.architectures,
                    std::env::consts::ARCH
                )),
                checked: None,
                candidate: Some(candidate.clone()),
            });
        }

        let skipped = state
            .products
            .get(&self.product)
            .map(|product| product.skipped_build)
            .unwrap_or(0);
        if skipped > 0 && manifest.build == skipped {
            return Ok(CheckResult {
                available: false,
                reason: Some(format!("build {skipped} was skipped by the user")),
                checked: None,
                candidate: Some(candidate.clone()),
            });
        }

        Ok(CheckResult {
            available: true,
            reason: None,
            checked: Some(candidate.clone()),
            candidate: Some(candidate),
        })
    }

    fn resolve_device_id(&self, fallback: &str) -> Result<String> {
        if let Some(device_id) = self
            .device_id
            .as_ref()
            .filter(|value| !value.trim().is_empty())
        {
            return Ok(device_id.clone());
        }
        let path = self.work_root.join("device-id");
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let value = raw.trim();
            if !value.is_empty() {
                return Ok(value.to_string());
            }
        }
        let device_id = if fallback.trim().is_empty() {
            state::random_id()
        } else {
            fallback.to_string()
        };
        crate::fsutil::write_atomic(&path, format!("{device_id}\n").as_bytes())?;
        Ok(device_id)
    }

    pub fn skip(&self, build: u64, version: &str) -> Result<()> {
        *self
            .checked_update_id
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = None;
        self.begin(
            UpdateState::UpToDate,
            &[
                UpdateState::Idle,
                UpdateState::UpToDate,
                UpdateState::Available,
                UpdateState::Failed,
                UpdateState::Cancelled,
            ],
            "skip",
        )?;
        if build == 0 {
            self.finish(UpdateState::Failed);
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "skip",
                "skipped build must be positive",
            ));
        }
        let mut state =
            state::load_or_init_at(&self.state_file, &self.product, self.device_id.clone())?;
        let product = state.products.entry(self.product.clone()).or_default();
        product.skipped_build = build;
        product.skipped_version = version.to_string();
        state::save_product_at(&self.state_file, &state, Some(&self.product))?;
        self.finish(UpdateState::UpToDate);
        Ok(())
    }

    pub fn stage(&self, checked: &CheckedUpdate, limits: StageLimits) -> Result<StagedUpdate> {
        self.stage_with_base(checked, None, limits)
    }

    /// Stages the update, trying a binary delta against `base` first. A missing,
    /// mismatching or unsupported delta silently falls back to the full artifact.
    pub fn stage_with_base(
        &self,
        checked: &CheckedUpdate,
        base: Option<&Path>,
        limits: StageLimits,
    ) -> Result<StagedUpdate> {
        self.stage_with_context(
            checked,
            base,
            limits,
            &self.current_token(),
            &noop_progress(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stage_with_context(
        &self,
        checked: &CheckedUpdate,
        base: Option<&Path>,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<StagedUpdate> {
        self.begin(UpdateState::Staging, &[UpdateState::Available], "download")?;
        if let Err(error) = self.require_current_check(checked) {
            self.finish(UpdateState::Failed);
            return Err(error);
        }
        if let Err(error) = token.check("download") {
            self.finish(UpdateState::Cancelled);
            return Err(error);
        }
        self.emit(
            "staging",
            format!(
                "{}+{}",
                checked.bundle.manifest.version, checked.bundle.manifest.build
            ),
            Some(checked.update_id.clone()),
            None,
        );
        match self.stage_impl(checked, base, limits, token, progress) {
            Ok(staged) => {
                if let Err(error) = token.check("verify") {
                    self.finish(UpdateState::Cancelled);
                    self.emit(
                        "failed",
                        error.to_string(),
                        Some(checked.update_id.clone()),
                        None,
                    );
                    return Err(error);
                }
                self.finish(UpdateState::Verifying);
                self.finish(UpdateState::Staged);
                self.emit(
                    "staged",
                    staged.payload.display().to_string(),
                    Some(checked.update_id.clone()),
                    Some(100),
                );
                Ok(staged)
            }
            Err(error) => {
                self.finish(if error.code == ErrorCode::Cancelled {
                    UpdateState::Cancelled
                } else {
                    UpdateState::Failed
                });
                self.emit(
                    "failed",
                    error.to_string(),
                    Some(checked.update_id.clone()),
                    None,
                );
                Err(error)
            }
        }
    }

    fn require_current_check(&self, checked: &CheckedUpdate) -> Result<()> {
        let current = self
            .checked_update_id
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if current.as_deref() != Some(checked.update_id.as_str()) {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "verify",
                "refusing to stage an update that is not from the latest verified check",
            ));
        }
        Ok(())
    }

    fn stage_impl(
        &self,
        checked: &CheckedUpdate,
        base: Option<&Path>,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<StagedUpdate> {
        let staging_root = self.work_root.join(format!("stage-{}", checked.update_id));
        if staging_root.exists() {
            crate::fsutil::remove_any(&staging_root)?;
        }
        std::fs::create_dir_all(&staging_root)?;
        let artifact = &checked.bundle.manifest.artifact;
        let delta = match base {
            Some(base) => self.provider.stage_delta_with_context(
                artifact,
                base,
                &staging_root,
                limits,
                token,
                progress,
            )?,
            None => None,
        };
        let payload = match delta {
            Some(payload) => payload,
            None => {
                if staging_root.exists() {
                    crate::fsutil::remove_any(&staging_root)?;
                }
                std::fs::create_dir_all(&staging_root)?;
                self.provider.stage_artifact_with_context(
                    artifact,
                    &staging_root,
                    limits,
                    token,
                    progress,
                )?
            }
        };
        Ok(StagedUpdate {
            checked: checked.clone(),
            staging_root,
            payload,
        })
    }

    /// Writes the handoff journal without spawning an updater. Used by the
    /// privileged-helper flow, where the helper process applies the journal.
    pub fn prepare_handoff(
        &self,
        staged: &StagedUpdate,
        policy: &ApplyPolicy,
    ) -> Result<(Journal, PathBuf)> {
        policy.validate()?;
        if policy.product != self.product {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "handoff",
                "apply policy product does not match the manager product",
            ));
        }
        let manifest = &staged.checked.bundle.manifest;
        let update_id = staged.checked.update_id.clone();
        policy.validate_staging_root(&staged.staging_root)?;
        let preserved_paths = journal::normalize_preserved(&policy.preserved_paths);
        if manifest.artifact.install_mode == InstallMode::File && !preserved_paths.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "handoff",
                "preserved_paths require tree install mode",
            ));
        }
        policy.authorize_preserved(&preserved_paths)?;
        let mut journal = Journal::new(
            &manifest.product,
            &staged.checked.current_version,
            staged.checked.current_build,
            &manifest.version,
            manifest.build,
            &manifest.artifact.sha256,
            manifest.artifact.size,
            manifest.artifact.install_mode,
            &staged.checked.bundle.raw,
            &staged.checked.bundle.signature,
            &staged.checked.key_id,
            &state::random_id(),
        );
        journal.preserved_paths = preserved_paths;
        if manifest.artifact.install_mode == InstallMode::File {
            let relative = staged
                .payload
                .strip_prefix(&staged.staging_root)
                .map_err(|_| {
                    Error::new(
                        ErrorCode::InvalidState,
                        "handoff",
                        "staged file payload is outside its trusted staging root",
                    )
                })?;
            let relative = relative.to_str().ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidState,
                    "handoff",
                    "staged payload path is not valid UTF-8",
                )
            })?;
            journal.payload_name = relative.replace(std::path::MAIN_SEPARATOR, "/");
        }
        let journal_path = journal::journal_path(&self.work_root, &update_id);
        journal::write(&journal, &journal_path)?;
        *self
            .last_journal_path
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(journal_path.clone());
        Ok((journal, journal_path))
    }

    pub fn handoff(
        &self,
        staged: &StagedUpdate,
        updater_exe: &Path,
        policy: &ApplyPolicy,
    ) -> Result<HandoffReceipt> {
        self.begin(UpdateState::HandingOff, &[UpdateState::Staged], "apply")?;
        if let Err(error) = self.require_current_check(&staged.checked) {
            self.finish(UpdateState::Failed);
            return Err(error);
        }
        let (_journal, journal_path) = match self.prepare_handoff(staged, policy) {
            Ok(value) => value,
            Err(error) => {
                self.finish(UpdateState::Failed);
                return Err(error);
            }
        };
        let update_id = staged.checked.update_id.clone();
        let updater_stderr_log = self.work_root.join(format!("updater-{update_id}.log"));
        self.emit(
            "handing_off",
            updater_exe.display().to_string(),
            Some(update_id.clone()),
            None,
        );

        let mut args = vec![
            "apply".to_string(),
            "--journal".to_string(),
            journal_path.to_string_lossy().into_owned(),
            "--product".to_string(),
            policy.product.clone(),
            "--install-root".to_string(),
            policy.install_root.to_string_lossy().into_owned(),
            "--work-root".to_string(),
            policy.work_root.to_string_lossy().into_owned(),
            "--relaunch-exe".to_string(),
            policy.relaunch_exe.clone(),
            "--health-timeout-ms".to_string(),
            policy.health_timeout.as_millis().to_string(),
            "--health-grace-ms".to_string(),
            policy.health_grace.as_millis().to_string(),
            "--keep-backups".to_string(),
            policy.keep_backups.to_string(),
            "--max-payload-bytes".to_string(),
            policy.max_payload_bytes.to_string(),
            "--max-payload-files".to_string(),
            policy.max_payload_files.to_string(),
        ];
        for key in &policy.manifest_public_keys {
            args.push("--public-key".to_string());
            args.push(key.clone());
        }
        if policy.require_platform_signature {
            args.push("--require-platform-signature".to_string());
        }
        if policy.require_notarization {
            args.push("--require-notarization".to_string());
        }
        if policy.require_signing_identity {
            args.push("--require-signing-identity".to_string());
        }
        if policy.allow_untrusted_platform_signature {
            args.push("--allow-untrusted-platform-signature".to_string());
        }
        if !policy.notarized_cdhashes.as_os_str().is_empty() {
            args.push("--notarized-cdhashes".to_string());
            args.push(policy.notarized_cdhashes.to_string_lossy().into_owned());
        }
        for arg in &policy.relaunch_args {
            args.push("--relaunch-arg".to_string());
            args.push(arg.clone());
        }
        for relative in &policy.preserved_paths {
            args.push("--preserve".to_string());
            args.push(relative.clone());
        }

        let result = process::spawn_detached(
            updater_exe,
            &args,
            &SpawnOptions {
                working_dir: None,
                environment: Vec::new(),
                inherit_stdio: false,
                stderr_log: Some(updater_stderr_log.clone()),
            },
        );
        match result {
            Ok(child) => {
                self.finish(UpdateState::Exited);
                Ok(HandoffReceipt {
                    journal_path,
                    updater_pid: child.id(),
                    update_id,
                    updater_stderr_log,
                    updater: child,
                })
            }
            Err(error) => {
                self.finish(UpdateState::Failed);
                self.emit("failed", error.to_string(), Some(update_id), None);
                Err(error)
            }
        }
    }
}

fn architecture_matches(manifest: &Manifest) -> bool {
    if manifest.architectures.is_empty() {
        return true;
    }
    let current = normalize_architecture(std::env::consts::ARCH);
    manifest
        .architectures
        .iter()
        .any(|value| normalize_architecture(value) == current)
}

fn normalize_architecture(value: &str) -> String {
    let value = value.trim().to_ascii_lowercase();
    match value.as_str() {
        "amd64" | "x64" | "x86-64" | "x86_64" => "x86_64".to_string(),
        "aarch64" | "arm64" | "arm64e" => "arm64".to_string(),
        _ => value,
    }
}

fn minimum_os_mismatch(minimum: Option<&str>, current: &str) -> Option<String> {
    let minimum = minimum.map(str::trim).filter(|value| !value.is_empty())?;
    if crate::platform::version_at_least(current, minimum) {
        return None;
    }
    Some(format!(
        "manifest requires OS {minimum} or newer, current is {}",
        if current.is_empty() {
            "unknown"
        } else {
            current
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::file::FileProvider;
    use crate::signature::KeyPair;
    use serde_json::json;

    #[test]
    fn minimum_os_gate_compares_numeric_versions() {
        assert!(minimum_os_mismatch(Some("999.0"), "10.0.22631").is_some());
        assert!(minimum_os_mismatch(Some("10.0"), "10.0.22631").is_none());
        assert!(minimum_os_mismatch(Some("1.0"), "").is_some());
        assert!(minimum_os_mismatch(None, "10.0").is_none());
    }

    #[test]
    fn architecture_aliases_match_cpp_normalization() {
        for value in ["x86_64", "x64", "amd64", "x86-64", " X86_64 "] {
            assert_eq!(normalize_architecture(value), "x86_64");
        }
        for value in ["arm64", "aarch64", "arm64e", " ARM64 "] {
            assert_eq!(normalize_architecture(value), "arm64");
        }
        assert_eq!(normalize_architecture("i686"), "i686");
        assert_ne!(
            normalize_architecture("i686"),
            normalize_architecture("x86_64")
        );
    }

    struct ManagerFixture {
        root: tempfile::TempDir,
        keys: KeyPair,
    }

    impl ManagerFixture {
        fn new(channel: &str) -> Self {
            let root = tempfile::tempdir().unwrap();
            let keys = KeyPair::generate();
            std::fs::create_dir_all(root.path().join("feed")).unwrap();
            std::fs::write(root.path().join("feed/payload"), b"payload").unwrap();
            let manager = UpdateManager::new(
                "demo",
                channel,
                root.path().join("work"),
                Box::new(FileProvider::new(root.path().join("feed")).unwrap()),
                Keyring::from_specs(&[keys.public_key_base64()]).unwrap(),
                None,
            )
            .unwrap();
            manager.shutdown();
            Self { root, keys }
        }

        fn manager(&self, channel: &str) -> UpdateManager {
            UpdateManager::new(
                "demo",
                channel,
                self.root.path().join("work"),
                Box::new(FileProvider::new(self.root.path().join("feed")).unwrap()),
                Keyring::from_specs(&[self.keys.public_key_base64()]).unwrap(),
                None,
            )
            .unwrap()
        }

        fn publish(&self, build: u64, rollout: u16, channel: &str) {
            let payload = serde_json::to_vec(&json!({
                "schema": 1,
                "product": "demo",
                "version": format!("1.0.{build}"),
                "build": build,
                "channel": channel,
                "rollout": rollout,
                "artifact": {
                    "url": "payload",
                    "size": 7,
                    "sha256": crate::hash::sha256_bytes(b"payload"),
                    "install_mode": "file"
                }
            }))
            .unwrap();
            let signature = self.keys.sign_bytes(&payload);
            let envelope = crate::envelope::serialize_envelope(&payload, &signature, None).unwrap();
            std::fs::write(self.root.path().join("feed/manifest.json"), envelope).unwrap();
        }
    }

    #[test]
    fn downgrade_replay_rule_matches_cpp_and_current_build_baseline() {
        let fixture = ManagerFixture::new("stable");
        fixture.publish(5, 100, "stable");
        let manager = fixture.manager("stable");
        assert!(manager.check("1.0.2", 1).unwrap().available);

        fixture.publish(3, 100, "stable");
        let error = manager.check("1.0.2", 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::DowngradeRejected);

        fixture.publish(1, 100, "stable");
        let result = manager.check("1.0.2", 1).unwrap();
        assert!(!result.available);
        assert!(result.reason.unwrap().contains("older"));
    }

    #[test]
    fn skip_only_hides_the_exact_build_and_preserves_downgrade_state() {
        let fixture = ManagerFixture::new("stable");
        fixture.publish(5, 100, "stable");
        let manager = fixture.manager("stable");
        manager.check("1.0.0", 1).unwrap();
        manager.skip(5, "1.0.5").unwrap();
        let result = manager.check("1.0.0", 1).unwrap();
        assert!(!result.available);
        assert_eq!(manager.state(), UpdateState::UpToDate);

        fixture.publish(6, 100, "stable");
        assert!(manager.check("1.0.0", 1).unwrap().available);
        let state: state::UpdateState = serde_json::from_slice(
            &std::fs::read(fixture.root.path().join("work/update-state.json")).unwrap(),
        )
        .unwrap();
        let product = &state.products["demo"];
        assert_eq!(product.highest_build, 6);
        assert_eq!(product.skipped_build, 5);
    }

    #[test]
    fn empty_local_channel_accepts_manifest_channel_and_rollout_miss_persists_device() {
        let fixture = ManagerFixture::new("");
        fixture.publish(5, 0, "stable");
        let manager = fixture.manager("");
        let result = manager.check("1.0.0", 1).unwrap();
        assert!(!result.available);
        assert!(result.reason.unwrap().contains("rollout"));
        let device_path = fixture.root.path().join("work/device-id");
        let device_id = std::fs::read_to_string(&device_path).unwrap();
        assert_eq!(device_id.trim().len(), 32);
        let state: state::UpdateState = serde_json::from_slice(
            &std::fs::read(fixture.root.path().join("work/update-state.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(state.products["demo"].highest_build, 5);
        assert_eq!(state.products["demo"].device_id, device_id.trim());
    }

    #[test]
    fn shutdown_rejects_new_work_and_is_idempotent() {
        let fixture = ManagerFixture::new("stable");
        let manager = fixture.manager("stable");
        manager.shutdown();
        manager.shutdown();
        assert_eq!(manager.state(), UpdateState::Closed);
        let error = manager.check("1.0.0", 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::Cancelled);
    }

    #[test]
    fn existing_device_id_file_is_not_replaced_by_state_initialization() {
        let fixture = ManagerFixture::new("stable");
        fixture.publish(5, 0, "stable");
        let work = fixture.root.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join("device-id"), "persisted-device\n").unwrap();
        let manager = fixture.manager("stable");
        manager.check("1.0.0", 1).unwrap();
        assert_eq!(
            std::fs::read_to_string(work.join("device-id")).unwrap(),
            "persisted-device\n"
        );
        let state: state::UpdateState =
            serde_json::from_slice(&std::fs::read(work.join("update-state.json")).unwrap())
                .unwrap();
        assert_eq!(state.products["demo"].device_id, "persisted-device");
    }

    #[test]
    fn empty_state_path_cannot_disable_downgrade_protection() {
        let fixture = ManagerFixture::new("stable");
        fixture.publish(5, 100, "stable");
        let manager = fixture.manager("stable").with_state_file(PathBuf::new());
        let error = manager.check("1.0.0", 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert_eq!(manager.state(), UpdateState::Failed);
    }

    #[test]
    fn options_defaults_match_cpp_and_manifest_key_binding_detection() {
        let options = UpdateOptions::default();
        assert_eq!(options.health_timeout, std::time::Duration::from_secs(30));
        assert_eq!(options.keep_backups, 1);
        assert_eq!(options.max_payload_bytes, 8 * 1024 * 1024 * 1024);
        assert_eq!(options.max_payload_files, 100_000);
        assert!(!options.has_manifest_keys());
        let options = UpdateOptions {
            manifest_public_keys: vec![" ".to_string(), "key".to_string()],
            ..options
        };
        assert!(options.has_manifest_keys());
    }
}
