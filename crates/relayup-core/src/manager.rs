use crate::error::{Error, ErrorCode, Result};
use crate::events::{EventSink, UpdateEvent};
use crate::journal::{self, Journal};
use crate::manifest::{InstallMode, Manifest};
use crate::policy::ApplyPolicy;
use crate::process::{self, SpawnOptions};
use crate::provider::{ManifestBundle, StageLimits, UpdateProvider};
use crate::signature::Keyring;
use crate::state;
use crate::version;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

pub struct UpdateManager {
    provider: Box<dyn UpdateProvider>,
    keyring: Keyring,
    work_root: PathBuf,
    product: String,
    channel: String,
    device_id: Option<String>,
    events: RefCell<Option<Box<dyn EventSink>>>,
    event_seq: Cell<u64>,
}

#[derive(Debug, Clone)]
pub struct CheckedUpdate {
    pub bundle: ManifestBundle,
    pub update_id: String,
    pub key_id: String,
    pub current_version: String,
    pub current_build: u64,
}

#[derive(Debug)]
pub struct CheckResult {
    pub available: bool,
    pub reason: Option<String>,
    pub checked: Option<CheckedUpdate>,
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
            provider,
            keyring,
            work_root,
            product: product.into(),
            channel: channel.into(),
            device_id,
            events: RefCell::new(None),
            event_seq: Cell::new(0),
        })
    }

    pub fn product(&self) -> &str {
        &self.product
    }

    /// Registers a progress sink for host UIs and console frontends.
    pub fn set_event_sink(&self, sink: Box<dyn EventSink>) {
        *self.events.borrow_mut() = Some(sink);
    }

    fn emit(
        &self,
        state: &str,
        message: impl Into<String>,
        update_id: Option<String>,
        progress: Option<u8>,
    ) {
        let mut slot = self.events.borrow_mut();
        if let Some(sink) = slot.as_mut() {
            let seq = self.event_seq.get() + 1;
            self.event_seq.set(seq);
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
        self.emit(
            "checking",
            format!("{} {}+{}", self.product, current_version, current_build),
            None,
            None,
        );
        match self.check_inner(current_version, current_build) {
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

    fn check_inner(&self, current_version: &str, current_build: u64) -> Result<CheckResult> {
        let bundle = self.provider.fetch_manifest()?;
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
            });
        }

        let mut state =
            state::load_or_init(&self.work_root, &self.product, self.device_id.clone())?;
        let highest_build = state
            .products
            .get(&self.product)
            .map(|product| product.highest_build)
            .unwrap_or(0);
        if bundle.manifest.build < highest_build {
            return Err(Error::new(
                ErrorCode::DowngradeRejected,
                "check",
                format!(
                    "candidate build {} is lower than the highest seen build {}",
                    bundle.manifest.build, highest_build
                ),
            ));
        }
        if !version::is_newer(
            &bundle.manifest.version,
            bundle.manifest.build,
            current_version,
            current_build,
        ) {
            return Ok(CheckResult {
                available: false,
                reason: Some("already up to date".to_string()),
                checked: None,
            });
        }
        if !bundle.manifest.channel.is_empty() && bundle.manifest.channel != self.channel {
            return Ok(CheckResult {
                available: false,
                reason: Some(format!(
                    "manifest channel {} does not match {}",
                    bundle.manifest.channel, self.channel
                )),
                checked: None,
            });
        }
        let device_id = state
            .products
            .get(&self.product)
            .map(|product| product.device_id.clone())
            .unwrap_or_default();
        if !state::rollout_hit(
            &device_id,
            &bundle.manifest.version,
            bundle.manifest.build,
            bundle.manifest.rollout,
        ) {
            return Ok(CheckResult {
                available: false,
                reason: Some("device is outside the rollout bucket".to_string()),
                checked: None,
            });
        }
        if let Some(reason) = minimum_os_mismatch(
            bundle.manifest.minimum_os.as_deref(),
            &crate::platform::os_version(),
        ) {
            return Ok(CheckResult {
                available: false,
                reason: Some(reason),
                checked: None,
            });
        }
        if !architecture_matches(&bundle.manifest) {
            return Ok(CheckResult {
                available: false,
                reason: Some(format!(
                    "manifest architectures {:?} do not include {}",
                    bundle.manifest.architectures,
                    std::env::consts::ARCH
                )),
                checked: None,
            });
        }

        let update_id =
            journal::derive_update_id(&bundle.manifest.product, &bundle.raw, &bundle.signature);
        if let Some(product) = state.products.get_mut(&self.product) {
            product.highest_build = product.highest_build.max(bundle.manifest.build);
        }
        state::save(&self.work_root, &state)?;

        Ok(CheckResult {
            available: true,
            reason: None,
            checked: Some(CheckedUpdate {
                bundle,
                update_id,
                key_id,
                current_version: current_version.to_string(),
                current_build,
            }),
        })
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
        self.emit(
            "staging",
            format!(
                "{}+{}",
                checked.bundle.manifest.version, checked.bundle.manifest.build
            ),
            Some(checked.update_id.clone()),
            None,
        );
        match self.stage_impl(checked, base, limits) {
            Ok(staged) => {
                self.emit(
                    "staged",
                    staged.payload.display().to_string(),
                    Some(checked.update_id.clone()),
                    Some(100),
                );
                Ok(staged)
            }
            Err(error) => {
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

    fn stage_impl(
        &self,
        checked: &CheckedUpdate,
        base: Option<&Path>,
        limits: StageLimits,
    ) -> Result<StagedUpdate> {
        let staging_root = self.work_root.join(format!("stage-{}", checked.update_id));
        if staging_root.exists() {
            crate::fsutil::remove_any(&staging_root)?;
        }
        std::fs::create_dir_all(&staging_root)?;
        let artifact = &checked.bundle.manifest.artifact;
        let delta = match base {
            Some(base) => self
                .provider
                .stage_delta(artifact, base, &staging_root, limits)?,
            None => None,
        };
        let payload = match delta {
            Some(payload) => payload,
            None => {
                if staging_root.exists() {
                    crate::fsutil::remove_any(&staging_root)?;
                }
                std::fs::create_dir_all(&staging_root)?;
                self.provider
                    .stage_artifact(artifact, &staging_root, limits)?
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
        let journal_path = journal::journal_path(&self.work_root, &update_id);
        journal::write(&journal, &journal_path)?;
        Ok((journal, journal_path))
    }

    pub fn handoff(
        &self,
        staged: &StagedUpdate,
        updater_exe: &Path,
        policy: &ApplyPolicy,
    ) -> Result<HandoffReceipt> {
        let (_journal, journal_path) = self.prepare_handoff(staged, policy)?;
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
            Ok(child) => Ok(HandoffReceipt {
                journal_path,
                updater_pid: child.id(),
                update_id,
                updater_stderr_log,
                updater: child,
            }),
            Err(error) => {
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
    let current = std::env::consts::ARCH;
    manifest.architectures.iter().any(|value| {
        let normalized = match value.as_str() {
            "arm64" => "aarch64",
            "x64" | "amd64" => "x86_64",
            other => other,
        };
        normalized == current
    })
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

    #[test]
    fn minimum_os_gate_compares_numeric_versions() {
        assert!(minimum_os_mismatch(Some("999.0"), "10.0.22631").is_some());
        assert!(minimum_os_mismatch(Some("10.0"), "10.0.22631").is_none());
        assert!(minimum_os_mismatch(Some("1.0"), "").is_some());
        assert!(minimum_os_mismatch(None, "10.0").is_none());
    }
}
