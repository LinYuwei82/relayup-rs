use clap::Args;
use relayup_core::error::{Error, ErrorCode, Result};
use relayup_core::journal::{self, Journal, JournalState};
use relayup_core::manifest::Manifest;
use relayup_core::policy::ApplyPolicy;
use relayup_core::provider::file::FileProvider;
use relayup_core::provider::http::HttpProvider;
use relayup_core::provider::{StageLimits, UpdateProvider};
use relayup_core::signature::Keyring;
use relayup_core::UpdateManager;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Args, Clone, Debug)]
pub struct TrustArgs {
    #[arg(long)]
    pub product: String,
    #[arg(long)]
    pub work_root: PathBuf,
    #[arg(long = "public-key", required = true)]
    pub public_keys: Vec<String>,
}

#[derive(Args, Clone, Debug)]
pub struct PolicyArgs {
    #[arg(long)]
    pub product: String,
    #[arg(long)]
    pub install_root: PathBuf,
    #[arg(long, alias = "work")]
    pub work_root: PathBuf,
    #[arg(long)]
    pub relaunch_exe: String,
    #[arg(long = "relaunch-arg", allow_hyphen_values = true)]
    pub relaunch_args: Vec<String>,
    /// Install-root-relative path to carry across a tree update; repeatable.
    #[arg(long = "preserve", value_name = "RELATIVE_PATH")]
    pub preserved_paths: Vec<String>,
    #[arg(long = "public-key")]
    pub public_keys: Vec<String>,
    #[arg(long, default_value_t = 30_000)]
    pub health_timeout_ms: u64,
    #[arg(long, default_value_t = 5_000)]
    pub health_grace_ms: u64,
    /// Number of old trees to retain; -1 retains every backup.
    #[arg(long, allow_hyphen_values = true, default_value_t = 1)]
    pub keep_backups: i32,
    #[arg(long, default_value = "8589934592")]
    pub max_payload_bytes: u64,
    #[arg(long, default_value_t = 100_000)]
    pub max_payload_files: u64,
    #[arg(long)]
    pub require_platform_signature: bool,
    #[arg(long)]
    pub require_notarization: bool,
    #[arg(long, value_name = "PATH")]
    pub notarized_cdhashes: Option<PathBuf>,
    #[arg(long)]
    pub require_signing_identity: bool,
    #[arg(long)]
    pub allow_untrusted_platform_signature: bool,
}

impl PolicyArgs {
    pub fn to_policy(&self) -> Result<ApplyPolicy> {
        let policy = ApplyPolicy {
            product: self.product.clone(),
            install_root: self.install_root.clone(),
            work_root: self.work_root.clone(),
            relaunch_exe: self.relaunch_exe.clone(),
            relaunch_args: self.relaunch_args.clone(),
            preserved_paths: self.preserved_paths.clone(),
            manifest_public_keys: self.public_keys.clone(),
            health_timeout: Duration::from_millis(self.health_timeout_ms),
            health_grace: Duration::from_millis(self.health_grace_ms),
            keep_backups: if self.keep_backups < 0 {
                u32::MAX
            } else {
                self.keep_backups as u32
            },
            max_payload_bytes: self.max_payload_bytes,
            max_payload_files: self.max_payload_files,
            require_platform_signature: self.require_platform_signature,
            require_notarization: self.require_notarization,
            notarized_cdhashes: self.notarized_cdhashes.clone().unwrap_or_default(),
            require_signing_identity: self.require_signing_identity,
            allow_untrusted_platform_signature: self.allow_untrusted_platform_signature,
            relaunch_in_active_session: false,
            #[cfg(windows)]
            relaunch_token: std::ptr::null_mut(),
        };
        policy.validate()?;
        Ok(policy)
    }
}

#[derive(Args, Clone, Debug)]
pub struct EventArgs {
    /// Progress output: none, console or jsonl.
    #[arg(long, default_value = "none")]
    pub events: String,
    /// Optional event output file (defaults to stderr).
    #[arg(long)]
    pub events_file: Option<PathBuf>,
}

pub fn attach_events(manager: &UpdateManager, args: &EventArgs) -> Result<()> {
    use relayup_core::events::{ConsoleSink, JsonLineSink};
    use std::io::Write;

    if args.events == "none" {
        return Ok(());
    }
    let writer: Box<dyn Write + Send> = match &args.events_file {
        Some(path) => Box::new(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?,
        ),
        None => Box::new(std::io::stderr()),
    };
    match args.events.as_str() {
        "console" => manager.set_event_sink(Box::new(ConsoleSink::new(writer))),
        "jsonl" => manager.set_event_sink(Box::new(JsonLineSink::new(writer))),
        other => {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "events",
                format!("unknown event format: {other}"),
            ))
        }
    }
    Ok(())
}

#[derive(Args, Clone, Debug)]
pub struct FeedArgs {
    #[arg(long)]
    pub feed: PathBuf,
    #[arg(long)]
    pub current_version: String,
    #[arg(long)]
    pub current_build: u64,
    #[arg(long, default_value = "stable")]
    pub channel: String,
    #[arg(long)]
    pub device_id: Option<String>,
}

pub fn build_manager(trust: &TrustArgs, feed: &FeedArgs) -> Result<UpdateManager> {
    let feed_text = feed.feed.to_string_lossy();
    let provider: Box<dyn UpdateProvider> =
        if feed_text.starts_with("http://") || feed_text.starts_with("https://") {
            Box::new(HttpProvider::new(feed_text.into_owned())?)
        } else {
            Box::new(FileProvider::new(&feed.feed)?)
        };
    let keyring = Keyring::from_specs(&trust.public_keys)?;
    UpdateManager::new(
        &trust.product,
        &feed.channel,
        &trust.work_root,
        provider,
        keyring,
        feed.device_id.clone(),
    )
}

pub fn stage_limits(policy: &ApplyPolicy) -> StageLimits {
    StageLimits {
        max_bytes: policy.max_payload_bytes,
        max_files: policy.max_payload_files,
    }
}

pub fn manifest_json(manifest: &Manifest, update_id: &str, key_id: &str) -> serde_json::Value {
    serde_json::json!({
        "available": true,
        "product": manifest.product,
        "version": manifest.version,
        "build": manifest.build,
        "channel": manifest.channel,
        "rollout": manifest.rollout,
        "mandatory": manifest.mandatory,
        "release_notes": manifest.release_notes,
        "release_notes_url": manifest.release_notes_url,
        "update_id": update_id,
        "key_id": key_id,
        "artifact_sha256": manifest.artifact.sha256,
        "install_mode": manifest.artifact.install_mode,
    })
}

pub fn wait_for_terminal_journal(
    path: &Path,
    timeout: Duration,
    mut updater: Option<&mut std::process::Child>,
    stderr_log: Option<&Path>,
) -> Result<Journal> {
    let deadline = Instant::now() + timeout;
    let mut last_state = JournalState::Prepared;
    loop {
        match journal::read(path) {
            Ok(journal) => {
                last_state = journal.state;
                if journal.state.is_terminal() && updater.is_none() {
                    if journal.state == JournalState::RolledBack
                        && journal.updater_failure.is_some()
                    {
                        return Err(failed_journal(path, journal, stderr_log, None));
                    }
                    return Ok(journal);
                }
            }
            Err(error) if error.code == ErrorCode::NotFound => {}
            Err(error) => return Err(error),
        }
        if let Some(child) = updater.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    // Give the updater's last journal write a moment to land
                    // before declaring the handoff dead.
                    std::thread::sleep(Duration::from_millis(200));
                    if let Ok(journal) = journal::read(path) {
                        last_state = journal.state;
                        if status.success() && journal.state.is_terminal() {
                            return Ok(journal);
                        }
                        if status.success() && journal.state == JournalState::RollbackPending {
                            return Err(failed_handoff(
                                path,
                                stderr_log,
                                last_state,
                                status.code(),
                            ));
                        }
                        if journal.state == JournalState::RolledBack {
                            return Err(failed_journal(path, journal, stderr_log, status.code()));
                        }
                    }
                    return Err(failed_handoff(path, stderr_log, last_state, status.code()));
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        "wait",
                        format!("cannot query updater status: {error}"),
                    ))
                }
            }
        }
        if Instant::now() >= deadline {
            let code = updater
                .as_mut()
                .and_then(|child| child.try_wait().ok().flatten())
                .and_then(|status| status.code());
            return Err(failed_handoff(path, stderr_log, last_state, code));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn failed_journal(
    path: &Path,
    journal: Journal,
    stderr_log: Option<&Path>,
    exit_code: Option<i32>,
) -> Error {
    let failure = journal
        .updater_failure
        .unwrap_or_else(|| journal::UpdaterFailure {
            exit_code,
            stderr_tail: stderr_log
                .map(|log| journal::read_tail(log, journal::STDERR_TAIL_BYTES))
                .unwrap_or_default(),
            log_path: stderr_log
                .map(|log| log.display().to_string())
                .unwrap_or_default(),
        });
    if let Err(error) = journal::record_updater_failure(path, &failure) {
        eprintln!("relayup: failed to record updater failure: {error}");
    }
    Error::new(
        ErrorCode::Internal,
        "wait",
        format!(
            "update rolled back (last: {}); {}",
            journal.state.as_str(),
            failure.summary()
        ),
    )
}

/// Records the bounded stderr tail and exit code in the journal, then builds
/// the `--wait` error. Both carry the same information so a timeout is never
/// just "nothing happened".
fn failed_handoff(
    path: &Path,
    stderr_log: Option<&Path>,
    last_state: JournalState,
    exit_code: Option<i32>,
) -> Error {
    let failure = journal::UpdaterFailure {
        exit_code,
        stderr_tail: stderr_log
            .map(|log| journal::read_tail(log, journal::STDERR_TAIL_BYTES))
            .unwrap_or_default(),
        log_path: stderr_log
            .map(|log| log.display().to_string())
            .unwrap_or_default(),
    };
    if let Err(error) = journal::record_updater_failure(path, &failure) {
        eprintln!("relayup: failed to record updater failure: {error}");
    }
    Error::new(
        ErrorCode::Timeout,
        "wait",
        format!(
            "journal did not reach a terminal state (last: {}); {}",
            last_state.as_str(),
            failure.summary()
        ),
    )
}
