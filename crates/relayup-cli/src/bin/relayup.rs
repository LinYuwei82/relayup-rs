use clap::{Parser, Subcommand};
use relayup_cli::common::{
    attach_events, build_manager, manifest_json, stage_limits, wait_for_terminal_journal,
    EventArgs, FeedArgs, PolicyArgs, TrustArgs,
};
use relayup_core::error::{Error, ErrorCode, Result};
use relayup_core::journal::{self, Journal};
use relayup_core::lock::InstanceLock;
use relayup_core::manifest::InstallMode;
use relayup_core::scheduler::AutoCheckScheduler;
use relayup_core::signature::{KeyPair, Keyring};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "relayup", version, about = "relayup-rs update framework CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an Ed25519 release key pair.
    Keygen {
        /// Base path; writes <out>.secret and <out>.public.
        #[arg(long)]
        out: PathBuf,
        /// Optional key id; defaults to the public key fingerprint.
        #[arg(long)]
        id: Option<String>,
    },
    /// Sign the exact bytes of a file with a release secret key (detached
    /// raw-byte signing; feeds use `seal` instead).
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        input: PathBuf,
        /// Defaults to the input path with a .sig extension.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Seal a manifest payload file into a v3 unified envelope.
    Seal {
        #[arg(long)]
        key: PathBuf,
        /// Manifest payload file whose exact bytes become the envelope payload.
        #[arg(long)]
        input: PathBuf,
        /// Optional declared key id; omitted from the envelope when not given.
        #[arg(long)]
        key_id: Option<String>,
        /// Output envelope path; defaults to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify a detached raw-byte signature over a message file.
    Verify {
        #[arg(long = "public-key", required = true)]
        public_keys: Vec<String>,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
    /// Check a local file feed for an available update.
    Check {
        #[command(flatten)]
        trust: TrustArgs,
        #[command(flatten)]
        feed: FeedArgs,
        /// Repeat the check every N seconds (0 = check once).
        #[arg(long, default_value_t = 0)]
        repeat_seconds: u64,
        /// Add random 0..=N seconds of jitter between repeated checks.
        #[arg(long, default_value_t = 0)]
        jitter_seconds: u64,
        #[command(flatten)]
        events: EventArgs,
    },
    /// Check, stage, write the handoff journal and start the updater.
    Update {
        #[command(flatten)]
        policy: PolicyArgs,
        #[command(flatten)]
        feed: FeedArgs,
        /// Updater executable; defaults to a sibling relayup-updater.
        #[arg(long)]
        updater: Option<PathBuf>,
        /// Wait for the updater to reach committed/rolled_back.
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 60_000)]
        wait_timeout_ms: u64,
        /// Send the apply request to a running relayup-helper instead of
        /// spawning relayup-updater directly.
        #[arg(long)]
        helper_socket: Option<PathBuf>,
        #[command(flatten)]
        events: EventArgs,
    },
    /// Resume a transaction from a handoff journal.
    Recover {
        #[arg(long)]
        journal: PathBuf,
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// Print a journal as JSON.
    Status {
        #[arg(long)]
        journal: PathBuf,
    },
    /// Verify the platform code signature of an executable or app bundle.
    PlatformVerify {
        #[arg(long)]
        path: PathBuf,
    },
    /// Create or apply a native RLDP2 binary delta.
    Delta {
        #[command(subcommand)]
        action: DeltaCommand,
    },
}

#[derive(Subcommand)]
enum DeltaCommand {
    /// Create a patch from an old file to a new file.
    Make {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Apply a patch to a base file.
    Apply {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        patch: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 8589934592)]
        max_output: u64,
    },
}

fn main() {
    if let Err(error) = run() {
        let text = serde_json::to_string(&error).unwrap_or_else(|_| error.to_string());
        eprintln!("{text}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen { out, id } => keygen(&out, id.as_deref()),
        Command::Sign { key, input, output } => sign(&key, &input, output.as_deref()),
        Command::Seal {
            key,
            input,
            key_id,
            output,
        } => seal(&key, &input, key_id.as_deref(), output.as_deref()),
        Command::Verify {
            public_keys,
            input,
            signature,
        } => verify(&public_keys, &input, &signature),
        Command::Check {
            trust,
            feed,
            repeat_seconds,
            jitter_seconds,
            events,
        } => check(&trust, &feed, repeat_seconds, jitter_seconds, &events),
        Command::Update {
            policy,
            feed,
            updater,
            wait,
            wait_timeout_ms,
            helper_socket,
            events,
        } => update(
            &policy,
            &feed,
            updater.as_deref(),
            wait,
            wait_timeout_ms,
            helper_socket.as_deref(),
            &events,
        ),
        Command::Recover { journal, policy } => recover(&journal, &policy),
        Command::Status { journal } => status(&journal),
        Command::PlatformVerify { path } => {
            let report = relayup_core::platform::verify(&path)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Command::Delta { action } => delta(action),
    }
}

fn keygen(out: &Path, id: Option<&str>) -> Result<()> {
    let pair = KeyPair::generate();
    let key_id = id
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| pair.key_id());
    let public = pair.public_key_base64();
    let secret = pair.secret_key_base64();

    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent)?;
    }
    let secret_path = out.with_extension("secret");
    let public_path = out.with_extension("public");
    fs::write(&secret_path, format!("{secret}\n"))?;
    fs::write(&public_path, format!("{public}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))?;
    }

    println!("key_id={key_id}");
    println!("public_key={public}");
    println!("public_key_spec={key_id}={public}");
    println!("secret_file={}", secret_path.display());
    println!("public_file={}", public_path.display());
    Ok(())
}

fn sign(key: &Path, input: &Path, output: Option<&Path>) -> Result<()> {
    let secret = fs::read_to_string(key)?;
    let pair = KeyPair::from_secret_base64(&secret)?;
    let message = fs::read(input)?;
    let signature = pair.sign_bytes(&message);
    let output = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| input.with_extension("sig"));
    fs::write(&output, format!("{signature}\n"))?;
    println!("signature_file={}", output.display());
    println!("key_id={}", pair.key_id());
    Ok(())
}

fn verify(public_keys: &[String], input: &Path, signature: &Path) -> Result<()> {
    let message = fs::read(input)?;
    let signature = fs::read_to_string(signature)?;
    let keyring = Keyring::from_specs(public_keys)?;
    // Detached raw-byte verification: the declared key id only ever comes
    // from an envelope, so this path verifies against any trusted key.
    let used = keyring.verify_manifest(&message, &signature, None)?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "key_id": used,
        })
    );
    Ok(())
}

/// Mirrors the C++ `relayup sign seal`: sign the payload file's exact bytes
/// and emit the v3 unified envelope. The key_id field is included only when
/// explicitly requested; an unsealed envelope omits it so every trusted public
/// key that matches the signature is accepted.
fn seal(key: &Path, input: &Path, key_id: Option<&str>, output: Option<&Path>) -> Result<()> {
    let pair = KeyPair::from_secret_base64(&fs::read_to_string(key)?)?;
    let payload = fs::read(input)?;
    let signature = pair.sign_bytes(&payload);
    let envelope = relayup_core::envelope::serialize_envelope(&payload, &signature, key_id)?;
    match output {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(path, format!("{envelope}\n"))?;
            println!("envelope_file={}", path.display());
        }
        None => println!("{envelope}"),
    }
    println!("key_id={}", pair.key_id());
    Ok(())
}

fn check(
    trust: &TrustArgs,
    feed: &FeedArgs,
    repeat_seconds: u64,
    jitter_seconds: u64,
    events: &EventArgs,
) -> Result<()> {
    if repeat_seconds == 0 {
        return check_once(trust, feed, events);
    }
    let mut scheduler = AutoCheckScheduler::new(
        Duration::from_secs(repeat_seconds),
        Duration::from_secs(jitter_seconds),
        true,
    );
    loop {
        if scheduler.poll(Instant::now()).is_some() {
            if let Err(error) = check_once(trust, feed, events) {
                eprintln!(
                    "{}",
                    serde_json::to_string(&error).unwrap_or_else(|_| error.to_string())
                );
            }
            scheduler.mark_done(Instant::now());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn check_once(trust: &TrustArgs, feed: &FeedArgs, events: &EventArgs) -> Result<()> {
    let manager = build_manager(trust, feed)?;
    attach_events(&manager, events)?;
    let result = manager.check(&feed.current_version, feed.current_build)?;
    match result.checked {
        Some(checked) => println!(
            "{}",
            manifest_json(
                &checked.bundle.manifest,
                &checked.update_id,
                &checked.key_id
            )
        ),
        None => println!(
            "{}",
            serde_json::json!({
                "available": false,
                "reason": result.reason.unwrap_or_default(),
            })
        ),
    }
    Ok(())
}

fn update(
    policy: &PolicyArgs,
    feed: &FeedArgs,
    updater: Option<&Path>,
    wait: bool,
    wait_timeout_ms: u64,
    helper_socket: Option<&Path>,
    events: &EventArgs,
) -> Result<()> {
    let trust = TrustArgs {
        product: policy.product.clone(),
        work_root: policy.work_root.clone(),
        public_keys: policy.public_keys.clone(),
    };
    let manager = build_manager(&trust, feed)?;
    attach_events(&manager, events)?;
    let result = manager.check(&feed.current_version, feed.current_build)?;
    let checked = match result.checked {
        Some(checked) => checked,
        None => {
            println!(
                "{}",
                serde_json::json!({
                    "available": false,
                    "reason": result.reason.unwrap_or_default(),
                })
            );
            return Ok(());
        }
    };
    let apply_policy = policy.to_policy()?;
    if apply_policy.product != policy.product {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "update",
            "policy product changed unexpectedly",
        ));
    }
    let base = match checked.bundle.manifest.artifact.install_mode {
        InstallMode::Tree => apply_policy.install_root.clone(),
        InstallMode::File => apply_policy.relaunch_path(),
    };
    let base = base.exists().then_some(base);
    let staged = manager.stage_with_base(&checked, base.as_deref(), stage_limits(&apply_policy))?;

    if let Some(socket) = helper_socket {
        let (journal, journal_path) = manager.prepare_handoff(&staged, &apply_policy)?;
        let request = relayup_core::helper::HelperRequest {
            journal: journal.clone(),
            payload_path: staged.payload.clone(),
        };
        let applied = relayup_core::helper::request(socket, &request)?;
        relayup_core::journal::write(&applied, &journal_path)?;
        if wait {
            let journal = wait_for_terminal_journal(
                &journal_path,
                Duration::from_millis(wait_timeout_ms),
                None,
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&journal)?);
        } else {
            println!(
                "{}",
                serde_json::json!({
                    "available": true,
                    "state": "handed_off",
                    "helper": true,
                    "update_id": journal.update_id,
                    "journal": journal_path,
                })
            );
        }
        return Ok(());
    }

    let updater = match updater {
        Some(path) => path.to_path_buf(),
        None => default_updater_path()?,
    };
    if !updater.exists() {
        return Err(Error::new(
            ErrorCode::NotFound,
            "update",
            format!("updater {} does not exist", updater.display()),
        ));
    }
    let mut receipt = manager.handoff(&staged, &updater, &apply_policy)?;

    if wait {
        let journal = wait_for_terminal_journal(
            &receipt.journal_path,
            Duration::from_millis(wait_timeout_ms),
            Some(&mut receipt.updater),
            Some(&receipt.updater_stderr_log),
        )?;
        println!("{}", serde_json::to_string_pretty(&journal)?);
    } else {
        println!(
            "{}",
            serde_json::json!({
                "available": true,
                "state": "handed_off",
                "update_id": receipt.update_id,
                "journal": receipt.journal_path,
                "updater_pid": receipt.updater_pid,
                "updater_log": receipt.updater_stderr_log,
            })
        );
    }
    Ok(())
}

fn recover(journal_path: &Path, policy: &PolicyArgs) -> Result<()> {
    let apply_policy = policy.to_policy()?;
    let _lock = InstanceLock::acquire(apply_policy.work_root.join("updater.lock"))?;
    let journal: Journal = relayup_core::transaction::recover(journal_path, &apply_policy)?;
    println!("{}", serde_json::to_string_pretty(&journal)?);
    Ok(())
}

fn status(journal_path: &Path) -> Result<()> {
    let journal = journal::read(journal_path)?;
    println!("{}", serde_json::to_string_pretty(&journal)?);
    Ok(())
}

fn delta(action: DeltaCommand) -> Result<()> {
    match action {
        DeltaCommand::Make {
            base,
            target,
            output,
        } => {
            if let Some(parent) = output.parent() {
                fs::create_dir_all(parent)?;
            }
            relayup_core::delta::create_file(&base, &target, &output)?;
            println!(
                "{}",
                serde_json::json!({
                    "patch": output,
                    "size": fs::metadata(&output)?.len(),
                    "base_sha256": relayup_core::hash::sha256_file(&base)?,
                    "target_sha256": relayup_core::hash::sha256_file(&target)?,
                })
            );
            Ok(())
        }
        DeltaCommand::Apply {
            base,
            patch,
            output,
            max_output,
        } => {
            if let Some(parent) = output.parent() {
                fs::create_dir_all(parent)?;
            }
            relayup_core::delta::apply_file(&base, &patch, &output, max_output)?;
            println!(
                "{}",
                serde_json::json!({
                    "output": output,
                    "size": fs::metadata(&output)?.len(),
                    "sha256": relayup_core::hash::sha256_file(&output)?,
                })
            );
            Ok(())
        }
    }
}

fn default_updater_path() -> Result<PathBuf> {
    let current = std::env::current_exe()?;
    let directory = current.parent().ok_or_else(|| {
        Error::new(
            ErrorCode::NotFound,
            "update",
            "cannot determine the current executable directory",
        )
    })?;
    Ok(directory.join(if cfg!(windows) {
        "relayup-updater.exe"
    } else {
        "relayup-updater"
    }))
}
