use clap::{Parser, Subcommand};
use relayup_cli::common::PolicyArgs;
use relayup_core::error::{ErrorCode, Result};
use relayup_core::journal::JournalState;
use relayup_core::lock::InstanceLock;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "relayup-updater",
    version,
    about = "relayup-rs transactional updater"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Apply or resume one handoff journal.
    Apply {
        #[arg(long)]
        journal: PathBuf,
        #[command(flatten)]
        policy: PolicyArgs,
    },
}

/// C++ `relayup_app` compatible command line. The reference passes the handoff
/// journal with `--apply` and runs without a subcommand.
#[derive(Parser)]
#[command(name = "relayup-updater", version)]
struct DirectCli {
    #[arg(long = "apply")]
    journal: PathBuf,
    #[arg(long)]
    lock: Option<PathBuf>,
    #[arg(long)]
    ack: Option<PathBuf>,
    #[arg(long)]
    abort: Option<PathBuf>,
    #[arg(long)]
    wait_pid: Option<u32>,
    #[arg(long)]
    no_self_update: bool,
    #[arg(long)]
    helper_service: Option<String>,
    #[arg(long, default_value_t = 120_000)]
    helper_timeout_ms: u64,
    #[arg(long)]
    xpc_helper: bool,
    #[arg(long)]
    updater_manifest: Option<PathBuf>,
    #[arg(long)]
    current_updater_version: Option<String>,
    #[arg(long)]
    current_updater_build: Option<i64>,
    /// Accepted for reference-CLI compatibility. Rust reads the payload bound
    /// to the transaction's staging directory rather than this archive path.
    #[arg(long)]
    payload: Option<PathBuf>,
    #[command(flatten)]
    policy: PolicyArgs,
}

fn main() {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let direct = raw_args.iter().any(|argument| argument == "--apply");
    if direct {
        let mut args = raw_args;
        let has_work = args.iter().any(|argument| {
            argument == "--work"
                || argument == "--work-root"
                || argument.to_string_lossy().starts_with("--work=")
                || argument.to_string_lossy().starts_with("--work-root=")
        });
        if !has_work {
            if let Some(journal) = option_value(&args, "--apply") {
                let parent = Path::new(&journal)
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .as_os_str()
                    .to_os_string();
                args.push("--work".into());
                args.push(parent);
            }
        }
        std::process::exit(run_direct(DirectCli::parse_from(args)));
    }
    if let Err(error) = run() {
        let text = serde_json::to_string(&error).unwrap_or_else(|_| error.to_string());
        eprintln!("{text}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Apply { journal, policy } => {
            let apply_policy = policy.to_policy()?;
            let _lock = InstanceLock::acquire(apply_policy.work_root.join("updater.lock"))?;
            let journal = relayup_core::transaction::apply_journal(&journal, &apply_policy)?;
            println!("{}", serde_json::to_string_pretty(&journal)?);
            if matches!(
                journal.state,
                JournalState::Committed | JournalState::RolledBack
            ) {
                Ok(())
            } else {
                std::process::exit(2);
            }
        }
    }
}

fn option_value(args: &[std::ffi::OsString], option: &str) -> Option<std::ffi::OsString> {
    let inline_prefix = format!("{option}=");
    for (index, argument) in args.iter().enumerate() {
        if argument == option {
            if let Some(value) = args.get(index + 1) {
                if value != option {
                    return Some(value.clone());
                }
            }
        } else if let Some(value) = argument.to_string_lossy().strip_prefix(&inline_prefix) {
            return Some(value.to_owned().into());
        }
    }
    None
}

fn marker_exists(path: &Option<PathBuf>) -> bool {
    path.as_deref().is_some_and(Path::exists)
}

fn write_ack(path: &Option<PathBuf>) {
    let Some(path) = path else { return };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(path, b"ready");
}

fn resolve_lock(args: &DirectCli) -> PathBuf {
    args.lock
        .clone()
        .unwrap_or_else(|| args.policy.work_root.join("apply.lock"))
}

fn acquire_direct_lock(path: &Path, ack_mode: bool) -> Result<InstanceLock> {
    let deadline = if ack_mode {
        Some(Instant::now() + Duration::from_secs(30))
    } else {
        None
    };
    loop {
        match InstanceLock::acquire(path) {
            Ok(lock) => return Ok(lock),
            Err(error)
                if error.code == ErrorCode::AlreadyRunning
                    && deadline.is_some_and(|deadline| Instant::now() < deadline) =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
}

fn run_direct(mut args: DirectCli) -> i32 {
    if args.policy.work_root.as_os_str().is_empty() {
        args.policy.work_root = args
            .journal
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
    }
    if let Err(error) = relayup_core::journal::read(&args.journal) {
        eprintln!("read journal failed: {error}");
        return 5;
    }
    if marker_exists(&args.abort) {
        return 0;
    }
    write_ack(&args.ack);

    let lock_path = resolve_lock(&args);
    let _lock = match acquire_direct_lock(&lock_path, args.ack.is_some()) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("lock failed: {error}");
            return 3;
        }
    };
    if marker_exists(&args.abort) {
        return 0;
    }
    if let Some(pid) = args.wait_pid {
        if let Err(error) = relayup_core::process::wait_for_exit(pid, Duration::from_secs(60)) {
            eprintln!("wait pid failed: {error}");
            return 4;
        }
    }

    if !args.no_self_update {
        if let Some(code) = try_self_update(&args) {
            return code;
        }
    }

    if let Some(target) = args.helper_service.as_deref() {
        return run_with_helper(&args, target);
    }

    let policy = match args.policy.to_policy() {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("invalid apply policy: {error}");
            return 1;
        }
    };
    match relayup_core::transaction::apply_journal(&args.journal, &policy) {
        Ok(_) => 0,
        Err(error) => {
            eprintln!("apply failed at {}: {}", error.stage, error.message);
            1
        }
    }
}

fn try_self_update(args: &DirectCli) -> Option<i32> {
    let manifest = args.updater_manifest.as_ref()?;
    if args.policy.public_keys.is_empty() {
        return None;
    }
    let keyring = relayup_core::signature::Keyring::from_specs(&args.policy.public_keys).ok()?;
    let release = relayup_core::self_update::check(
        manifest,
        args.current_updater_build.unwrap_or(0),
        &keyring,
    )
    .ok()??;
    let staged = relayup_core::self_update::stage(&args.policy.work_root, &release, &keyring)
        .map_err(|error| eprintln!("stage updater failed: {error}"))
        .ok()?;
    // The replacement must wait for THIS updater, not the application PID
    // forwarded by the old updater invocation.
    let parent_pid = std::process::id() as u64;
    let trusted_args = forward_policy_args(args);
    match relayup_core::self_update::handoff(
        &staged,
        &args.journal,
        &args.policy.work_root,
        &args.policy.install_root,
        &resolve_lock(args),
        parent_pid,
        Duration::from_secs(10),
        &args.policy.public_keys,
        &trusted_args,
    ) {
        Ok(true) => Some(0),
        Ok(false) => None,
        Err(error) => {
            eprintln!("updater handoff failed: {error}");
            None
        }
    }
}

fn run_with_helper(args: &DirectCli, target: &str) -> i32 {
    if args.xpc_helper {
        eprintln!("XPC helper transport is not available on this platform");
        return 7;
    }
    let Some(payload) = args.payload.as_ref() else {
        eprintln!("--payload is required when using a privileged helper");
        return 7;
    };
    if !payload.is_absolute() {
        eprintln!("helper payload must be an absolute path");
        return 7;
    }
    #[cfg(windows)]
    let socket = {
        let has_path_separator =
            target.contains('\\') || target.contains('/') || target.contains(':');
        if has_path_separator && !target.starts_with(r"\\.\pipe\") {
            eprintln!("elevated helper EXE handoff requires the approved UAC workflow");
            return 7;
        }
        if target.starts_with(r"\\.\pipe\") {
            PathBuf::from(target)
        } else {
            PathBuf::from(format!(r"\\.\pipe\{target}"))
        }
    };
    #[cfg(not(windows))]
    let socket = PathBuf::from(target);
    let journal = match relayup_core::journal::read(&args.journal) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("read journal failed: {error}");
            return 5;
        }
    };
    let request = relayup_core::helper::HelperRequest {
        journal,
        payload_path: payload.clone(),
    };
    // The existing transport timeout is 120 seconds; retain the explicit CLI
    // value in validation until timeout configuration is threaded through.
    let _ = args.helper_timeout_ms;
    match relayup_core::helper::request(&socket, &request) {
        Ok(_) => 0,
        Err(error) => {
            eprintln!("helper request failed: {error}");
            7
        }
    }
}

fn push_arg(args: &mut Vec<String>, name: &str, value: impl AsRef<str>) {
    args.push(name.to_string());
    args.push(value.as_ref().to_string());
}

fn forward_policy_args(args: &DirectCli) -> Vec<String> {
    let policy = &args.policy;
    let mut forwarded = Vec::new();
    push_arg(&mut forwarded, "--product", &policy.product);
    if let Some(payload) = &args.payload {
        push_arg(&mut forwarded, "--payload", payload.to_string_lossy());
    }
    if let Some(target) = &args.helper_service {
        push_arg(&mut forwarded, "--helper-service", target);
        push_arg(
            &mut forwarded,
            "--helper-timeout-ms",
            args.helper_timeout_ms.to_string(),
        );
    }
    if args.xpc_helper {
        forwarded.push("--xpc-helper".to_string());
    }
    if let Some(manifest) = &args.updater_manifest {
        push_arg(
            &mut forwarded,
            "--updater-manifest",
            manifest.to_string_lossy(),
        );
    }
    if let Some(version) = &args.current_updater_version {
        push_arg(&mut forwarded, "--current-updater-version", version);
    }
    if let Some(build) = args.current_updater_build {
        push_arg(&mut forwarded, "--current-updater-build", build.to_string());
    }
    push_arg(&mut forwarded, "--relaunch-exe", &policy.relaunch_exe);
    push_arg(
        &mut forwarded,
        "--health-timeout-ms",
        policy.health_timeout_ms.to_string(),
    );
    push_arg(
        &mut forwarded,
        "--health-grace-ms",
        policy.health_grace_ms.to_string(),
    );
    push_arg(
        &mut forwarded,
        "--keep-backups",
        policy.keep_backups.to_string(),
    );
    push_arg(
        &mut forwarded,
        "--max-payload-bytes",
        policy.max_payload_bytes.to_string(),
    );
    push_arg(
        &mut forwarded,
        "--max-payload-files",
        policy.max_payload_files.to_string(),
    );
    for value in &policy.relaunch_args {
        push_arg(&mut forwarded, "--relaunch-arg", value);
    }
    for value in &policy.preserved_paths {
        push_arg(&mut forwarded, "--preserve", value);
    }
    if policy.require_platform_signature {
        forwarded.push("--require-platform-signature".to_string());
    }
    if policy.require_notarization {
        forwarded.push("--require-notarization".to_string());
    }
    if let Some(path) = &policy.notarized_cdhashes {
        push_arg(
            &mut forwarded,
            "--notarized-cdhashes",
            path.to_string_lossy(),
        );
    }
    if policy.require_signing_identity {
        forwarded.push("--require-signing-identity".to_string());
    }
    if policy.allow_untrusted_platform_signature {
        forwarded.push("--allow-untrusted-platform-signature".to_string());
    }
    forwarded
}
