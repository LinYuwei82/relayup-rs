use clap::Parser;
use relayup_cli::common::PolicyArgs;
use relayup_core::error::{Error, ErrorCode, Result};
use relayup_core::journal::{self, JournalState};
use relayup_core::lock::InstanceLock;
use relayup_core::process::{spawn_detached, SpawnOptions};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// C++-compatible bootstrapper and pending-journal recovery entry point.
#[derive(Parser)]
#[command(
    name = "relayup-boot",
    version,
    about = "relayup-rs supervisor and pending-journal recovery"
)]
struct Cli {
    /// Handoff journal (`--apply` in the C++ host).
    #[arg(long = "apply", alias = "journal")]
    journal: Option<PathBuf>,
    #[arg(long)]
    lock: Option<PathBuf>,
    #[arg(long)]
    supervisor_lock: Option<PathBuf>,
    /// Updater executable launched for each apply attempt.
    #[arg(long)]
    worker: Option<PathBuf>,
    /// Deprecated Rust-only direct app supervision mode.
    #[arg(long)]
    app: Option<PathBuf>,
    #[arg(long)]
    payload: Option<PathBuf>,
    #[arg(long)]
    updater_manifest: Option<PathBuf>,
    #[arg(long)]
    current_updater_version: Option<String>,
    #[arg(long, default_value_t = 0)]
    current_updater_build: i64,
    #[arg(long)]
    wait_pid: Option<u32>,
    #[arg(long, default_value_t = 300_000)]
    apply_timeout_ms: u64,
    #[arg(long, default_value_t = 1)]
    max_attempts: i32,
    #[arg(long)]
    recover: bool,
    #[arg(long)]
    recover_pending: bool,
    #[arg(long)]
    xpc_helper: bool,
    #[command(flatten)]
    policy: PolicyArgs,
}

fn main() {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let has_work = raw_args.iter().any(|argument| {
        argument == "--work"
            || argument == "--work-root"
            || argument.to_string_lossy().starts_with("--work=")
            || argument.to_string_lossy().starts_with("--work-root=")
    });
    let mut args = raw_args;
    if !has_work {
        let journal = option_value(&args, "--apply")
            .or_else(|| option_value(&args, "--journal"))
            .map(PathBuf::from);
        let install_root = option_value(&args, "--install-root").map(PathBuf::from);
        let work = match journal.as_deref().and_then(Path::parent) {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => install_root
                .as_deref()
                .and_then(Path::parent)
                .unwrap_or_else(|| Path::new("."))
                .join(".relayup-recovery"),
        };
        args.push("--work".into());
        args.push(work.into_os_string());
    }
    if let Err(error) = run(Cli::parse_from(args)) {
        let text = serde_json::to_string(&error).unwrap_or_else(|_| error.to_string());
        eprintln!("{text}");
        std::process::exit(1);
    }
}

fn option_value(args: &[std::ffi::OsString], option: &str) -> Option<String> {
    let inline_prefix = format!("{option}=");
    for (index, argument) in args.iter().enumerate() {
        if argument == option {
            if let Some(value) = args.get(index + 1) {
                return Some(value.to_string_lossy().into_owned());
            }
        } else if let Some(value) = argument.to_string_lossy().strip_prefix(&inline_prefix) {
            return Some(value.to_owned());
        }
    }
    None
}

fn resolve_lock(cli: &Cli) -> PathBuf {
    cli.lock
        .clone()
        .unwrap_or_else(|| cli.policy.work_root.join("apply.lock"))
}

fn resolve_supervisor_lock(cli: &Cli) -> PathBuf {
    cli.supervisor_lock
        .clone()
        .unwrap_or_else(|| cli.policy.work_root.join("supervisor.lock"))
}

fn append_log(work: &Path, message: &str) {
    if work.as_os_str().is_empty() {
        return;
    }
    if fs::create_dir_all(work).is_err() {
        return;
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(work.join("relayup.log"))
    {
        let _ = writeln!(file, "[boot] {message}");
    }
}

fn is_terminal(state: JournalState) -> bool {
    matches!(state, JournalState::Committed | JournalState::RolledBack)
}

fn run(cli: Cli) -> Result<()> {
    if cli.policy.product.is_empty()
        || cli.policy.install_root.as_os_str().is_empty()
        || cli.policy.relaunch_exe.is_empty()
    {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "bootstrap",
            "missing trusted product/install/relaunch policy",
        ));
    }
    let policy = cli.policy.to_policy()?;
    let _supervisor =
        match InstanceLock::acquire_recovering_stale(resolve_supervisor_lock(&cli), Duration::ZERO)
        {
            Ok(lock) => lock,
            Err(error) if error.code == ErrorCode::AlreadyRunning => return Ok(()),
            Err(error) => return Err(error),
        };

    if cli.recover_pending {
        let _lock = InstanceLock::acquire(policy.work_root.join("updater.lock"))?;
        let scan = relayup_core::transaction::recover_pending(&policy)?;
        println!("{}", serde_json::to_string_pretty(&scan)?);
        return Ok(());
    }

    let journal_path = cli.journal.clone().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidState,
            "bootstrap",
            "--apply <journal> is required unless --recover-pending is used",
        )
    })?;
    if is_terminal(journal::read(&journal_path)?.state) {
        return Ok(());
    }
    if cli.recover {
        return fallback_apply(&cli, &journal_path);
    }

    // Preserve the original Rust direct-app supervisor as an explicit alias.
    if cli.worker.is_none() && cli.app.is_some() {
        return supervise_app(&cli, &journal_path);
    }

    if let Some(pid) = cli.wait_pid {
        relayup_core::process::wait_for_exit(pid, Duration::from_secs(60))?;
    }
    let worker = upgrade_worker(&cli)
        .or_else(|| cli.worker.clone())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidState,
                "bootstrap",
                "--worker is required for non-recovery bootstrap",
            )
        })?;
    if !worker.is_file() {
        return Err(Error::new(
            ErrorCode::NotFound,
            "bootstrap",
            format!("worker does not exist: {}", worker.display()),
        ));
    }

    let timeout = if cli.apply_timeout_ms > 0 {
        Duration::from_millis(cli.apply_timeout_ms)
    } else {
        Duration::from_secs(300)
    };
    let deadline = Instant::now() + timeout;
    let attempts = cli.max_attempts.max(1);
    for _ in 0..attempts {
        if Instant::now() >= deadline {
            break;
        }
        {
            let _probe = InstanceLock::acquire_recovering_stale(
                resolve_lock(&cli),
                Duration::from_millis(200),
            )?;
        }
        let mut child = match spawn_detached(
            &worker,
            &worker_args(&cli, &journal_path),
            &SpawnOptions {
                working_dir: Some(policy.work_root.clone()),
                stderr_log: Some(policy.work_root.join("boot-worker.log")),
                ..Default::default()
            },
        ) {
            Ok(child) => child,
            Err(error) => {
                append_log(&policy.work_root, &format!("worker start failed: {error}"));
                break;
            }
        };
        append_log(
            &policy.work_root,
            &format!("worker started, pid={}", child.id()),
        );
        if wait_child(&mut child, deadline, &policy.work_root).timed_out {
            let _ = child.kill();
            let _ = child.wait();
        }
        if journal::read(&journal_path)
            .map(|journal| is_terminal(journal.state))
            .unwrap_or(false)
        {
            return Ok(());
        }
    }
    fallback_apply(&cli, &journal_path)
}

struct ChildWait {
    timed_out: bool,
}

fn wait_child(child: &mut Child, deadline: Instant, work: &Path) -> ChildWait {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return ChildWait { timed_out: false },
            Ok(None) => {}
            Err(error) => {
                append_log(work, &format!("wait worker failed: {error}"));
                return ChildWait { timed_out: false };
            }
        }
        if Instant::now() >= deadline {
            append_log(work, "worker timeout; terminating");
            return ChildWait { timed_out: true };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn fallback_apply(cli: &Cli, journal_path: &Path) -> Result<()> {
    let policy = cli.policy.to_policy()?;
    let _lock = InstanceLock::acquire_recovering_stale(resolve_lock(cli), Duration::from_secs(5))?;
    let journal = journal::read(journal_path)?;
    if is_terminal(journal.state) {
        return Ok(());
    }
    append_log(
        &policy.work_root,
        &format!("fallback apply_journal (state={:?})", journal.state),
    );
    match relayup_core::transaction::apply_journal(journal_path, &policy) {
        Ok(_) => Ok(()),
        Err(error) => {
            if journal::read(journal_path)
                .map(|journal| is_terminal(journal.state))
                .unwrap_or(false)
            {
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

fn supervise_app(cli: &Cli, journal_path: &Path) -> Result<()> {
    let policy = cli.policy.to_policy()?;
    let app = cli.app.as_ref().expect("checked by caller");
    let status = Command::new(app)
        .args(&policy.relaunch_args)
        .current_dir(&policy.install_root)
        .status()?;
    let current = journal::read(journal_path)?;
    if !is_terminal(current.state) {
        let _lock =
            InstanceLock::acquire_recovering_stale(resolve_lock(cli), Duration::from_secs(5))?;
        let latest = journal::read(journal_path)?;
        if !is_terminal(latest.state) {
            relayup_core::transaction::recover(journal_path, &policy)?;
        }
    }
    std::process::exit(status.code().unwrap_or(1));
}

fn upgrade_worker(cli: &Cli) -> Option<PathBuf> {
    let manifest = cli.updater_manifest.as_ref()?;
    if cli.policy.public_keys.is_empty() {
        return None;
    }
    let keyring = relayup_core::signature::Keyring::from_specs(&cli.policy.public_keys).ok()?;
    let release =
        relayup_core::self_update::check(manifest, cli.current_updater_build, &keyring).ok()??;
    relayup_core::self_update::stage(&cli.policy.work_root, &release, &keyring).ok()
}

fn push_arg(args: &mut Vec<String>, flag: &str, value: impl AsRef<Path>) {
    args.push(flag.to_string());
    args.push(value.as_ref().to_string_lossy().into_owned());
}

fn worker_args(cli: &Cli, journal_path: &Path) -> Vec<String> {
    let policy = &cli.policy;
    let mut args = vec![
        "--apply".to_string(),
        journal_path.to_string_lossy().into_owned(),
    ];
    push_arg(&mut args, "--work", &policy.work_root);
    push_arg(&mut args, "--lock", resolve_lock(cli));
    args.push("--no-self-update".to_string());
    push_arg(&mut args, "--product", &policy.product);
    push_arg(&mut args, "--install-root", &policy.install_root);
    if let Some(payload) = &cli.payload {
        push_arg(&mut args, "--payload", payload);
    }
    push_arg(&mut args, "--relaunch-exe", &policy.relaunch_exe);
    for value in &policy.relaunch_args {
        args.push("--relaunch-arg".to_string());
        args.push(value.clone());
    }
    for value in &policy.preserved_paths {
        args.push("--preserve".to_string());
        args.push(value.clone());
    }
    for value in &policy.public_keys {
        args.push("--public-key".to_string());
        args.push(value.clone());
    }
    args.push("--health-timeout-ms".to_string());
    args.push(policy.health_timeout_ms.to_string());
    args.push("--health-grace-ms".to_string());
    args.push(policy.health_grace_ms.to_string());
    args.push("--keep-backups".to_string());
    args.push(policy.keep_backups.to_string());
    args.push("--max-payload-bytes".to_string());
    args.push(policy.max_payload_bytes.to_string());
    args.push("--max-payload-files".to_string());
    args.push(policy.max_payload_files.to_string());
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
    if cli.xpc_helper {
        args.push("--xpc-helper".to_string());
    }
    args
}
