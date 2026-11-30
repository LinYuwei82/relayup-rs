use clap::Parser;
use relayup_cli::common::PolicyArgs;
use relayup_core::error::{Error, ErrorCode, Result};
use relayup_core::journal;
use relayup_core::lock::InstanceLock;
use std::path::PathBuf;
use std::process::Command;

/// Minimal supervisor: relaunches the app, resumes an unfinished handoff when
/// the supervised process exits early, and can recover pending journals after
/// a crashed updater. This is intentionally small; a service-manager based
/// bootstrapper (LaunchDaemon/systemd/Windows Service) can wrap the same API.
#[derive(Parser)]
#[command(
    name = "relayup-boot",
    version,
    about = "relayup-rs supervisor and pending-journal recovery"
)]
struct Cli {
    /// Application executable to supervise.
    #[arg(long)]
    app: Option<PathBuf>,
    /// Handoff journal to resume if the app exits before a terminal state.
    #[arg(long)]
    journal: Option<PathBuf>,
    /// Recover the newest pending handoff journal in work_root and exit.
    #[arg(long)]
    recover_pending: bool,
    #[command(flatten)]
    policy: PolicyArgs,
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
    let policy = cli.policy.to_policy()?;

    if cli.recover_pending {
        let pending = journal::find_pending(&policy.work_root, 1)?;
        if let Some(path) = pending.first() {
            let _lock = InstanceLock::acquire(policy.work_root.join("updater.lock"))?;
            let journal = relayup_core::transaction::recover(path, &policy)?;
            println!("{}", serde_json::to_string_pretty(&journal)?);
        } else {
            println!("{}", serde_json::json!({ "pending": false }));
        }
        return Ok(());
    }

    let app = cli.app.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidState,
            "boot",
            "--app is required unless --recover-pending is used",
        )
    })?;
    let mut child = Command::new(&app)
        .args(&policy.relaunch_args)
        .current_dir(&policy.install_root)
        .spawn()
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                "boot",
                format!("failed to launch {}: {error}", app.display()),
            )
        })?;
    let status = child.wait()?;

    if let Some(path) = &cli.journal {
        let current = journal::read(path)?;
        if !current.state.is_terminal() {
            let _lock = InstanceLock::acquire(policy.work_root.join("updater.lock"))?;
            let journal = relayup_core::transaction::recover(path, &policy)?;
            println!("{}", serde_json::to_string_pretty(&journal)?);
        }
    }
    std::process::exit(status.code().unwrap_or(1));
}
