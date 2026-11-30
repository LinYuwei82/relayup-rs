use clap::{Parser, Subcommand};
use relayup_cli::common::PolicyArgs;
use relayup_core::error::Result;
use relayup_core::journal::JournalState;
use relayup_core::lock::InstanceLock;
use std::path::PathBuf;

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
