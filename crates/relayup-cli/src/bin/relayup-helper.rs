use clap::{Parser, Subcommand};
use relayup_core::error::Result;
use relayup_core::helper::{self, HelperConfig};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "relayup-helper",
    version,
    about = "relayup-rs privileged helper (helper protocol 2)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve apply requests from a protected HelperConfig.
    Serve {
        #[arg(long)]
        config: PathBuf,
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
        Command::Serve { config } => {
            let config = HelperConfig::load(&config)?;
            helper::serve(&config)
        }
    }
}
