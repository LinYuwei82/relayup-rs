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
        /// Development/test only: skip the config file ownership check.
        #[arg(long)]
        allow_insecure_config_owner: bool,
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
        Command::Serve {
            config,
            allow_insecure_config_owner,
        } => {
            // The Windows helper must come from an elevated service or a
            // "highest privileges" scheduled task; refusing to serve from a
            // normal token keeps the named pipe out of an unelevated process.
            #[cfg(windows)]
            if !helper::is_elevated() {
                return Err(relayup_core::error::Error::new(
                    relayup_core::error::ErrorCode::PermissionDenied,
                    "helper",
                    "relayup-helper must run elevated on Windows",
                ));
            }
            if allow_insecure_config_owner {
                eprintln!(
                    "relayup-helper: WARNING: helper config owner check disabled (development/test only)"
                );
            }
            let config =
                HelperConfig::load_with_owner_check(&config, !allow_insecure_config_owner)?;
            helper::serve(&config)
        }
    }
}
