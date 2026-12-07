use std::path::PathBuf;

use clap::{Parser, Subcommand};
use relayup_cli::sign_tool;
use relayup_core::error::Result;

#[derive(Parser)]
#[command(name = "relayup_sign", about = "relayup Ed25519 release signing tool")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Keygen {
        #[arg(long, default_value = "relayup-signing-key")]
        out: PathBuf,
        #[arg(long)]
        id: Option<String>,
    },
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Seal {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Verify {
        #[arg(long = "public-key")]
        public_key: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
    Keyid {
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{}", error.message);
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen { out, id } => sign_tool::keygen(&out, id.as_deref()),
        Command::Sign { key, input, output } => sign_tool::sign(&key, &input, output.as_deref()),
        Command::Seal {
            key,
            input,
            key_id,
            output,
        } => sign_tool::seal(&key, &input, key_id.as_deref(), output.as_deref()),
        Command::Verify {
            public_key,
            input,
            signature,
        } => sign_tool::verify(&public_key, &input, &signature),
        Command::Keyid { public_key, key } => {
            println!(
                "{}",
                sign_tool::keyid(public_key.as_deref(), key.as_deref())?
            );
            Ok(())
        }
    }
}
