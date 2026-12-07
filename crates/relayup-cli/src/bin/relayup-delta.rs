use std::path::PathBuf;

use clap::{Parser, Subcommand};
use relayup_cli::delta_tool;
use relayup_core::error::{Error, ErrorCode, Result};

#[derive(Parser)]
#[command(name = "relayup-delta", about = "relayup RLDP2 binary delta tool")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// C++ `relayup_delta --old ... --new ...` generation form.
    #[arg(long)]
    old: Option<PathBuf>,
    #[arg(long)]
    new: Option<PathBuf>,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long)]
    memory_budget: Option<u64>,
}

#[derive(Subcommand)]
enum Command {
    Make {
        #[arg(long, alias = "old")]
        base: PathBuf,
        #[arg(long, alias = "new")]
        target: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = relayup_core::delta::DEFAULT_DELTA_MEMORY_BUDGET)]
        memory_budget: u64,
    },
    Apply {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        patch: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = delta_tool::DEFAULT_MAX_OUTPUT)]
        max_output: u64,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{}", error.message);
        std::process::exit(1);
    }
}

fn required(value: Option<PathBuf>, name: &str) -> Result<PathBuf> {
    value.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidState,
            "delta",
            format!("{name} is required"),
        )
    })
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Make {
            base,
            target,
            output,
            memory_budget,
        }) => delta_tool::make(&base, &target, &output, memory_budget),
        Some(Command::Apply {
            base,
            patch,
            output,
            max_output,
        }) => delta_tool::apply(&base, &patch, &output, max_output),
        None => delta_tool::make(
            &required(cli.old, "--old")?,
            &required(cli.new, "--new")?,
            &required(cli.output, "--output")?,
            cli.memory_budget
                .unwrap_or(relayup_core::delta::DEFAULT_DELTA_MEMORY_BUDGET),
        ),
    }
}
