use clap::{Parser, ValueEnum};
use relayup_core::error::Result;
use relayup_core::health;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Copy, ValueEnum)]
enum HealthMode {
    Ready,
    Failure,
    Timeout,
    None,
}

#[derive(Parser)]
#[command(name = "relayup-demo-app", about = "Health-reporting demo application")]
struct Cli {
    #[arg(long)]
    version: String,
    #[arg(long)]
    build: u64,
    #[arg(long, value_enum, default_value_t = HealthMode::Ready)]
    health_mode: HealthMode,
    #[arg(long, default_value_t = 2_000)]
    sleep_ms: u64,
    /// Optional marker file written outside the install tree.
    #[arg(long)]
    marker: Option<PathBuf>,
    /// Optional append-only launch history used by integration tests.
    #[arg(long)]
    launch_log: Option<PathBuf>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    println!(
        "relayup-demo-app version={} build={}",
        cli.version, cli.build
    );
    if let Some(marker) = &cli.marker {
        if let Some(parent) = marker.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(marker, format!("{}\n{}\n", cli.version, cli.build))?;
    }
    if let Some(path) = &cli.launch_log {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let exe = std::env::current_exe()?;
        let transaction_id = std::env::var("RELAYUP_HEALTH_UPDATE_ID").unwrap_or_default();
        let endpoint_nonempty = !std::env::var_os("RELAYUP_HEALTH_ENDPOINT")
            .unwrap_or_default()
            .is_empty() as u8;
        let nonce_nonempty = !std::env::var_os("RELAYUP_HEALTH_NONCE")
            .unwrap_or_default()
            .is_empty() as u8;
        let tree_version = fs::read_to_string(
            exe.parent()
                .unwrap_or_else(|| Path::new("."))
                .join("version.txt"),
        )
        .map(|version| version.trim().to_string())
        .unwrap_or_default();
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(
            file,
            "{}|{}|{}|{}|{}|{}|{}",
            cli.version,
            cli.build,
            exe.display(),
            transaction_id,
            endpoint_nonempty,
            nonce_nonempty,
            tree_version
        )?;
    }

    match cli.health_mode {
        HealthMode::Ready => {
            let reported = health::report_ready(cli.build)?;
            if !reported {
                println!("no health handoff active");
            }
        }
        HealthMode::Failure => {
            let _ = health::report_failure(cli.build, "demo failure")?;
            std::process::exit(2);
        }
        HealthMode::Timeout => {
            std::thread::sleep(Duration::from_millis(cli.sleep_ms));
        }
        HealthMode::None => {}
    }
    Ok(())
}
