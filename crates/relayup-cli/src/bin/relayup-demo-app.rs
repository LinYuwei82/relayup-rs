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
    #[arg(long, default_value = "0.0.0")]
    version: String,
    #[arg(long, default_value_t = 0)]
    build: u64,
    /// Build reported to the health endpoint; test-only override when marker
    /// values intentionally differ from the signed target build.
    #[arg(long)]
    health_build: Option<u64>,
    #[arg(long, value_enum, default_value_t = HealthMode::Ready)]
    health_mode: HealthMode,
    #[arg(long, default_value_t = 2_000)]
    sleep_ms: u64,
    /// Test-only delay before the first health report.
    #[arg(long, default_value_t = 0)]
    ready_delay_ms: u64,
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
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    // Integration-test stand-in for a replacement updater. This exact pair of
    // flags is only produced by self_update::handoff in tests; the real demo
    // application never receives --ack/--no-self-update.
    if raw_args.iter().any(|arg| arg == "--no-self-update")
        && raw_args.iter().any(|arg| arg == "--ack")
    {
        if let Some(position) = raw_args.iter().position(|arg| arg == "--ack") {
            if let Some(path) = raw_args.get(position + 1) {
                fs::write(path, b"ready")?;
                fs::write(format!("{path}.argv"), raw_args.join("\n"))?;
            }
        }
        return Ok(());
    }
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
        let transaction_id = std::env::var("RELAYUP_UPDATE_ID").unwrap_or_default();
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

    // Test-only deterministic window for killing a supervisor before the
    // first health report. Unset in normal demo invocations.
    if cli.ready_delay_ms > 0 {
        std::thread::sleep(Duration::from_millis(cli.ready_delay_ms));
    }

    // C++ applications report their real running build. Tests may keep an
    // arbitrary `--build` marker to prove argument forwarding, so they pass
    // the signed target explicitly through this test-only option.
    let health_build = cli.health_build.unwrap_or(cli.build);

    match cli.health_mode {
        HealthMode::Ready => {
            let reported = health::report_ready(health_build)?;
            if !reported {
                println!("no health handoff active");
            }
            if cli.sleep_ms > 0 {
                std::thread::sleep(Duration::from_millis(cli.sleep_ms));
            }
        }
        HealthMode::Failure => {
            let _ = health::report_failure(health_build, "demo failure")?;
            std::process::exit(2);
        }
        HealthMode::Timeout => {
            std::thread::sleep(Duration::from_millis(cli.sleep_ms));
        }
        HealthMode::None => {}
    }
    Ok(())
}
