use relayup_core::hash::{sha256_bytes, sha256_file, sha256_tree};
use relayup_core::journal::{self, Journal, JournalState};
use relayup_core::manifest::Manifest;
use relayup_core::process;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

fn relayup() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_relayup"))
}

fn updater() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_relayup-updater"))
}

fn demo_app() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_relayup-demo-app"))
}

fn sign_tool() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_relayup-sign"))
}

fn delta_tool() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_relayup-delta"))
}

#[test]
fn standalone_sign_cli_matches_reference_output_contract() {
    let temp = tempfile::tempdir().unwrap();
    let prefix = temp.path().join("release-key");
    let keygen = run_ok(
        Command::new(sign_tool())
            .arg("keygen")
            .arg("--out")
            .arg(&prefix)
            .args(["--id", "release"]),
    );
    let keygen_stdout = String::from_utf8_lossy(&keygen.stdout);
    assert!(keygen_stdout.contains("key_id=release"));
    assert!(keygen_stdout.contains("public_key_spec=release="));

    let input = temp.path().join("payload.bin");
    fs::write(&input, b"exact signed bytes").unwrap();
    let sign = run_ok(
        Command::new(sign_tool())
            .arg("sign")
            .arg("--key")
            .arg(prefix.with_extension("secret"))
            .arg("--input")
            .arg(&input),
    );
    let signature = String::from_utf8(sign.stdout).unwrap();
    assert_eq!(signature.lines().count(), 1);
    assert!(!signature.contains("signature_file="));
    let signature_path = temp.path().join("payload.sig");
    fs::write(&signature_path, signature).unwrap();

    let public = fs::read_to_string(prefix.with_extension("public")).unwrap();
    let verify = run_ok(
        Command::new(sign_tool())
            .arg("verify")
            .args(["--public-key", public.trim()])
            .arg("--input")
            .arg(&input)
            .arg("--signature")
            .arg(&signature_path),
    );
    assert_eq!(
        String::from_utf8_lossy(&verify.stdout).trim(),
        "signature ok"
    );

    let keyid = run_ok(
        Command::new(sign_tool())
            .arg("keyid")
            .arg("--key")
            .arg(prefix.with_extension("secret")),
    );
    assert_eq!(String::from_utf8_lossy(&keyid.stdout).trim().len(), 32);

    let envelope = temp.path().join("manifest.json");
    run_ok(
        Command::new(sign_tool())
            .arg("seal")
            .arg("--key")
            .arg(prefix.with_extension("secret"))
            .arg("--input")
            .arg(&input)
            .arg("--output")
            .arg(&envelope),
    );
    let parsed: Value = serde_json::from_slice(&fs::read(envelope).unwrap()).unwrap();
    assert!(parsed.get("key_id").is_none());
}

#[test]
fn standalone_delta_cli_emits_reference_metadata_and_roundtrips() {
    let temp = tempfile::tempdir().unwrap();
    let old = temp.path().join("old.bin");
    let new = temp.path().join("new.bin");
    let patch = temp.path().join("change.rldp2");
    let restored = temp.path().join("restored.bin");
    let base: Vec<u8> = (0..8192u32).flat_map(|value| value.to_le_bytes()).collect();
    let mut target = base.clone();
    target[128..132].copy_from_slice(b"rust");
    target.extend_from_slice(b"tail");
    fs::write(&old, &base).unwrap();
    fs::write(&new, &target).unwrap();

    let output = run_ok(
        Command::new(delta_tool())
            .arg("--old")
            .arg(&old)
            .arg("--new")
            .arg(&new)
            .arg("--output")
            .arg(&patch)
            .args(["--memory-budget", "16777216"]),
    );
    let metadata: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(metadata["format"], "RLDP2");
    assert_eq!(metadata["base_sha256"], sha256_bytes(&base));
    assert_eq!(metadata["result_sha256"], sha256_bytes(&target));
    assert_eq!(metadata["result_size"], target.len());
    assert!(metadata["op_count"].as_u64().unwrap() >= 2);
    assert!(metadata["copied_bytes"].as_u64().unwrap() > 0);
    assert!(metadata["literal_bytes"].as_u64().unwrap() > 0);
    assert_eq!(metadata["memory_budget"], 16_777_216);
    assert_eq!(metadata["index_slots"], 524_288);
    assert!(metadata["memory_bytes"].as_u64().unwrap() > 0);

    run_ok(
        Command::new(delta_tool())
            .arg("apply")
            .arg("--base")
            .arg(&old)
            .arg("--patch")
            .arg(&patch)
            .arg("--output")
            .arg(&restored),
    );
    assert_eq!(fs::read(restored).unwrap(), target);

    let too_small = Command::new(delta_tool())
        .arg("--old")
        .arg(&old)
        .arg("--new")
        .arg(&new)
        .arg("--output")
        .arg(temp.path().join("rejected.rldp2"))
        .args(["--memory-budget", "1024"])
        .output()
        .unwrap();
    assert!(!too_small.status.success());
}

struct Fixture {
    _root: tempfile::TempDir,
    root: PathBuf,
    install: PathBuf,
    work: PathBuf,
    feed: PathBuf,
    marker: PathBuf,
    launches: PathBuf,
    spec: String,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().to_path_buf();
        let install = base.join("install");
        let work = base.join("work");
        let feed = base.join("feed");
        let marker = base.join("started.txt");
        let launches = base.join("launches.txt");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&feed).unwrap();

        let key_base = base.join("keys/release");
        run_ok(Command::new(relayup()).args([
            "keygen",
            "--out",
            key_base.to_str().unwrap(),
            "--id",
            "test-key",
        ]));
        let public = fs::read_to_string(key_base.with_extension("public")).unwrap();
        let spec = format!("test-key={}", public.trim());

        Self {
            _root: root,
            root: base,
            install,
            work,
            feed,
            marker,
            launches,
            spec,
        }
    }

    fn install_app(&self, version: &str) {
        copy_app(&demo_app(), &self.install.join("demo-app"));
        fs::write(self.install.join("version.txt"), format!("{version}\n")).unwrap();
    }

    /// v3：把 payload 写为 manifest.payload.json，再用 relayup seal 产出信封
    /// manifest.json（签名覆盖 payload 原始字节；不声明 key_id，任一可信公钥可验）。
    fn seal_manifest(&self, payload: &Value) {
        fs::write(
            self.feed.join("manifest.payload.json"),
            serde_json::to_vec_pretty(payload).unwrap(),
        )
        .unwrap();
        run_ok(Command::new(relayup()).args([
            "seal",
            "--key",
            self.root.join("keys/release.secret").to_str().unwrap(),
            "--input",
            self.feed.join("manifest.payload.json").to_str().unwrap(),
            "--output",
            self.feed.join("manifest.json").to_str().unwrap(),
        ]));
    }

    fn publish(&self, version: &str, build: u64) {
        let payload = self.feed.join("payload");
        if payload.exists() {
            fs::remove_dir_all(&payload).unwrap();
        }
        fs::create_dir_all(&payload).unwrap();
        copy_app(&demo_app(), &payload.join("demo-app"));
        fs::write(payload.join("version.txt"), format!("{version}\n")).unwrap();
        let tree_hash = sha256_tree(&payload).unwrap();
        let manifest = json!({
            "schema": 1,
            "product": "demo",
            "version": version,
            "build": build,
            "channel": "stable",
            "rollout": 100,
            "release_notes": format!("demo {version}"),
            "artifact": {
                "url": "payload",
                "size": 0,
                "sha256": tree_hash,
                "install_mode": "tree"
            }
        });
        self.seal_manifest(&manifest);
    }

    /// 发布一个包含安全相对符号链接的目录树（macOS .app framework 场景）。
    #[cfg(unix)]
    fn publish_with_link(&self, version: &str, build: u64) {
        let payload = self.feed.join("payload");
        if payload.exists() {
            fs::remove_dir_all(&payload).unwrap();
        }
        fs::create_dir_all(&payload).unwrap();
        copy_app(&demo_app(), &payload.join("demo-app"));
        fs::write(payload.join("version.txt"), format!("{version}\n")).unwrap();
        std::os::unix::fs::symlink("demo-app", payload.join("demo-app-link")).unwrap();
        let tree_hash = sha256_tree(&payload).unwrap();
        let manifest = json!({
            "schema": 1,
            "product": "demo",
            "version": version,
            "build": build,
            "channel": "stable",
            "rollout": 100,
            "release_notes": format!("demo {version}"),
            "artifact": {
                "url": "payload",
                "size": 0,
                "sha256": tree_hash,
                "install_mode": "tree"
            }
        });
        self.seal_manifest(&manifest);
    }

    fn publish_file(&self, version: &str, build: u64) {
        let payload = self.feed.join("demo-app");
        copy_app(&demo_app(), &payload);
        let size = fs::metadata(&payload).unwrap().len();
        let hash = sha256_file(&payload).unwrap();
        let manifest = json!({
            "schema": 1,
            "product": "demo",
            "version": version,
            "build": build,
            "channel": "stable",
            "rollout": 100,
            "release_notes": format!("demo {version}"),
            "artifact": {
                "url": "demo-app",
                "size": size,
                "sha256": hash,
                "install_mode": "file"
            }
        });
        self.seal_manifest(&manifest);
    }

    fn publish_archive(&self, version: &str, build: u64) {
        let payload = self.feed.join("payload");
        if payload.exists() {
            fs::remove_dir_all(&payload).unwrap();
        }
        fs::create_dir_all(&payload).unwrap();
        copy_app(&demo_app(), &payload.join("demo-app"));
        fs::write(payload.join("version.txt"), format!("{version}\n")).unwrap();
        let tree_hash = sha256_tree(&payload).unwrap();

        let archive_path = self.feed.join("payload.tar.gz");
        let file = fs::File::create(&archive_path).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        builder
            .append_path_with_name(payload.join("demo-app"), "demo-app")
            .unwrap();
        builder
            .append_path_with_name(payload.join("version.txt"), "version.txt")
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let size = fs::metadata(&archive_path).unwrap().len();
        let expanded_size = fs::metadata(payload.join("demo-app")).unwrap().len()
            + fs::metadata(payload.join("version.txt")).unwrap().len();
        let manifest = json!({
            "schema": 1,
            "product": "demo",
            "version": version,
            "build": build,
            "channel": "stable",
            "rollout": 100,
            "release_notes": format!("demo {version}"),
            "artifact": {
                "url": "payload.tar.gz",
                "size": size,
                "sha256": tree_hash,
                "install_mode": "tree",
                "archive": true,
                "expanded_size": expanded_size,
            }
        });
        self.seal_manifest(&manifest);
    }

    fn publish_file_delta(&self, version: &str, build: u64, from: &[u8], target: &[u8]) {
        let patch = relayup_core::delta::create(from, target).unwrap();
        fs::write(self.feed.join("delta.rldp"), &patch).unwrap();
        let manifest = json!({
            "schema": 1,
            "product": "demo",
            "version": version,
            "build": build,
            "channel": "stable",
            "rollout": 100,
            "release_notes": format!("demo {version}"),
            "artifact": {
                "url": "payload-missing",
                "size": target.len(),
                "sha256": relayup_core::hash::sha256_bytes(target),
                "install_mode": "file",
                "deltas": [{
                    "format": "rldp2",
                    "url": "delta.rldp",
                    "from_sha256": relayup_core::hash::sha256_bytes(from),
                    "to_sha256": relayup_core::hash::sha256_bytes(target),
                    "size": patch.len(),
                }]
            }
        });
        self.seal_manifest(&manifest);
    }

    fn update(
        &self,
        old_version: &str,
        old_build: u64,
        mode: &str,
        sleep_ms: u64,
        wait: bool,
        failpoint: Option<&str>,
    ) -> Output {
        self.update_in(
            &self.work,
            old_version,
            old_build,
            mode,
            sleep_ms,
            wait,
            failpoint,
        )
    }

    fn update_command(&self, work: &Path, old_version: &str, old_build: u64) -> Command {
        self.update_command_with_health(work, old_version, old_build, 3000, 5000)
    }

    fn update_command_with_health(
        &self,
        work: &Path,
        old_version: &str,
        old_build: u64,
        health_timeout_ms: u64,
        health_grace_ms: u64,
    ) -> Command {
        let mut command = Command::new(relayup());
        command
            .arg("update")
            .args(["--product", "demo"])
            .args(["--work-root", work.to_str().unwrap()])
            .args(["--public-key", &self.spec])
            .args(["--feed", self.feed.to_str().unwrap()])
            .args(["--current-version", old_version])
            .args(["--current-build", &old_build.to_string()])
            .args(["--install-root", self.install.to_str().unwrap()])
            .args(["--relaunch-exe", "demo-app"])
            .args(["--updater", updater().to_str().unwrap()])
            .args(["--health-timeout-ms", &health_timeout_ms.to_string()])
            .args(["--health-grace-ms", &health_grace_ms.to_string()]);
        command
    }

    #[allow(clippy::too_many_arguments)]
    fn update_in(
        &self,
        work: &Path,
        old_version: &str,
        old_build: u64,
        mode: &str,
        sleep_ms: u64,
        wait: bool,
        failpoint: Option<&str>,
    ) -> Output {
        let mut command = self.update_command(work, old_version, old_build);
        push_relaunch_args(&mut command, mode, sleep_ms, &self.marker);
        if wait {
            // Generous so a loaded CI box (parallel tests, Windows process
            // startup) does not turn a healthy update into a timeout.
            command.args(["--wait", "--wait-timeout-ms", "60000"]);
        }
        if let Some(failpoint) = failpoint {
            command.env("RELAYUP_FAILPOINT", failpoint);
        }
        command.output().unwrap()
    }

    /// Starts a detached update whose updater pauses at `hold` and writes
    /// `marker`, so the test can terminate it with a real TerminateProcess or
    /// SIGKILL instead of an in-process abort. Output is redirected to files:
    /// `Command::output()` would block until the paused grandchild closes its
    /// inherited pipes.
    fn update_with_hold(&self, hold: &str, marker: &Path, hold_ms: u64) -> Value {
        let mut command = self.update_command(&self.work, "1.0.0", 1);
        push_relaunch_args(&mut command, "ready", 0, &self.marker);
        command
            .env("RELAYUP_HOLD_FAILPOINT", hold)
            .env("RELAYUP_HOLD_MARKER", marker)
            .env("RELAYUP_HOLD_MS", hold_ms.to_string());
        let stdout_path = self.root.join("hold-stdout.json");
        let stderr_path = self.root.join("hold-stderr.log");
        let stdout = fs::File::create(&stdout_path).unwrap();
        let stderr = fs::File::create(&stderr_path).unwrap();
        let status = command.stdout(stdout).stderr(stderr).status().unwrap();
        assert!(
            status.success(),
            "stderr={}",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
        serde_json::from_slice(&fs::read(&stdout_path).unwrap()).unwrap()
    }

    /// Runs an update whose detached updater is replaced by `exe`, so tests can
    /// make the updater die at startup and inspect the recorded diagnostics.
    fn update_with_updater(&self, exe: &Path, old_version: &str, old_build: u64) -> Output {
        let mut command = Command::new(relayup());
        command
            .arg("update")
            .args(["--product", "demo"])
            .args(["--work-root", self.work.to_str().unwrap()])
            .args(["--public-key", &self.spec])
            .args(["--feed", self.feed.to_str().unwrap()])
            .args(["--current-version", old_version])
            .args(["--current-build", &old_build.to_string()])
            .args(["--install-root", self.install.to_str().unwrap()])
            .args(["--relaunch-exe", "demo-app"])
            .args(["--updater", exe.to_str().unwrap()])
            .args(["--health-timeout-ms", "3000"])
            .args(["--health-grace-ms", "5000"])
            .args(["--wait", "--wait-timeout-ms", "60000"]);
        push_relaunch_args(&mut command, "ready", 0, &self.marker);
        command.output().unwrap()
    }

    fn update_with_preserve(
        &self,
        old_version: &str,
        old_build: u64,
        mode: &str,
        preserve: &[&str],
        wait: bool,
    ) -> Output {
        let mut command = self.update_command(&self.work, old_version, old_build);
        push_relaunch_args(&mut command, mode, 0, &self.marker);
        for relative in preserve {
            command.args(["--preserve", relative]);
        }
        if wait {
            command.args(["--wait", "--wait-timeout-ms", "60000"]);
        }
        command.output().unwrap()
    }

    fn recover_with_preserve(&self, journal_path: &Path, mode: &str, preserve: &[&str]) -> Output {
        let mut command = Command::new(relayup());
        command
            .arg("recover")
            .args(["--journal", journal_path.to_str().unwrap()])
            .args(["--product", "demo"])
            .args(["--work-root", self.work.to_str().unwrap()])
            .args(["--public-key", &self.spec])
            .args(["--install-root", self.install.to_str().unwrap()])
            .args(["--relaunch-exe", "demo-app"])
            .args(["--health-timeout-ms", "3000"])
            .args(["--health-grace-ms", "5000"]);
        for relative in preserve {
            command.args(["--preserve", relative]);
        }
        push_relaunch_args(&mut command, mode, 0, &self.marker);
        command.output().unwrap()
    }

    fn recover(&self, journal_path: &Path, mode: &str) {
        let mut command = Command::new(relayup());
        command
            .arg("recover")
            .args(["--journal", journal_path.to_str().unwrap()])
            .args(["--product", "demo"])
            .args(["--work-root", self.work.to_str().unwrap()])
            .args(["--public-key", &self.spec])
            .args(["--install-root", self.install.to_str().unwrap()])
            .args(["--relaunch-exe", "demo-app"])
            .args(["--health-timeout-ms", "3000"])
            .args(["--health-grace-ms", "5000"]);
        push_relaunch_args(&mut command, mode, 0, &self.marker);
        run_ok(&mut command);
    }

    fn journal_path(&self) -> PathBuf {
        Self::journal_path_in(&self.work)
    }

    fn journal_path_in(work: &Path) -> PathBuf {
        let mut journals: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(work)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| name.starts_with("journal-") && name.ends_with(".json"))
                    .unwrap_or(false)
            })
            .map(|path| {
                let modified = fs::metadata(&path)
                    .and_then(|meta| meta.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                (modified, path)
            })
            .collect();
        journals.sort();
        assert!(!journals.is_empty(), "expected a handoff journal");
        journals.pop().unwrap().1
    }

    fn journal(&self) -> Journal {
        journal::read(&self.journal_path()).unwrap()
    }

    /// Windows keeps the relaunched executable locked until it exits. Tests
    /// that update twice (or replace an already relaunched app) wait here so a
    /// fast parallel run cannot race the process teardown.
    fn wait_for_relaunched_child(&self) {
        let child_pid = self.journal().child_pid;
        if child_pid == 0 {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && relayup_core::process::is_alive(child_pid as u32) {
            std::thread::sleep(Duration::from_millis(20));
        }
        #[cfg(windows)]
        if relayup_core::process::is_alive(child_pid as u32) {
            let _ = std::process::Command::new("taskkill")
                .args(["/PID", &child_pid.to_string(), "/F"])
                .status();
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    fn launch_records(&self) -> Vec<Vec<String>> {
        if !self.launches.exists() {
            return Vec::new();
        }
        fs::read_to_string(&self.launches)
            .unwrap()
            .lines()
            .map(|line| line.split('|').map(str::to_string).collect())
            .collect()
    }

    fn wait_for_launch_count(&self, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && self.launch_records().len() < expected {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(self.launch_records().len(), expected);
    }

    /// Swap directory for one handoff. Its name carries the handoff nonce, so
    /// it is discovered by prefix instead of being reconstructed.
    fn transaction_dir(&self, update_id: &str) -> PathBuf {
        let prefix = format!(".relayup-rs-demo-{update_id}-");
        [&self.work, &self.root]
            .into_iter()
            .flat_map(|directory| fs::read_dir(directory).into_iter().flatten())
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| name.starts_with(&prefix))
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| panic!("transaction directory for {update_id} not found"))
    }

    fn journal_in(work: &Path) -> Journal {
        journal::read(&Self::journal_path_in(work)).unwrap()
    }

    fn installed_version(&self) -> String {
        fs::read_to_string(self.install.join("version.txt"))
            .unwrap()
            .trim()
            .to_string()
    }
}

fn push_relaunch_args(command: &mut Command, mode: &str, sleep_ms: u64, marker: &Path) {
    let sleep = sleep_ms.to_string();
    let manifest_path = marker
        .parent()
        .expect("fixture root")
        .join("feed/manifest.payload.json");
    let target_build = fs::read(manifest_path)
        .ok()
        .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
        .and_then(|manifest| manifest["build"].as_u64())
        .unwrap_or(2);
    let health_build = target_build.to_string();
    for arg in [
        "--version",
        "9.9.9",
        "--build",
        "99",
        "--health-build",
        health_build.as_str(),
        "--health-mode",
        mode,
        "--sleep-ms",
        sleep.as_str(),
        "--marker",
        marker.to_str().unwrap(),
    ] {
        command.args(["--relaunch-arg", arg]);
    }
    let launch_log = marker.with_file_name("launches.txt");
    command.args(["--relaunch-arg", "--launch-log"]);
    command.args(["--relaunch-arg", launch_log.to_str().unwrap()]);
}

fn copy_app(src: &Path, dst: &Path) {
    fs::copy(src, dst).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn run_ok(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command failed: {command:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn wait_for_process_exit(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if !process::is_alive(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("updater process {pid} did not exit");
}

fn wait_for_journal_terminal(fixture: &Fixture) -> Journal {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let journal = fixture.journal();
        if matches!(
            journal.state,
            JournalState::Committed | JournalState::RolledBack
        ) {
            return journal;
        }
        assert!(
            Instant::now() < deadline,
            "journal did not reach terminal state"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_updater_lock(work: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match relayup_core::lock::InstanceLock::acquire(work.join("updater.lock")) {
            Ok(_) => return,
            Err(error) if error.code == relayup_core::error::ErrorCode::AlreadyRunning => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("failed to probe updater lock: {error}"),
        }
    }
    panic!("updater did not release its lock in time");
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("{} was not created in time", path.display());
}

fn journal_path_from_handoff(output: &Output) -> (String, PathBuf) {
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    let update_id = value["update_id"].as_str().unwrap().to_string();
    let journal = PathBuf::from(value["journal"].as_str().unwrap());
    (update_id, journal)
}

#[test]
fn end_to_end_commit_with_health_ready() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    // journal 必须记录来源版本，供回滚排障；此前 C++ 侧恒为空/0。
    assert_eq!(journal.from_version, "1.0.0");
    assert_eq!(journal.from_build, 1);
    assert_eq!(fixture.installed_version(), "2.0.0");
    assert_eq!(
        fs::read_to_string(&fixture.marker).unwrap().trim(),
        "9.9.9\n99"
    );
}

/// 日期式 build 号必须全链路保留，不能被截断成 32 位。
#[test]
fn large_build_numbers_survive_the_full_chain() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    const TARGET: u64 = 202_612_011_501;
    fixture.publish("2.0.0", TARGET);

    let output = fixture.update("1.0.0", TARGET - 1, "ready", 0, true, None);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    assert_eq!(journal.from_build, TARGET - 1);
    assert_eq!(journal.to_build, TARGET);
    assert_eq!(journal.to_version, "2.0.0");
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[test]
fn health_failure_rolls_back_to_the_old_tree() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    fixture.update("1.0.0", 1, "ready", 0, true, None);
    fixture.wait_for_relaunched_child();
    assert_eq!(fixture.installed_version(), "2.0.0");

    let old_hash = sha256_tree(&fixture.install).unwrap();
    fixture.publish("3.0.0", 3);
    let output = fixture.update("2.0.0", 2, "failure", 0, true, None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::RolledBack);
    assert_eq!(fixture.installed_version(), "2.0.0");
    assert_eq!(sha256_tree(&fixture.install).unwrap(), old_hash);
    assert_eq!(
        fs::read_to_string(&fixture.marker).unwrap().trim(),
        "9.9.9\n99"
    );
    fixture.wait_for_launch_count(3);
    let launches = fixture.launch_records();
    assert!(!launches[0][3].is_empty());
    assert_eq!(launches[1][3], fixture.journal().update_id);
    assert_eq!(launches[1][4..6], ["1", "1"]);
    assert_eq!(launches[1][6], "3.0.0");
    assert_eq!(launches[2][6], "2.0.0");
    assert_eq!(launches[2][3], "");
    assert_eq!(launches[2][4..6], ["0", "0"]);

    let journal_path = fixture.journal_path();
    fixture.recover(&journal_path, "ready");
    assert_eq!(fixture.launch_records().len(), 3);
}

#[test]
fn swap_failure_restores_and_relaunches_the_old_tree() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let hold_marker = fixture.root.join("after-old-move.marker");
    let handoff = fixture.update_with_hold("after_install_to_old", &hold_marker, 5_000);
    let journal_path = PathBuf::from(handoff["journal"].as_str().unwrap());
    wait_for_file(&hold_marker, Duration::from_secs(10));

    let journal = journal::read(&journal_path).unwrap();
    let tx = fixture.transaction_dir(&journal.update_id);
    assert!(tx.join("old").exists());
    fs::remove_dir_all(tx.join("new")).unwrap();

    let journal = wait_for_journal_terminal(&fixture);
    assert_eq!(journal.state, JournalState::RolledBack);
    assert_eq!(fixture.installed_version(), "1.0.0");
    fixture.wait_for_launch_count(1);
    let launches = fixture.launch_records();
    assert_eq!(launches[0][6], "1.0.0");
    assert_eq!(launches[0][3], "");

    fixture.recover(&journal_path, "ready");
    assert_eq!(fixture.launch_records().len(), 1);
}

#[test]
fn old_relaunch_failure_keeps_rolled_back_and_terminal_recovery_is_idempotent() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let hold_marker = fixture.root.join("after-old-move-for-missing-exe.marker");
    let handoff = fixture.update_with_hold("after_install_to_old", &hold_marker, 5_000);
    let journal_path = PathBuf::from(handoff["journal"].as_str().unwrap());
    wait_for_file(&hold_marker, Duration::from_secs(10));

    let journal = journal::read(&journal_path).unwrap();
    let tx = fixture.transaction_dir(&journal.update_id);
    fs::remove_dir_all(tx.join("new")).unwrap();
    // Modify the backup while the updater is paused before either rollback
    // rename. The restored old tree then deterministically lacks its launcher.
    fs::remove_file(tx.join("old/demo-app")).unwrap();

    let journal = wait_for_journal_terminal(&fixture);
    assert_eq!(journal.state, JournalState::RolledBack);
    assert!(fixture.install.join("version.txt").exists());
    assert!(!fixture.launches.exists());

    let before = fs::read_to_string(&journal_path).unwrap();
    fixture.recover(&journal_path, "ready");
    let after = fs::read_to_string(&journal_path).unwrap();
    assert_eq!(before, after);
    assert!(!fixture.launches.exists());
}

#[test]
fn rollback_recovery_after_renames_relaunches_old_once() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(output.status.success());
    fixture.wait_for_relaunched_child();
    let journal_path = fixture.journal_path();
    let mut journal = fixture.journal();
    let tx = fixture.transaction_dir(&journal.update_id);

    // Simulate death after install->rejected and old->install, but before the
    // rolled_back journal value became durable.
    fs::rename(&fixture.install, tx.join("rejected")).unwrap();
    fs::create_dir_all(&fixture.install).unwrap();
    copy_app(&demo_app(), &fixture.install.join("demo-app"));
    fs::write(fixture.install.join("version.txt"), "1.0.0\n").unwrap();
    journal.state = JournalState::RollbackPending;
    journal.health_passed = false;
    journal.child_pid = 0;
    journal.child_start_id.clear();
    journal::write(&journal, &journal_path).unwrap();
    journal::write(&journal, &tx.join("journal/journal.json")).unwrap();

    fixture.recover(&journal_path, "ready");
    assert_eq!(fixture.journal().state, JournalState::RolledBack);
    fixture.wait_for_launch_count(2);
    let launches = fixture.launch_records();
    assert_eq!(launches[1][6], "1.0.0");
    assert_eq!(launches[1][3], "");

    fixture.recover(&journal_path, "ready");
    assert_eq!(fixture.launch_records().len(), 2);
}

/// First install has no `old` entity. A health failure must keep the new
/// entity in place and terminate the journal, instead of moving it to
/// `rejected` and leaving an empty install root stuck in `rollback_pending`.
#[test]
fn first_install_health_failure_keeps_the_new_entity_and_terminates() {
    let fixture = Fixture::new();
    fixture.publish_file("2.0.0", 2);

    let output = fixture.update("1.0.0", 1, "failure", 0, true, None);
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::RolledBack);
    assert!(!journal.health_passed);
    assert!(
        fixture.install.join("demo-app").exists(),
        "first-install failure must keep the new entity"
    );
    assert_eq!(
        fs::read_dir(&fixture.install).unwrap().count(),
        1,
        "install root should contain only the preserved entity"
    );
    fixture.wait_for_launch_count(1);
    assert_eq!(fixture.launch_records()[0][6], "");
}

#[test]
fn health_timeout_waits_then_rolls_back() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    fixture.update("1.0.0", 1, "ready", 0, true, None);

    fixture.publish("3.0.0", 3);
    let mut command = Command::new(relayup());
    command
        .arg("update")
        .args(["--product", "demo"])
        .args(["--work-root", fixture.work.to_str().unwrap()])
        .args(["--public-key", &fixture.spec])
        .args(["--feed", fixture.feed.to_str().unwrap()])
        .args(["--current-version", "2.0.0"])
        .args(["--current-build", "2"])
        .args(["--install-root", fixture.install.to_str().unwrap()])
        .args(["--relaunch-exe", "demo-app"])
        .args(["--updater", updater().to_str().unwrap()])
        .args(["--health-timeout-ms", "500"])
        .args(["--health-grace-ms", "5000"])
        .args(["--wait", "--wait-timeout-ms", "20000"]);
    push_relaunch_args(&mut command, "timeout", 200, &fixture.marker);
    let output = run_ok(&mut command);
    assert!(output.status.success());

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::RolledBack);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[test]
fn crash_between_renames_recovers_forward_and_commits() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let output = fixture.update("1.0.0", 1, "ready", 0, false, Some("after_install_to_old"));
    let (update_id, journal_path) = journal_path_from_handoff(&output);
    wait_for_process_exit(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["updater_pid"]
            .as_u64()
            .unwrap() as u32,
    );

    let crashed = journal::read(&journal_path).unwrap();
    assert_eq!(crashed.state, JournalState::Applying);
    assert!(!fixture.install.exists(), "install tree is mid-swap");
    let tx = fixture.transaction_dir(&update_id);
    assert!(tx.join("old").exists());
    assert!(tx.join("new").exists());

    fixture.recover(&journal_path, "ready");
    let recovered = fixture.journal();
    assert_eq!(recovered.state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
    assert!(!tx.join("new").exists());
}

#[test]
fn crash_after_swap_recovers_forward_and_commits() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let output = fixture.update("1.0.0", 1, "ready", 0, false, Some("after_new_to_install"));
    let (_update_id, journal_path) = journal_path_from_handoff(&output);
    wait_for_process_exit(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["updater_pid"]
            .as_u64()
            .unwrap() as u32,
    );

    let crashed = journal::read(&journal_path).unwrap();
    assert_eq!(crashed.state, JournalState::Applying);
    assert_eq!(fixture.installed_version(), "2.0.0");

    fixture.recover(&journal_path, "ready");
    let recovered = fixture.journal();
    assert_eq!(recovered.state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

/// A real external termination (TerminateProcess / SIGKILL) between the two
/// renames must recover exactly like the in-process abort failpoint, and the
/// killed updater must not leave handles that block transaction cleanup.
#[test]
fn real_process_termination_between_renames_recovers() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let marker = fixture.root.join("hold-after-install-to-old");
    let value = fixture.update_with_hold("after_install_to_old", &marker, 30_000);
    let update_id = value["update_id"].as_str().unwrap().to_string();
    let journal_path = PathBuf::from(value["journal"].as_str().unwrap());
    let pid = value["updater_pid"].as_u64().unwrap() as u32;
    wait_for_file(&marker, Duration::from_secs(10));

    let tx = fixture.transaction_dir(&update_id);
    let entries = || {
        fs::read_dir(&tx)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect::<Vec<_>>()
    };
    assert!(tx.join("old").exists(), "tx entries: {:?}", entries());
    assert!(tx.join("new").exists(), "tx entries: {:?}", entries());
    assert!(!fixture.install.exists(), "install tree is mid-swap");

    process::terminate(pid).unwrap();
    wait_for_process_exit(pid);

    let crashed = journal::read(&journal_path).unwrap();
    assert_eq!(crashed.state, JournalState::Applying);

    fixture.recover(&journal_path, "ready");
    let recovered = fixture.journal();
    assert_eq!(recovered.state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
    relayup_core::fsutil::remove_any(&tx).unwrap();
}

#[test]
fn supervisor_crash_reconnects_existing_new_child_without_relaunching_it() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let mut cli = {
        let mut command =
            fixture.update_command_with_health(&fixture.work, "1.0.0", 1, 30_000, 1_000);
        push_relaunch_args(&mut command, "ready", 15_000, &fixture.marker);
        command
            .args(["--relaunch-arg", "--ready-delay-ms"])
            .args(["--relaunch-arg", "10000"]);
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let receipt = {
        use std::io::BufRead;
        let stdout = cli.stdout.take().unwrap();
        let reader = std::io::BufReader::new(stdout);
        let mut receipt = None;
        for line in reader.lines() {
            let line = line.unwrap();
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                if value.get("updater_pid").is_some() {
                    receipt = Some(value);
                    break;
                }
            }
        }
        receipt.expect("hand-off receipt with updater_pid")
    };
    let updater_pid = receipt["updater_pid"].as_u64().unwrap() as u32;
    let updater_log = PathBuf::from(receipt["updater_log"].as_str().unwrap());
    let handoff_path = PathBuf::from(receipt["journal"].as_str().unwrap());
    let handoff = journal::read(&handoff_path).unwrap();
    let journal_path = fixture
        .work
        .join(format!(
            ".relayup-rs-demo-{}-{}",
            handoff.update_id, handoff.health_nonce
        ))
        .join("journal")
        .join("journal.json");
    let mirror_deadline = Instant::now() + Duration::from_secs(10);
    while !journal_path.is_file() && Instant::now() < mirror_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        journal_path.is_file(),
        "mirror missing: {}",
        journal_path.display()
    );

    wait_for_file(&fixture.launches, Duration::from_secs(10));

    // The CLI starts and monitors the detached updater. Kill that updater, not
    // the child, so the handoff remains in health_wait and the demo stays alive.
    let deadline = Instant::now() + Duration::from_secs(10);
    let app_pid = loop {
        let latest = journal::read(&journal_path).unwrap();
        if latest.child_pid != 0 && latest.state == JournalState::HealthWait {
            break latest.child_pid as u32;
        }
        if Instant::now() >= deadline {
            panic!(
                "journal did not reach health_wait: {latest:?}\nchild_alive={}\nupdater_log={}",
                process::is_alive(latest.child_pid as u32),
                fs::read_to_string(&updater_log).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    process::terminate(updater_pid).unwrap();
    wait_for_process_exit(updater_pid);

    let output = {
        let mut recover = Command::new(relayup());
        recover
            .arg("recover")
            .args(["--journal", journal_path.to_str().unwrap()])
            .args(["--product", "demo"])
            .args(["--work-root", fixture.work.to_str().unwrap()])
            .args(["--public-key", &fixture.spec])
            .args(["--install-root", fixture.install.to_str().unwrap()])
            .args(["--relaunch-exe", "demo-app"])
            .args(["--health-timeout-ms", "10000"])
            .args(["--health-grace-ms", "5000"]);
        push_relaunch_args(&mut recover, "ready", 0, &fixture.marker);
        recover.output().unwrap()
    };
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fixture.launch_records().len(), 1);
    assert_eq!(
        journal::read(&journal_path).unwrap().state,
        JournalState::Committed
    );
    let recovered = journal::read(&journal_path).unwrap();
    assert_eq!(recovered.child_pid, u64::from(app_pid));
    assert!(!recovered.child_start_id.is_empty());
    assert_eq!(recovered.recovery_count, 2);
    assert_eq!(fixture.installed_version(), "2.0.0");
    let _ = cli.kill();
    let _ = cli.wait();
}

/// Holding the installed executable open without sharing must surface a
/// FileLocked failure, leave the install usable, and allow recovery plus a
/// retry once the handle is released.
#[cfg(windows)]
#[test]
fn locked_install_entity_fails_and_recovers_without_corruption() {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};

    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let install = fixture.install.join("demo-app");
    let path: Vec<u16> = install
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        handle,
        INVALID_HANDLE_VALUE,
        "failed to lock {}",
        install.display()
    );

    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        !output.status.success(),
        "unexpected success: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to move install entity to old"),
        "{stderr}"
    );

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::RolledBack);
    let failure = journal.updater_failure.expect("updater failure recorded");
    assert!(
        failure
            .stderr_tail
            .contains("failed to move install entity to old"),
        "{}",
        failure.stderr_tail
    );
    assert_eq!(fixture.installed_version(), "1.0.0");

    unsafe { CloseHandle(handle) };
    fixture.recover(&fixture.journal_path(), "ready");
    assert_eq!(fixture.journal().state, JournalState::RolledBack);
    assert_eq!(fixture.installed_version(), "1.0.0");

    let retry = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(fixture.journal().state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[test]
fn archive_feed_update_commits() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish_archive("2.0.0", 2);

    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[cfg(unix)]
#[test]
fn tree_payload_preserves_safe_relative_symlinks() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish_with_link("2.0.0", 2);

    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fixture.journal().state, JournalState::Committed);
    let link = fixture.install.join("demo-app-link");
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "safe relative symlink must be preserved"
    );
    assert_eq!(
        fs::read(&link).unwrap(),
        fs::read(fixture.install.join("demo-app")).unwrap()
    );
}

#[test]
fn file_delta_update_commits_without_a_full_payload() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    let old = fs::read(fixture.install.join("demo-app")).unwrap();
    let mut target = old.clone();
    target.extend_from_slice(b"\nRLDP2-DELTA-MARKER\n");
    fixture.publish_file_delta("2.0.0", 2, &old, &target);

    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    assert_eq!(fs::read(fixture.install.join("demo-app")).unwrap(), target);
}

fn helper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_relayup-helper"))
}

fn boot_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_relayup-boot"))
}

fn policy_args(command: &mut Command, fixture: &Fixture) {
    command
        .args(["--product", "demo"])
        .args(["--install-root", fixture.install.to_str().unwrap()])
        .args(["--work-root", fixture.work.to_str().unwrap()])
        .args(["--public-key", &fixture.spec])
        .args(["--relaunch-exe", "demo-app"]);
}

#[cfg(unix)]
#[test]
fn privileged_helper_applies_the_handoff() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let socket = fixture.root.join("helper.sock");
    let config_path = fixture.root.join("helper.json");
    let uid = unsafe { libc::geteuid() };
    let relaunch_args = vec![
        "--version".to_string(),
        "9.9.9".to_string(),
        "--build".to_string(),
        "99".to_string(),
        "--health-build".to_string(),
        "2".to_string(),
        "--health-mode".to_string(),
        "ready".to_string(),
        "--sleep-ms".to_string(),
        "0".to_string(),
        "--marker".to_string(),
        fixture.marker.to_string_lossy().into_owned(),
    ];
    let config = json!({
        "schema": 1,
        "socket_path": socket,
        "allowed_uid": uid,
        "product": "demo",
        "install_root": fixture.install,
        "work_root": fixture.work,
        "relaunch_exe": "demo-app",
        "relaunch_args": relaunch_args,
        "manifest_public_keys": [fixture.spec],
        "health_timeout_ms": 3000,
        "health_grace_ms": 5000,
    });
    fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut helper = Command::new(helper_bin())
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--allow-insecure-config-owner",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "helper socket did not appear");
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut command = Command::new(relayup());
    command.arg("update");
    policy_args(&mut command, &fixture);
    command
        .args(["--feed", fixture.feed.to_str().unwrap()])
        .args(["--current-version", "1.0.0", "--current-build", "1"])
        .args(["--helper-socket", socket.to_str().unwrap()])
        .args(["--health-timeout-ms", "3000"])
        .args(["--health-grace-ms", "5000"])
        .args(["--wait", "--wait-timeout-ms", "20000"]);
    let output = command.output().unwrap();
    let _ = helper.kill();
    let _ = helper.wait();
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[cfg(windows)]
#[test]
#[ignore = "requires an elevated Administrator token; run explicitly with --ignored"]
fn privileged_helper_applies_the_handoff_over_a_named_pipe() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pipe = format!(r"\\.\pipe\relayup-e2e-{}-{unique}", std::process::id());
    let config_path = fixture.root.join("helper.json");
    let relaunch_args = vec![
        "--version".to_string(),
        "9.9.9".to_string(),
        "--build".to_string(),
        "99".to_string(),
        "--health-build".to_string(),
        "2".to_string(),
        "--health-mode".to_string(),
        "ready".to_string(),
        "--sleep-ms".to_string(),
        "0".to_string(),
        "--marker".to_string(),
        fixture.marker.to_string_lossy().into_owned(),
    ];
    let config = json!({
        "schema": 1,
        "socket_path": pipe,
        "allowed_uid": 0,
        "allowed_account": std::env::var("USERNAME").unwrap_or_default(),
        "product": "demo",
        "install_root": fixture.install,
        "work_root": fixture.work,
        "relaunch_exe": "demo-app",
        "relaunch_args": relaunch_args,
        "manifest_public_keys": [fixture.spec],
        "health_timeout_ms": 3000,
        "health_grace_ms": 5000,
    });
    fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();

    let mut helper = Command::new(helper_bin())
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--allow-insecure-config-owner",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The helper creates its first pipe instance during startup; give it a
    // moment instead of polling the pipe, which would consume the connection.
    std::thread::sleep(Duration::from_millis(1000));

    let mut command = Command::new(relayup());
    command.arg("update");
    policy_args(&mut command, &fixture);
    command
        .args(["--feed", fixture.feed.to_str().unwrap()])
        .args(["--current-version", "1.0.0", "--current-build", "1"])
        .args(["--helper-socket", pipe.as_str()])
        .args(["--health-timeout-ms", "3000"])
        .args(["--health-grace-ms", "5000"])
        .args(["--wait", "--wait-timeout-ms", "20000"]);

    let output = command.output().unwrap();
    let _ = helper.kill();
    let helper_output = helper.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "helper stderr={}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&helper_output.stderr),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

/// Regression: a second run of the same feed with a fresh work root must not
/// reuse the previous run's committed transaction mirror. Before the handoff
/// nonce became part of the transaction root, `Transaction::open` loaded that
/// stale terminal journal, `apply_journal` returned immediately without
/// writing the new handoff, and `--wait` timed out with `prepared`.
#[test]
fn update_in_a_new_work_root_does_not_hit_a_stale_transaction_mirror() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let first = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        first.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(fixture.journal().state, JournalState::Committed);

    // Windows keeps the relaunched executable locked until it exits; give the
    // health-ready demo app a moment before staging the second update.
    fixture.wait_for_relaunched_child();

    let work2 = fixture.root.join("work2");
    fs::create_dir_all(&work2).unwrap();
    let second = fixture.update_in(&work2, "1.0.0", 1, "ready", 0, true, None);
    assert!(
        second.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&second.stderr)
    );

    let journal = Fixture::journal_in(&work2);
    assert_eq!(journal.state, JournalState::Committed);
    assert!(journal.revision > 0, "the new handoff was never advanced");
    assert_eq!(fixture.installed_version(), "2.0.0");
}

/// The detached updater keeps its stdio detached, so its stderr is redirected
/// to a log file. When it dies right after the handoff, the exit code and a
/// bounded stderr tail must land in the journal and in the `--wait` error.
#[test]
fn failed_detached_updater_is_recorded_in_the_journal_and_the_wait_error() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    // The demo app rejects the updater's `apply ...` arguments with clap's
    // exit code 2, which is exactly "the updater died at startup".
    let output = fixture.update_with_updater(&demo_app(), "1.0.0", 1);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("did not reach a terminal state"),
        "{stderr}"
    );
    assert!(stderr.contains("updater exited with code"), "{stderr}");
    assert!(stderr.contains("unexpected argument"), "{stderr}");

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Prepared);
    let failure = journal
        .updater_failure
        .expect("journal records the failed handoff");
    assert_eq!(failure.exit_code, Some(2));
    assert!(
        failure.stderr_tail.contains("unexpected argument"),
        "{}",
        failure.stderr_tail
    );
    assert!(Path::new(&failure.log_path).exists());
    assert_eq!(fixture.installed_version(), "1.0.0");
}

#[test]
fn boot_recovers_the_newest_pending_journal() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);

    let output = fixture.update("1.0.0", 1, "ready", 0, false, Some("after_install_to_old"));
    let (_update_id, journal_path) = journal_path_from_handoff(&output);
    wait_for_process_exit(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["updater_pid"]
            .as_u64()
            .unwrap() as u32,
    );
    assert!(!fixture.install.exists(), "install tree is mid-swap");
    let mut foreign = journal::read(&journal_path).unwrap();
    foreign.product = "another-product".into();
    foreign.update_id = journal::derive_update_id(
        &foreign.product,
        &foreign.manifest_raw,
        &foreign.manifest_signature,
    );
    journal::write(&foreign, &fixture.work.join("journal-foreign.json")).unwrap();

    let mut command = Command::new(boot_bin());
    command.arg("--recover-pending");
    policy_args(&mut command, &fixture);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    let output = run_ok(&mut command);
    let scan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(scan["attempted"], 1);
    assert_eq!(scan["recovered"], 1);

    let journal = journal::read(&journal_path).unwrap();
    assert_eq!(journal.state, JournalState::Committed);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[test]
fn pending_scan_keeps_same_update_id_transactions_distinct_and_counts_corruption() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(output.status.success());
    let original = fixture.journal();
    assert_eq!(original.state, JournalState::Committed);
    wait_for_updater_lock(&fixture.work);

    for nonce in ["scan-nonce-a", "scan-nonce-b"] {
        let mut candidate = original.clone();
        candidate.health_nonce = nonce.to_string();
        candidate.state = JournalState::RolledBack;
        let root = fixture
            .work
            .join(format!(".relayup-rs-demo-{}-{nonce}", candidate.update_id));
        journal::write(&candidate, &root.join("journal/journal.json")).unwrap();
    }

    let scan = |expect_success: bool| {
        let mut command = Command::new(boot_bin());
        command.arg("--recover-pending");
        policy_args(&mut command, &fixture);
        push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
        let output = command.output().unwrap();
        assert_eq!(output.status.success(), expect_success);
        if expect_success {
            serde_json::from_slice::<Value>(&output.stdout).unwrap()
        } else {
            let error: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert!(error["message"]
                .as_str()
                .unwrap()
                .contains("共 1 个 pending 事务恢复失败"));
            Value::Null
        }
    };
    let first = scan(true);
    assert_eq!(first["discovered"], 3, "original plus two nonces");
    assert_eq!(first["attempted"], 1, "committed cleanup is retried");
    assert_eq!(first["recovered"], 1);
    assert_eq!(first["already_terminal"], 2);

    let broken = fixture
        .work
        .join(".relayup-rs-demo-corrupt/journal/journal.json");
    fs::create_dir_all(broken.parent().unwrap()).unwrap();
    fs::write(&broken, b"{broken json").unwrap();
    scan(false);
}

#[test]
fn pending_scan_retries_preserved_source_cleanup_for_committed_journal() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fs::write(fixture.install.join("settings.json"), b"original").unwrap();
    fixture.publish("2.0.0", 2);
    let output = fixture.update_with_preserve("1.0.0", 1, "ready", &["settings.json"], true);
    assert!(output.status.success());
    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    wait_for_updater_lock(&fixture.work);
    let tx = fixture.transaction_dir(&journal.update_id);
    let old_source = tx.join("old/settings.json");
    assert!(!old_source.exists());

    // Simulate a process death after the committed bit was durable but before
    // this best-effort source removal. keep_backups=1 leaves `old/` in place.
    fs::write(&old_source, b"original").unwrap();
    let mut command = Command::new(boot_bin());
    command.arg("--recover-pending");
    policy_args(&mut command, &fixture);
    command.args(["--preserve", "settings.json"]);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    let output = run_ok(&mut command);
    let scan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(scan["attempted"], 1);
    assert_eq!(scan["recovered"], 1);
    assert!(!old_source.exists());
}

#[test]
fn preserved_file_and_directory_survive_commit_and_replace_package_items() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fs::create_dir_all(fixture.install.join("data/cache/deep")).unwrap();
    fs::write(fixture.install.join("data/user.db"), b"original-db").unwrap();
    fs::write(fixture.install.join("data/readonly.db"), b"readonly-db").unwrap();
    fs::write(
        fixture.install.join("data/cache/deep/cache.db"),
        b"cache-db",
    )
    .unwrap();
    fs::write(fixture.install.join("settings.json"), b"original-settings").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(fixture.install.join("data"))
            .unwrap()
            .permissions();
        permissions.set_mode(0o555);
        fs::set_permissions(fixture.install.join("data"), permissions).unwrap();
        fs::set_permissions(
            fixture.install.join("data/cache"),
            fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        fs::set_permissions(
            fixture.install.join("data/cache/deep"),
            fs::Permissions::from_mode(0o555),
        )
        .unwrap();
    }
    fixture.publish("2.0.0", 2);
    // Package-provided names must yield to preserved user data.
    fs::create_dir_all(fixture.feed.join("payload/data")).unwrap();
    fs::write(fixture.feed.join("payload/data/user.db"), b"package-db").unwrap();
    fs::write(
        fixture.feed.join("payload/settings.json"),
        b"package-settings",
    )
    .unwrap();
    let tree_hash = sha256_tree(&fixture.feed.join("payload")).unwrap();
    let manifest_path = fixture.feed.join("manifest.payload.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest["artifact"]["sha256"] = json!(tree_hash);
    fixture.seal_manifest(&manifest);

    let output = fixture.update_with_preserve(
        "1.0.0",
        1,
        "ready",
        &["data/user.db", "data", "settings.json"],
        true,
    );
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture.installed_version(),
        "2.0.0",
        "journal={:?} stderr={}",
        fixture.journal(),
        fs::read_to_string(
            fixture
                .work
                .join(format!("updater-{}.log", fixture.journal().update_id))
        )
        .unwrap_or_default()
    );
    assert_eq!(
        fs::read(fixture.install.join("data/user.db")).unwrap(),
        b"original-db"
    );
    assert_eq!(
        fs::read(fixture.install.join("data/readonly.db")).unwrap(),
        b"readonly-db"
    );
    assert_eq!(
        fs::read(fixture.install.join("settings.json")).unwrap(),
        b"original-settings"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(fixture.install.join("data"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        assert_eq!(
            fs::metadata(fixture.install.join("data/cache"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o500
        );
        assert_eq!(
            fs::metadata(fixture.install.join("data/cache/deep"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
    }
    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    assert_eq!(journal.preserved_carried.len(), 3);
    wait_for_updater_lock(&fixture.work);
    let tx = fixture.transaction_dir(&journal.update_id);
    // A directory item is deleted at `old/data` as a whole; only the exact
    // file-item source has its own post-commit removal assertion here.
    assert!(!tx.join("old/settings.json").exists());
    if journal
        .preserved_paths
        .contains(&"data/user.db".to_string())
    {
        assert!(!tx.join("old/data/user.db").exists());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for relative in ["data/cache/deep", "data/cache", "data"] {
            let path = fixture.install.join(relative);
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }
    }
}

#[test]
fn preserved_data_is_restored_with_old_tree_after_health_failure() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fs::create_dir_all(fixture.install.join("data")).unwrap();
    fs::write(fixture.install.join("data/user.db"), b"original-db").unwrap();
    fixture.publish("2.0.0", 2);

    let output = fixture.update_with_preserve("1.0.0", 1, "failure", &["data/user.db"], true);
    assert!(output.status.success());
    assert_eq!(fixture.installed_version(), "1.0.0");
    assert_eq!(
        fs::read(fixture.install.join("data/user.db")).unwrap(),
        b"original-db"
    );
    assert_eq!(fixture.journal().state, JournalState::RolledBack);
}

#[test]
fn crash_after_first_preserve_copy_resumes_without_losing_data() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fs::create_dir_all(fixture.install.join("data")).unwrap();
    fs::write(fixture.install.join("data/user.db"), b"original-db").unwrap();
    fixture.publish("2.0.0", 2);

    let mut command = fixture.update_command(&fixture.work, "1.0.0", 1);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    command
        .args(["--preserve", "data/user.db"])
        .env("RELAYUP_FAILPOINT", "preserve-copy");
    let output = command.output().unwrap();
    assert!(output.status.success());
    let (update_id, journal_path) = journal_path_from_handoff(&output);
    let pid = serde_json::from_slice::<Value>(&output.stdout).unwrap()["updater_pid"]
        .as_u64()
        .unwrap() as u32;
    wait_for_process_exit(pid);

    let interrupted = journal::read(&journal_path).unwrap();
    assert_eq!(interrupted.state, JournalState::Applying);
    assert_eq!(interrupted.preserved_carried, ["data/user.db"]);
    let tx = fixture.transaction_dir(&update_id);
    assert!(tx.join("new/data/user.db.relayup-preserved").exists());
    assert!(!fixture.install.exists());

    let recovered = fixture.recover_with_preserve(&journal_path, "ready", &["data/user.db"]);
    assert!(
        recovered.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert_eq!(fixture.installed_version(), "2.0.0");
    assert_eq!(
        fs::read(fixture.install.join("data/user.db")).unwrap(),
        b"original-db"
    );
    assert_eq!(
        journal::read(&journal_path).unwrap().state,
        JournalState::Committed
    );
}

#[test]
fn lost_carried_scratch_and_landing_are_recopied_from_old() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fs::create_dir_all(fixture.install.join("data")).unwrap();
    fs::write(fixture.install.join("data/user.db"), b"original-db").unwrap();
    fixture.publish("2.0.0", 2);

    let mut command = fixture.update_command(&fixture.work, "1.0.0", 1);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    command
        .args(["--preserve", "data/user.db"])
        .env("RELAYUP_FAILPOINT", "preserve-copy");
    let output = command.output().unwrap();
    let (update_id, journal_path) = journal_path_from_handoff(&output);
    wait_for_process_exit(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["updater_pid"]
            .as_u64()
            .unwrap() as u32,
    );
    let tx = fixture.transaction_dir(&update_id);
    fs::remove_file(tx.join("new/data/user.db.relayup-preserved")).unwrap();

    let recovered = fixture.recover_with_preserve(&journal_path, "ready", &["data/user.db"]);
    assert!(
        recovered.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert_eq!(
        fs::read(fixture.install.join("data/user.db")).unwrap(),
        b"original-db"
    );
    assert_eq!(
        journal::read(&journal_path).unwrap().state,
        JournalState::Committed
    );
}

#[test]
fn carried_loss_without_old_source_fails_closed() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fs::create_dir_all(fixture.install.join("data")).unwrap();
    fs::write(fixture.install.join("data/user.db"), b"original-db").unwrap();
    fixture.publish("2.0.0", 2);
    let mut command = fixture.update_command(&fixture.work, "1.0.0", 1);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    command
        .args(["--preserve", "data/user.db"])
        .env("RELAYUP_FAILPOINT", "preserve-copy");
    let output = command.output().unwrap();
    let (update_id, journal_path) = journal_path_from_handoff(&output);
    wait_for_process_exit(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["updater_pid"]
            .as_u64()
            .unwrap() as u32,
    );
    let tx = fixture.transaction_dir(&update_id);
    fs::remove_file(tx.join("new/data/user.db.relayup-preserved")).unwrap();
    fs::remove_file(tx.join("old/data/user.db")).unwrap();

    let denied = fixture.recover_with_preserve(&journal_path, "ready", &["data/user.db"]);
    assert!(!denied.status.success());
    let stderr = String::from_utf8_lossy(&denied.stderr);
    let error: Value = serde_json::from_str(stderr.lines().last().unwrap()).unwrap();
    assert_eq!(error["stage"], "preserve");
    assert!(error["message"].as_str().unwrap().contains("all missing"));
}

#[test]
fn unauthorized_preserved_request_fails_before_any_swap() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fs::write(fixture.install.join("data.txt"), b"mine").unwrap();
    fixture.publish("2.0.0", 2);

    // Stage and prepare a valid request with `data.txt` without spawning an
    // updater, then recover it with an empty trusted ceiling.
    let (manager, checked) = {
        let provider = relayup_core::provider::file::FileProvider::new(&fixture.feed).unwrap();
        let keyring =
            relayup_core::signature::Keyring::from_specs(std::slice::from_ref(&fixture.spec))
                .unwrap();
        let manager = relayup_core::UpdateManager::new(
            "demo",
            "stable",
            &fixture.work,
            Box::new(provider),
            keyring,
            None,
        )
        .unwrap();
        let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
        (manager, checked)
    };
    let policy = relayup_core::policy::ApplyPolicy {
        product: "demo".into(),
        install_root: fixture.install.clone(),
        work_root: fixture.work.clone(),
        relaunch_exe: "demo-app".into(),
        relaunch_args: vec![],
        preserved_paths: vec!["data.txt".into()],
        manifest_public_keys: vec![fixture.spec.clone()],
        health_timeout: Duration::from_secs(3),
        health_grace: Duration::from_secs(5),
        keep_backups: 1,
        max_payload_bytes: 8 * 1024 * 1024 * 1024,
        max_payload_files: 100_000,
        require_platform_signature: false,
        require_notarization: false,
        notarized_cdhashes: PathBuf::new(),
        require_signing_identity: false,
        allow_untrusted_platform_signature: false,
        relaunch_in_active_session: false,
        #[cfg(windows)]
        relaunch_token: std::ptr::null_mut(),
    };
    let staged = manager
        .stage(&checked, relayup_cli::common::stage_limits(&policy))
        .unwrap();
    let (_journal, journal_path) = manager.prepare_handoff(&staged, &policy).unwrap();
    let before = journal::read(&journal_path).unwrap();
    assert_eq!(before.state, JournalState::Prepared);

    let denied = fixture.recover_with_preserve(&journal_path, "ready", &[]);
    assert!(!denied.status.success());
    let error: Value = serde_json::from_slice(&denied.stderr).unwrap();
    assert_eq!(error["code"], "InvalidJournal");
    assert_eq!(fixture.installed_version(), "1.0.0");
    assert_eq!(fs::read(fixture.install.join("data.txt")).unwrap(), b"mine");
    assert_eq!(journal::read(&journal_path).unwrap().state, before.state);
}

#[test]
fn work_root_inside_install_root_is_rejected_before_staging() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let nested = fixture.install.join("work");
    fs::create_dir_all(&nested).unwrap();

    let mut command = fixture.update_command(&nested, "1.0.0", 1);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "InvalidState");
    assert!(error["message"].as_str().unwrap().contains("work_root"));
    assert_eq!(fixture.installed_version(), "1.0.0");
}

#[test]
fn update_emits_ordered_jsonl_events() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let events = fixture.root.join("events.jsonl");

    let mut command = Command::new(relayup());
    command.arg("update");
    policy_args(&mut command, &fixture);
    command
        .args(["--feed", fixture.feed.to_str().unwrap()])
        .args(["--current-version", "1.0.0", "--current-build", "1"])
        .args(["--updater", updater().to_str().unwrap()])
        .args(["--health-timeout-ms", "3000"])
        .args(["--health-grace-ms", "5000"])
        .args(["--events", "jsonl"])
        .args(["--events-file", events.to_str().unwrap()])
        .args(["--wait", "--wait-timeout-ms", "20000"]);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    run_ok(&mut command);

    let text = fs::read_to_string(&events).unwrap();
    let states: Vec<String> = text
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["state"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let mut cursor = 0;
    for expected in ["checking", "available", "staging", "staged", "handing_off"] {
        let position = states[cursor..]
            .iter()
            .position(|state| state == expected)
            .unwrap_or_else(|| panic!("missing {expected} event in {states:?}"));
        cursor += position + 1;
    }
    assert_eq!(fixture.journal().state, JournalState::Committed);
}

fn http_feed(fixture: &Fixture, artifact_url: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let payload = fs::read(demo_app()).unwrap();
    let manifest = json!({
        "schema": 1,
        "product": "demo",
        "version": "2.0.0",
        "build": 2,
        "channel": "stable",
        "rollout": 100,
        "artifact": {
            "url": artifact_url,
            "size": payload.len(),
            "sha256": sha256_bytes(&payload),
            "install_mode": "file"
        }
    });
    let payload_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let dir = fixture.root.join("http-feed");
    fs::create_dir_all(&dir).unwrap();
    let payload_path = dir.join("manifest.payload.json");
    fs::write(&payload_path, &payload_bytes).unwrap();
    let manifest_path = dir.join("manifest.json");
    run_ok(Command::new(relayup()).args([
        "seal",
        "--key",
        fixture.root.join("keys/release.secret").to_str().unwrap(),
        "--input",
        payload_path.to_str().unwrap(),
        "--output",
        manifest_path.to_str().unwrap(),
    ]));
    let envelope = fs::read(&manifest_path).unwrap();
    let value: Value = serde_json::from_slice(&envelope).unwrap();
    let signature = value["signature_b64"].as_str().unwrap().as_bytes().to_vec();
    (envelope, signature, payload)
}

fn update_command_with_feed(fixture: &Fixture, feed: &str) -> Command {
    let mut command = Command::new(relayup());
    command
        .arg("update")
        .args(["--product", "demo"])
        .args(["--work-root", fixture.work.to_str().unwrap()])
        .args(["--public-key", &fixture.spec])
        .args(["--feed", feed])
        .args(["--current-version", "1.0.0"])
        .args(["--current-build", "1"])
        .args(["--install-root", fixture.install.to_str().unwrap()])
        .args(["--relaunch-exe", "demo-app"])
        .args(["--updater", updater().to_str().unwrap()])
        .args(["--health-timeout-ms", "3000"])
        .args(["--health-grace-ms", "5000"])
        .args(["--wait", "--wait-timeout-ms", "60000"]);
    push_relaunch_args(&mut command, "ready", 0, &fixture.marker);
    command
}

struct HttpServer {
    base: String,
    hits: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HttpServer {
    fn start(listener: TcpListener, routes: HashMap<String, Vec<u8>>) -> Self {
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let recorded = Arc::clone(&hits);
        let handle = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => serve_http(stream, &routes, &recorded),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base,
            hits,
            shutdown,
            handle: Some(handle),
        }
    }

    fn path_hits(&self, path: &str) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|hit| hit.as_str() == path)
            .count()
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_http(mut stream: TcpStream, routes: &HashMap<String, Vec<u8>>, hits: &Mutex<Vec<String>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap()
        .to_string();
    hits.lock().unwrap().push(path.clone());
    let (status, reason, body): (u16, &str, &[u8]) = match routes.get(&path) {
        Some(body) => (200, "OK", body.as_slice()),
        None => (404, "Not Found", b"not found"),
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// 重放一份更旧但签名有效的清单，更新器必须在 prepared 阶段以
/// DowngradeRejected 拒绝，不能把系统级安装降到旧版本。
#[test]
fn replaying_an_older_signed_manifest_is_rejected() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let first = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(
        first.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(fixture.installed_version(), "2.0.0");
    fixture.wait_for_relaunched_child();

    let applied: Value =
        serde_json::from_slice(&fs::read(fixture.work.join("applied-build.json")).unwrap())
            .unwrap();
    assert_eq!(applied["build"].as_u64(), Some(2), "{applied}");

    // 构造一份 1.0.0/build 1 的旧签名清单与交接 journal。
    fixture.publish("1.0.0", 1);
    let raw = fs::read(fixture.feed.join("manifest.payload.json")).unwrap();
    let envelope: Value =
        serde_json::from_slice(&fs::read(fixture.feed.join("manifest.json")).unwrap()).unwrap();
    let signature = envelope["signature_b64"].as_str().unwrap().to_string();
    let manifest = Manifest::parse(&raw).unwrap();
    manifest.validate().unwrap();
    let journal = Journal::new(
        "demo",
        "2.0.0",
        2,
        "1.0.0",
        1,
        &manifest.artifact.sha256,
        manifest.artifact.size,
        manifest.artifact.install_mode,
        &raw,
        &signature,
        "test-key",
        "00112233445566778899aabbccddeeff",
    );
    let replay_journal = fixture.work.join("replay-journal.json");
    journal::write(&journal, &replay_journal).unwrap();

    let mut command = Command::new(relayup());
    command
        .arg("recover")
        .args(["--journal", replay_journal.to_str().unwrap()]);
    policy_args(&mut command, &fixture);
    let output = command.output().unwrap();
    assert!(!output.status.success(), "downgrade must be rejected");
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "DowngradeRejected", "{error}");
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[test]
fn absolute_http_url_completes_the_full_update_chain() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let artifact_url = format!("{base}/payload");
    let (manifest, _signature, payload) = http_feed(&fixture, &artifact_url);

    let mut routes = HashMap::new();
    routes.insert("/manifest.json".to_string(), manifest);
    routes.insert("/payload".to_string(), payload.clone());
    let server = HttpServer::start(listener, routes);

    let feed = format!("{}/manifest.json", server.base);
    let mut command = update_command_with_feed(&fixture, &feed);
    run_ok(&mut command);

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);
    assert!(journal.health_passed);
    assert_eq!(fs::read(fixture.install.join("demo-app")).unwrap(), payload);
    // A transport-level retry may refetch once under load; a systematic
    // duplicate download would exceed this bound.
    let hits = server.path_hits("/payload");
    assert!(
        (1..=2).contains(&hits),
        "payload fetched {hits} times; expected at most one retry"
    );
}

#[test]
fn direct_updater_abort_marker_exits_before_ack_and_apply() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(output.status.success());
    let journal_path = fixture.journal_path();
    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::Committed);

    let ack = fixture.work.join("direct.ack");
    let abort = fixture.work.join("direct.abort");
    fs::write(&abort, b"abort").unwrap();
    let mut command = Command::new(updater());
    command
        .arg("--apply")
        .arg(&journal_path)
        .args(["--work", fixture.work.to_str().unwrap()])
        .arg("--lock")
        .arg(fixture.work.join("direct.apply.lock"))
        .arg("--ack")
        .arg(&ack)
        .arg("--abort")
        .arg(&abort)
        .args(["--product", "demo"])
        .args(["--keep-backups", "-1"])
        .args(["--install-root", fixture.install.to_str().unwrap()])
        .args(["--relaunch-exe", "demo-app"])
        .args(["--public-key", &fixture.spec]);
    let output = run_ok(&mut command);
    assert!(output.stdout.is_empty());
    assert!(!ack.exists(), "abort must be checked before ready marker");
    assert_eq!(fixture.journal().state, JournalState::Committed);
}

#[test]
fn direct_updater_writes_ack_waits_and_is_idempotent_on_committed_journal() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(output.status.success());
    let journal_path = fixture.journal_path();

    let ack = fixture.work.join("direct-ready.ack");
    let abort = fixture.work.join("direct-ready.abort");
    let mut command = Command::new(updater());
    command
        .arg("--apply")
        .arg(&journal_path)
        .arg("--work")
        .arg(&fixture.work)
        .arg("--lock")
        .arg(fixture.work.join("direct-ready.lock"))
        .arg("--ack")
        .arg(&ack)
        .arg("--abort")
        .arg(&abort)
        .args(["--wait-pid", "99999999"])
        .args(["--no-self-update"])
        .args(["--product", "demo"])
        .args(["--install-root", fixture.install.to_str().unwrap()])
        .args(["--relaunch-exe", "demo-app"])
        .args(["--public-key", &fixture.spec]);
    let output = run_ok(&mut command);
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&ack).unwrap(), b"ready");
    assert!(!abort.exists());
    assert_eq!(fixture.journal().state, JournalState::Committed);
}

#[test]
fn direct_updater_infers_work_and_accepts_apply_after_policy_flags() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(output.status.success());

    let output = Command::new(updater())
        .args(["--product", "demo"])
        .arg("--apply")
        .arg(fixture.journal_path())
        .arg("--lock")
        .arg(fixture.work.join("inferred-work.lock"))
        .arg("--no-self-update")
        .args(["--install-root", fixture.install.to_str().unwrap()])
        .args(["--relaunch-exe", "demo-app"])
        .args(["--public-key", &fixture.spec])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fixture.journal().state, JournalState::Committed);
}

#[test]
fn self_update_handoff_spawns_detached_with_ack_abort_and_policy() {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path().join("work");
    let journal = temp.path().join("handoff.json");
    let install = temp.path().join("install");
    let lock = work.join("apply.lock");
    let trusted = vec![
        "--product".to_string(),
        "demo".to_string(),
        "--relaunch-exe".to_string(),
        "demo-app".to_string(),
        "--keep-backups".to_string(),
        "-1".to_string(),
    ];
    let handed_off = relayup_core::self_update::handoff(
        &demo_app(),
        &journal,
        &work,
        &install,
        &lock,
        4242,
        Duration::from_secs(10),
        &["release=AAAA".to_string()],
        &trusted,
    )
    .unwrap();
    assert!(handed_off);
    let ack_files: Vec<_> = fs::read_dir(&work)
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".ack"))
        .collect();
    assert_eq!(ack_files.len(), 1);
    assert_eq!(
        fs::read(ack_files[0].path()).unwrap(),
        b"ready",
        "fake updater received --ack and acknowledged"
    );
    let argv = fs::read(format!("{}.argv", ack_files[0].path().display())).unwrap();
    let argv = String::from_utf8(argv).unwrap();
    for expected in [
        "--apply",
        "--wait-pid\n4242",
        "--no-self-update",
        "--install-root",
        "--public-key\nrelease=AAAA",
        "--keep-backups\n-1",
    ] {
        assert!(argv.contains(expected), "missing {expected:?} in {argv}");
    }

    let handed_off = relayup_core::self_update::handoff(
        &delta_tool(),
        &journal,
        &work,
        &install,
        &lock,
        4242,
        Duration::from_millis(250),
        &[],
        &[],
    )
    .unwrap();
    assert!(!handed_off);
    let abort_count = fs::read_dir(&work)
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".abort"))
        .count();
    assert_eq!(abort_count, 1);
}

#[test]
fn direct_updater_helper_requires_absolute_payload_before_apply() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    let output = fixture.update("1.0.0", 1, "ready", 0, true, None);
    assert!(output.status.success());

    let output = Command::new(updater())
        .arg("--apply")
        .arg(fixture.journal_path())
        .arg("--work")
        .arg(&fixture.work)
        .arg("--no-self-update")
        .args(["--helper-service", "relayup-test-helper"])
        .args(["--product", "demo"])
        .args(["--install-root", fixture.install.to_str().unwrap()])
        .args(["--relaunch-exe", "demo-app"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(7));
    assert!(String::from_utf8_lossy(&output.stderr).contains("payload"));
    assert_eq!(fixture.journal().state, JournalState::Committed);
}

#[test]
fn non_localhost_absolute_http_url_is_rejected_before_download() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (manifest, _signature, _payload) = http_feed(&fixture, "http://example.com/payload");

    let mut routes = HashMap::new();
    routes.insert("/manifest.json".to_string(), manifest);
    let server = HttpServer::start(listener, routes);

    let feed = format!("{}/manifest.json", server.base);
    let mut command = update_command_with_feed(&fixture, &feed);
    let output = command.output().unwrap();
    assert!(!output.status.success(), "unsafe URL must be rejected");
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "InvalidManifest");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("localhost or 127.0.0.1"),
        "{}",
        error["message"]
    );
    assert_eq!(server.path_hits("/manifest.json"), 1);
    assert_eq!(server.path_hits("/payload"), 0, "must fail before download");
}
