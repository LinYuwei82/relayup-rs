use relayup_core::hash::sha256_tree;
use relayup_core::journal::{self, Journal, JournalState};
use relayup_core::process;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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

struct Fixture {
    _root: tempfile::TempDir,
    root: PathBuf,
    install: PathBuf,
    work: PathBuf,
    feed: PathBuf,
    marker: PathBuf,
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
            spec,
        }
    }

    fn install_app(&self, version: &str) {
        copy_app(&demo_app(), &self.install.join("demo-app"));
        fs::write(self.install.join("version.txt"), format!("{version}\n")).unwrap();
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
            "key_id": "test-key",
            "signature_url": "manifest.sig",
            "release_notes": format!("demo {version}"),
            "artifact": {
                "url": "payload",
                "size": 0,
                "sha256": tree_hash,
                "install_mode": "tree"
            }
        });
        fs::write(
            self.feed.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        run_ok(Command::new(relayup()).args([
            "sign",
            "--key",
            self.root.join("keys/release.secret").to_str().unwrap(),
            "--input",
            self.feed.join("manifest.json").to_str().unwrap(),
            "--output",
            self.feed.join("manifest.sig").to_str().unwrap(),
        ]));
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
            "key_id": "test-key",
            "signature_url": "manifest.sig",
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
        fs::write(
            self.feed.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        run_ok(Command::new(relayup()).args([
            "sign",
            "--key",
            self.root.join("keys/release.secret").to_str().unwrap(),
            "--input",
            self.feed.join("manifest.json").to_str().unwrap(),
            "--output",
            self.feed.join("manifest.sig").to_str().unwrap(),
        ]));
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
            "key_id": "test-key",
            "signature_url": "manifest.sig",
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
        fs::write(
            self.feed.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        run_ok(Command::new(relayup()).args([
            "sign",
            "--key",
            self.root.join("keys/release.secret").to_str().unwrap(),
            "--input",
            self.feed.join("manifest.json").to_str().unwrap(),
            "--output",
            self.feed.join("manifest.sig").to_str().unwrap(),
        ]));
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
            .args(["--updater", updater().to_str().unwrap()])
            .args(["--health-timeout-ms", "3000"])
            .args(["--health-grace-ms", "5000"]);
        push_relaunch_args(&mut command, mode, sleep_ms, &self.marker);
        if wait {
            command.args(["--wait", "--wait-timeout-ms", "20000"]);
        }
        if let Some(failpoint) = failpoint {
            command.env("RELAYUP_FAILPOINT", failpoint);
        }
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
        let mut journals: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(&self.work)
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

    fn installed_version(&self) -> String {
        fs::read_to_string(self.install.join("version.txt"))
            .unwrap()
            .trim()
            .to_string()
    }
}

fn push_relaunch_args(command: &mut Command, mode: &str, sleep_ms: u64, marker: &Path) {
    let sleep = sleep_ms.to_string();
    for arg in [
        "--version",
        "9.9.9",
        "--build",
        "99",
        "--health-mode",
        mode,
        "--sleep-ms",
        sleep.as_str(),
        "--marker",
        marker.to_str().unwrap(),
    ] {
        command.args(["--relaunch-arg", arg]);
    }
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
    assert_eq!(fixture.installed_version(), "2.0.0");
    assert_eq!(
        fs::read_to_string(&fixture.marker).unwrap().trim(),
        "9.9.9\n99"
    );
}

#[test]
fn health_failure_rolls_back_to_the_old_tree() {
    let fixture = Fixture::new();
    fixture.install_app("1.0.0");
    fixture.publish("2.0.0", 2);
    fixture.update("1.0.0", 1, "ready", 0, true, None);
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
    push_relaunch_args(&mut command, "timeout", 1500, &fixture.marker);
    let output = run_ok(&mut command);
    assert!(output.status.success());

    let journal = fixture.journal();
    assert_eq!(journal.state, JournalState::RolledBack);
    assert_eq!(fixture.installed_version(), "2.0.0");
}

#[test]
fn crash_between_renames_recovers_to_the_old_tree() {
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
    let tx = fixture.root.join(format!(".relayup-rs-demo-{update_id}"));
    assert!(tx.join("old").exists());
    assert!(tx.join("new").exists());

    fixture.recover(&journal_path, "ready");
    let recovered = fixture.journal();
    assert_eq!(recovered.state, JournalState::RolledBack);
    assert_eq!(fixture.installed_version(), "1.0.0");
    assert!(tx.join("new").exists());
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
