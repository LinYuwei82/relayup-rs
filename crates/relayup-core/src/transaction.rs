use crate::error::{Error, ErrorCode, Result};
use crate::failpoint;
use crate::fsutil;
use crate::hash::{sha256_entity, sha256_file};
use crate::health::{
    ExpectedHealth, HealthServer, HealthStatus, ENV_BUILD, ENV_ENDPOINT, ENV_NONCE, ENV_UPDATE_ID,
};
use crate::journal::{self, Journal, JournalState};
use crate::manifest::{InstallMode, Manifest};
use crate::policy::ApplyPolicy;
use crate::process;
use crate::signature::Keyring;
use crate::state::{self, AppliedBuildState};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct Transaction {
    pub journal: Journal,
    pub policy: ApplyPolicy,
    pub handoff_path: PathBuf,
    pub root: PathBuf,
    pub new_path: PathBuf,
    pub old_path: PathBuf,
    pub rejected_path: PathBuf,
    pub journal_path: PathBuf,
}

/// Executes or resumes one update transaction. Returns the terminal (or
/// `rollback_pending`) journal state.
pub fn apply_journal(handoff_path: &Path, policy: &ApplyPolicy) -> Result<Journal> {
    let handoff = journal::read(handoff_path)?;
    let mut transaction = Transaction::open(handoff_path, handoff, policy)?;
    transaction.verify_binding()?;
    // 交接 journal 的初始状态是 prepared；此时先做防降级检查，避免被重放
    // 的历史签名清单把系统级安装降到旧版本。
    if transaction.journal.state == JournalState::Prepared {
        transaction.enforce_no_downgrade()?;
    }
    if transaction.journal.state.is_terminal() {
        return Ok(transaction.journal);
    }
    transaction.run()?;
    Ok(transaction.journal)
}

pub fn recover(handoff_path: &Path, policy: &ApplyPolicy) -> Result<Journal> {
    apply_journal(handoff_path, policy)
}

impl Transaction {
    fn open(handoff_path: &Path, mut journal: Journal, policy: &ApplyPolicy) -> Result<Self> {
        policy.validate()?;
        journal.validate_identity()?;
        if journal.product != policy.product {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                format!(
                    "journal product {} does not match policy product {}",
                    journal.product, policy.product
                ),
            ));
        }
        let root = policy.transaction_root(&journal.update_id, &journal.health_nonce);
        let journal_dir = root.join("journal");
        fs::create_dir_all(&journal_dir)?;
        let journal_path = journal_dir.join("journal.json");
        if let Some(mirrored) = journal::read_optional(&journal_path)? {
            if mirrored.update_id != journal.update_id {
                return Err(Error::new(
                    ErrorCode::InvalidJournal,
                    "journal",
                    "transaction journal belongs to a different update",
                ));
            }
            if mirrored.revision >= journal.revision {
                journal = mirrored;
            }
        }
        Ok(Self {
            journal,
            policy: policy.clone(),
            handoff_path: handoff_path.to_path_buf(),
            new_path: root.join("new"),
            old_path: root.join("old"),
            rejected_path: root.join("rejected"),
            root,
            journal_path,
        })
    }

    fn verify_binding(&self) -> Result<()> {
        let keyring = Keyring::from_specs(&self.policy.manifest_public_keys)?;
        let manifest = Manifest::parse(&self.journal.manifest_raw)?;
        manifest.validate()?;
        // v3: the journal pins the key id recorded at check time (the envelope
        // declaration was validated then); the manifest body itself must not
        // carry signature fields.
        let declared = if self.journal.manifest_key_id.is_empty() {
            None
        } else {
            Some(self.journal.manifest_key_id.as_str())
        };
        keyring.verify_manifest(
            &self.journal.manifest_raw,
            &self.journal.manifest_signature,
            declared,
        )?;

        let expected_id = journal::derive_update_id(
            &self.journal.product,
            &self.journal.manifest_raw,
            &self.journal.manifest_signature,
        );
        if expected_id != self.journal.update_id {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal update_id does not match its manifest binding",
            ));
        }
        if manifest.product != self.journal.product
            || manifest.version != self.journal.to_version
            || manifest.build != self.journal.to_build
            || manifest.artifact.sha256 != self.journal.artifact_sha256
            || manifest.artifact.install_mode != self.journal.install_mode
        {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal does not match the signed manifest",
            ));
        }
        Ok(())
    }

    fn run(&mut self) -> Result<()> {
        loop {
            match self.journal.state {
                JournalState::Prepared | JournalState::Materializing => self.materialize()?,
                JournalState::Ready => self.swap()?,
                JournalState::Applying => self.recover_applying()?,
                JournalState::Applied => {
                    self.health()?;
                    return Ok(());
                }
                JournalState::HealthWait => {
                    self.resume_health()?;
                    return Ok(());
                }
                JournalState::HealthPassed => {
                    self.commit()?;
                    return Ok(());
                }
                JournalState::RollbackPending => {
                    self.rollback(None)?;
                    return Ok(());
                }
                JournalState::Committed | JournalState::RolledBack => return Ok(()),
            }
        }
    }

    fn persist(&mut self) -> Result<()> {
        self.journal.revision = self.journal.revision.saturating_add(1);
        journal::write(&self.journal, &self.journal_path)?;
        journal::write(&self.journal, &self.handoff_path)?;
        Ok(())
    }

    fn transition(&mut self, state: JournalState) -> Result<()> {
        if self.journal.state != state {
            self.journal.state = state;
            self.persist()?;
        }
        Ok(())
    }

    fn materialize(&mut self) -> Result<()> {
        self.transition(JournalState::Materializing)?;
        fsutil::remove_any(&self.new_path)?;
        let payload = self.policy.staging_payload(&self.journal.update_id);
        if !payload.exists() {
            return Err(Error::new(
                ErrorCode::NotFound,
                "materialize",
                format!("staged payload {} is missing", payload.display()),
            ));
        }
        fs::create_dir_all(&self.root)?;

        match self.journal.install_mode {
            InstallMode::Tree => {
                fsutil::copy_tree_limited(
                    &payload,
                    &self.new_path,
                    self.policy.max_payload_bytes,
                    self.policy.max_payload_files,
                )?;
                let actual = sha256_entity(&self.new_path, true)?;
                if actual != self.journal.artifact_sha256 {
                    let _ = fsutil::remove_any(&self.new_path);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "materialize",
                        format!(
                            "materialized tree hash mismatch: expected {}, got {}",
                            self.journal.artifact_sha256, actual
                        ),
                    ));
                }
            }
            InstallMode::File => {
                let copied = fsutil::copy_file_limited(
                    &payload,
                    &self.new_path,
                    self.policy.max_payload_bytes,
                )?;
                if copied != self.journal.artifact_size {
                    let _ = fsutil::remove_any(&self.new_path);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "materialize",
                        format!(
                            "materialized file size mismatch: expected {}, got {}",
                            self.journal.artifact_size, copied
                        ),
                    ));
                }
                let actual = sha256_file(&self.new_path)?;
                if actual != self.journal.artifact_sha256 {
                    let _ = fsutil::remove_any(&self.new_path);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "materialize",
                        format!(
                            "materialized file hash mismatch: expected {}, got {}",
                            self.journal.artifact_sha256, actual
                        ),
                    ));
                }
            }
        }
        self.transition(JournalState::Ready)
    }

    fn swap(&mut self) -> Result<()> {
        let install = self.policy.install_entity(self.journal.install_mode);
        let install_parent = install.parent().unwrap_or_else(|| Path::new("."));
        if !fsutil::same_volume(&self.new_path, install_parent)? {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "apply",
                format!(
                    "install root and work root must be on the same volume for an atomic swap: {} vs {}",
                    install_parent.display(),
                    self.new_path.display()
                ),
            ));
        }
        self.transition(JournalState::Applying)?;

        // A leftover `old` means a previous attempt stopped between renames.
        if self.old_path.exists() {
            fsutil::remove_any(&self.rejected_path)?;
            fs::rename(&self.old_path, &self.rejected_path)?;
        }

        if install.exists() {
            if let Some(parent) = install.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&install, &self.old_path).map_err(|error| {
                Error::new(
                    ErrorCode::FileLocked,
                    "apply",
                    format!("failed to move install entity to old: {error}"),
                )
                .with_sys_error(error.raw_os_error().unwrap_or(0))
            })?;
        }
        failpoint::hit("after_install_to_old");
        failpoint::hold("after_install_to_old");

        if !self.new_path.exists() {
            self.restore_old_after_failed_swap()?;
            return Err(Error::new(
                ErrorCode::InvalidState,
                "apply",
                "materialized payload is missing before swap",
            ));
        }
        if let Err(error) = fs::rename(&self.new_path, &install) {
            self.restore_old_after_failed_swap()?;
            return Err(Error::new(
                ErrorCode::FileLocked,
                "apply",
                format!("failed to move new entity into place: {error}"),
            )
            .with_sys_error(error.raw_os_error().unwrap_or(0)));
        }
        failpoint::hit("after_new_to_install");
        self.transition(JournalState::Applied)
    }

    fn restore_old_after_failed_swap(&mut self) -> Result<()> {
        let install = self.policy.install_entity(self.journal.install_mode);
        if !install.exists() && self.old_path.exists() {
            fs::rename(&self.old_path, &install)?;
            self.transition(JournalState::RolledBack)?;
            return Ok(());
        }
        self.transition(JournalState::RollbackPending)
    }

    fn recover_applying(&mut self) -> Result<()> {
        self.journal.recovery_count = self.journal.recovery_count.saturating_add(1);
        let install = self.policy.install_entity(self.journal.install_mode);
        let install_hash = if install.exists() {
            Some(sha256_entity(
                &install,
                self.journal.install_mode == InstallMode::Tree,
            )?)
        } else {
            None
        };

        if install_hash.as_deref() == Some(self.journal.artifact_sha256.as_str()) {
            self.transition(JournalState::Applied)?;
            return Ok(());
        }
        if self.old_path.exists() {
            self.rollback_inner()?;
            self.transition(JournalState::RolledBack)?;
            return Ok(());
        }
        if install.exists() {
            // The swap never moved the install entity: the crash happened
            // before the rename, or a sharing violation stopped it. The
            // installed version is untouched, so roll back without deleting it.
            self.transition(JournalState::RolledBack)?;
            return Ok(());
        }
        if self.new_path.exists() && !install.exists() {
            fs::rename(&self.new_path, &install)?;
            self.transition(JournalState::Applied)?;
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::InvalidJournal,
            "recover",
            "cannot recover transaction: no consistent install entity",
        ))
    }

    fn health(&mut self) -> Result<()> {
        self.transition(JournalState::HealthWait)?;
        let relaunch = self.policy.relaunch_path();
        if !relaunch.exists() {
            self.rollback(None)?;
            return Err(Error::new(
                ErrorCode::NotFound,
                "health",
                format!("relaunch executable {} is missing", relaunch.display()),
            ));
        }

        let server = match HealthServer::bind_with_session_acl(
            &self.journal.update_id,
            self.policy.relaunch_in_active_session,
        ) {
            Ok(server) => server,
            Err(error) => {
                self.rollback(None)?;
                return Err(error);
            }
        };
        let endpoint = server.endpoint();

        let environment = vec![
            (ENV_ENDPOINT.to_string(), endpoint),
            (ENV_UPDATE_ID.to_string(), self.journal.update_id.clone()),
            (ENV_NONCE.to_string(), self.journal.health_nonce.clone()),
            (ENV_BUILD.to_string(), self.journal.to_build.to_string()),
        ];
        let mut child = match process::spawn_relaunch(
            &relaunch,
            &self.policy.relaunch_args,
            &self.policy.install_root,
            &environment,
            self.policy.relaunch_in_active_session,
        ) {
            Ok(child) => child,
            Err(error) => {
                self.rollback(None)?;
                return Err(Error::new(
                    ErrorCode::Internal,
                    "health",
                    format!("failed to relaunch {}: {error}", relaunch.display()),
                ));
            }
        };

        self.journal.child_pid = child.id() as u64;
        self.journal.child_start_id = process::start_id(child.id());
        self.persist()?;

        let expected = ExpectedHealth {
            update_id: self.journal.update_id.clone(),
            nonce: self.journal.health_nonce.clone(),
            build: self.journal.to_build,
            pid: child.id(),
        };
        let deadline = Instant::now() + self.policy.health_timeout;

        loop {
            match server.try_accept(&expected) {
                Ok(Some(pending)) => match pending.report.status {
                    HealthStatus::Ready => {
                        self.journal.health_passed = true;
                        self.transition(JournalState::HealthPassed)?;
                        failpoint::hit("after_health_passed");
                        pending.ack(true, "ready")?;
                        self.commit()?;
                        return Ok(());
                    }
                    HealthStatus::Failure => {
                        let reason = pending.report.reason.clone();
                        let _ = pending.ack(false, &reason);
                        self.rollback(Some(&mut child))?;
                        return Ok(());
                    }
                },
                Ok(None) => {}
                Err(_) => {
                    // Invalid or unreadable report: never treat it as ready.
                    self.rollback(Some(&mut child))?;
                    return Ok(());
                }
            }

            match child.try_wait() {
                Ok(Some(_)) => {
                    self.rollback(None)?;
                    return Ok(());
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        "health",
                        format!("failed to poll child process: {error}"),
                    ));
                }
            }

            if Instant::now() >= deadline {
                self.rollback(Some(&mut child))?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn resume_health(&mut self) -> Result<()> {
        if self.journal.health_passed {
            return self.commit();
        }
        if self.journal.child_pid != 0 && process::is_alive(self.journal.child_pid as u32) {
            let _ = process::wait_for_exit(self.journal.child_pid as u32, self.policy.health_grace);
        }
        if self.journal.child_pid != 0 && process::is_alive(self.journal.child_pid as u32) {
            self.transition(JournalState::RollbackPending)?;
            return Err(Error::new(
                ErrorCode::FileLocked,
                "recover",
                "new process is still alive; rollback is pending",
            )
            .retryable());
        }
        self.rollback(None)
    }

    fn rollback(&mut self, child: Option<&mut process::ChildHandle>) -> Result<()> {
        self.transition(JournalState::RollbackPending)?;
        if let Some(child) = child {
            if child.try_wait()?.is_none() {
                let deadline = Instant::now() + self.policy.health_grace;
                while Instant::now() < deadline {
                    if child.try_wait()?.is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                if child.try_wait()?.is_none() {
                    return Err(Error::new(
                        ErrorCode::FileLocked,
                        "rollback",
                        "new process is still alive; rollback is pending",
                    )
                    .retryable());
                }
            }
        }
        self.rollback_inner()?;
        self.transition(JournalState::RolledBack)
    }

    fn rollback_inner(&mut self) -> Result<()> {
        let install = self.policy.install_entity(self.journal.install_mode);
        if !self.old_path.exists() {
            // First install (or a rollback that already restored the old
            // entity): there is nothing to move back. Keep the install root
            // untouched so a first-install failure keeps the new entity for
            // inspection, and let the caller finish in RolledBack instead of
            // leaving an empty root stuck in RollbackPending.
            if install.exists() {
                return Ok(());
            }
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "rollback",
                "old entity is missing and the install root has no entity to preserve",
            ));
        }
        if install.exists() {
            fsutil::remove_any(&self.rejected_path)?;
            fs::rename(&install, &self.rejected_path).map_err(|error| {
                Error::new(
                    ErrorCode::FileLocked,
                    "rollback",
                    format!("failed to move new entity aside: {error}"),
                )
                .with_sys_error(error.raw_os_error().unwrap_or(0))
            })?;
        }
        fs::rename(&self.old_path, &install).map_err(|error| {
            Error::new(
                ErrorCode::FileLocked,
                "rollback",
                format!("failed to restore old entity: {error}"),
            )
            .with_sys_error(error.raw_os_error().unwrap_or(0))
        })?;
        Ok(())
    }

    fn enforce_no_downgrade(&self) -> Result<()> {
        let path = state::applied_build_path(&self.policy.work_root);
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        let applied = state::read_applied_build(&path)?;
        if applied.build == 0 {
            return Ok(());
        }
        // 状态属于其他产品时 fail closed，避免共享 work_root 的跨产品降级。
        if !applied.product.is_empty() && applied.product != self.journal.product {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "apply",
                format!(
                    "applied build state belongs to product {}, not {}",
                    applied.product, self.journal.product
                ),
            ));
        }
        if self.journal.to_build < applied.build {
            return Err(Error::new(
                ErrorCode::DowngradeRejected,
                "apply",
                format!(
                    "refusing downgrade: applied build {} is newer than target build {}",
                    applied.build, self.journal.to_build
                ),
            ));
        }
        Ok(())
    }

    /// 先持久化已提交 build，再写 committed：即使提交落盘失败，重试恢复也会
    /// 重新写入，避免出现“安装成功但防降级状态缺失”的窗口。
    fn record_applied_build(&self) -> Result<()> {
        let path = state::applied_build_path(&self.policy.work_root);
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        let mut applied = AppliedBuildState {
            product: self.journal.product.clone(),
            build: self.journal.to_build,
            version: self.journal.to_version.clone(),
            update_id: self.journal.update_id.clone(),
        };
        // 恢复旧事务时不得把状态回退到更低 build。
        if let Ok(existing) = state::read_applied_build(&path) {
            if existing.product == applied.product && existing.build > applied.build {
                applied = existing;
            }
        }
        state::write_applied_build(&path, &applied)
    }

    fn commit(&mut self) -> Result<()> {
        self.record_applied_build()?;
        self.transition(JournalState::Committed)?;
        if self.policy.keep_backups == 0 {
            let _ = fsutil::remove_any(&self.old_path);
            let _ = fsutil::remove_any(&self.rejected_path);
        }
        Ok(())
    }
}
