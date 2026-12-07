use crate::error::{Error, ErrorCode, Result};
use crate::failpoint;
use crate::fsutil;
use crate::hash::{sha256_entity, sha256_file};
use crate::health::{
    ExpectedHealth, HealthServer, HealthStatus, ENV_ENDPOINT, ENV_NONCE, ENV_UPDATE_ID,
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
    if transaction.journal.state == JournalState::Committed {
        // A previous process may have died immediately after writing the
        // committed bit, before removing old-side preserved sources.
        transaction.commit()?;
        return Ok(transaction.journal);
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

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct RecoveryScan {
    pub discovered: usize,
    pub attempted: usize,
    pub already_terminal: usize,
    pub recovered: usize,
    pub failed: usize,
}

/// Scan both transaction mirrors and top-level handoffs. Mirrors win for an
/// update id because they carry the latest `preserved_carried` progress.
pub fn recover_pending(policy: &ApplyPolicy) -> Result<RecoveryScan> {
    policy.validate()?;
    let install_parent = policy
        .install_root
        .parent()
        .unwrap_or(&policy.install_root)
        .to_path_buf();
    let roots = vec![policy.work_root.clone(), install_parent.clone()];
    let prefix = format!(
        ".relayup-rs-{}-",
        crate::fsutil::sanitize_product(&policy.product)
    );
    // `update_id` only binds the signed manifest: retries of the same feed
    // intentionally share it. The nonce in the transaction directory keeps
    // those runs distinct, so it must also be part of the scan identity.
    struct Candidate {
        path: PathBuf,
        top_level: bool,
    }
    let mut candidates: std::collections::BTreeMap<PathBuf, Candidate> =
        std::collections::BTreeMap::new();
    fn insert_candidate(
        candidates: &mut std::collections::BTreeMap<PathBuf, Candidate>,
        group: PathBuf,
        path: PathBuf,
        top_level: bool,
    ) {
        let group = crate::policy::normalize_lexically(&group);
        match candidates.get_mut(&group) {
            Some(current) if top_level && !current.top_level => {
                // A top-level handoff is always the write-back target. `open`
                // still merges the newer mirror for persisted progress.
                *current = Candidate { path, top_level };
            }
            Some(_) => {}
            None => {
                candidates.insert(group, Candidate { path, top_level });
            }
        }
    }
    for root in roots {
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                if root == install_parent {
                    // During the swap the install root may be absent, but its
                    // parent is still required by policy.validate above.
                    return Err(error.into());
                }
                // A missing work root is normal before the first handoff.
                if !root.exists() {
                    continue;
                }
                return Err(error.into());
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) && path.is_dir() {
                let mirror = path.join("journal").join("journal.json");
                match journal::read(&mirror) {
                    Ok(journal) if journal.product == policy.product => {
                        let group =
                            policy.transaction_root(&journal.update_id, &journal.health_nonce);
                        insert_candidate(&mut candidates, group, mirror, false);
                    }
                    Ok(_) => {}
                    // A corrupt mirror has no trustworthy product/id, but it
                    // is still a discovered transaction and must fail loudly.
                    Err(_) => insert_candidate(&mut candidates, path, mirror, false),
                }
            } else if name.starts_with("journal-") && name.ends_with(".json") {
                match journal::read(&path) {
                    Ok(journal) if journal.product == policy.product => {
                        let group =
                            policy.transaction_root(&journal.update_id, &journal.health_nonce);
                        insert_candidate(&mut candidates, group, path, true);
                    }
                    Ok(_) => {}
                    Err(_) => {
                        // Keep an unreadable handoff as its own candidate:
                        // without its nonce we cannot safely merge it with a
                        // transaction directory.
                        insert_candidate(&mut candidates, path.clone(), path, true);
                    }
                }
            }
        }
    }

    let mut scan = RecoveryScan {
        discovered: candidates.len(),
        ..RecoveryScan::default()
    };
    let mut first_error: Option<Error> = None;
    for candidate in candidates.values() {
        let path = &candidate.path;
        let current = match journal::read(path) {
            Ok(journal) => journal,
            Err(error) => {
                scan.failed += 1;
                if first_error.is_none() {
                    first_error = Some(error);
                }
                continue;
            }
        };
        if current.state.is_terminal() && current.state != JournalState::Committed {
            scan.already_terminal += 1;
            continue;
        }
        scan.attempted += 1;
        match apply_journal(path, policy) {
            Ok(journal) if journal.state.is_terminal() => scan.recovered += 1,
            Ok(_) => {}
            Err(error) => {
                scan.failed += 1;
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    if let Some(mut error) = first_error {
        error.message.push_str(&format!(
            "（共 {} 个 pending 事务恢复失败，已继续处理其余事务）",
            scan.failed
        ));
        return Err(error);
    }
    Ok(scan)
}

impl Transaction {
    fn open(handoff_path: &Path, mut journal: Journal, policy: &ApplyPolicy) -> Result<Self> {
        policy.validate()?;
        journal.validate_identity()?;
        if journal.product != policy.product {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal product does not match trusted policy",
            ));
        }
        policy.authorize_preserved(&journal.preserved_paths)?;
        policy.validate_staging_root(&policy.staging_root(&journal.update_id))?;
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
        // The mirror can be older or newer than the handoff. Re-authorize the
        // selected self-declared request after that merge, before any move.
        journal.validate_identity()?;
        policy.authorize_preserved(&journal.preserved_paths)?;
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
                // Set the root DACL before copying children so inherited ACEs
                // propagate to every file created below it.
                fs::create_dir_all(&self.new_path)?;
                self.stage_landed_acl(true)?;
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
                self.stage_landed_acl(false)?;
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
        if self.new_path.exists() {
            self.stage_landed_acl(self.journal.install_mode == InstallMode::Tree)?;
        }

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
            let cause = Error::new(
                ErrorCode::InvalidState,
                "apply",
                "materialized payload is missing before swap",
            );
            return Err(self.swap_failure(cause));
        }
        if self.journal.install_mode == InstallMode::Tree {
            if let Err(error) = self.carry_preserved() {
                // The old root is intact at `old/`; converge through the same
                // rollback matrix instead of leaving an applying transaction.
                return Err(self.swap_failure(error));
            }
        }
        if let Err(error) = fs::rename(&self.new_path, &install) {
            let cause = Error::new(
                ErrorCode::FileLocked,
                "apply",
                format!("failed to move new entity into place: {error}"),
            )
            .with_sys_error(error.raw_os_error().unwrap_or(0));
            return Err(self.swap_failure(cause));
        }
        failpoint::hit("after_new_to_install");
        self.transition(JournalState::Applied)
    }

    /// old/<rel> -> new/<rel>.relayup-preserved -> new/<rel>. The old copy is
    /// retained until after `committed` so a health-failure rollback restores
    /// exactly the original tree.
    fn carry_preserved(&mut self) -> Result<()> {
        if self.journal.preserved_paths.is_empty() {
            return Ok(());
        }
        let mut advanced = false;
        let mut requested = self.journal.preserved_paths.clone();
        // Parents first so an overlapping child request is applied into the
        // carried parent rather than being replaced by it afterwards.
        requested.sort_by_key(|relative| Path::new(relative).components().count());
        for relative in requested {
            let rel = Path::new(&relative);
            // The trusted ceiling was checked against the live install tree;
            // old/new are different entities and must be checked again before
            // following any of their parent components.
            crate::policy::reject_links_along(&self.old_path, rel)?;
            crate::policy::reject_links_along(&self.new_path, rel)?;
            let source = self.old_path.join(rel);
            let landing = self.new_path.join(rel);
            let mut scratch_os = landing.as_os_str().to_os_string();
            scratch_os.push(".relayup-preserved");
            let scratch = PathBuf::from(scratch_os);
            let done = self.journal.preserved_carried.contains(&relative);
            let lost = done && !scratch.exists() && !landing.exists();
            if lost {
                transaction_note(&self.policy, &format!("preserved re-carry: {relative}"));
            }
            if !done || lost {
                if !source.exists() {
                    if lost {
                        return Err(Error::new(
                            ErrorCode::NotFound,
                            "preserve",
                            "preserved scratch, landing and old source are all missing",
                        ));
                    }
                    transaction_note(&self.policy, &format!("preserved missing: {relative}"));
                    continue;
                }
                fsutil::remove_any(&scratch)?;
                if let Some(parent) = scratch.parent() {
                    fs::create_dir_all(parent)?;
                }
                copy_preserved_entity(&source, &scratch).map_err(|error| {
                    Error::new(
                        error.code,
                        "preserve",
                        format!(
                            "failed to copy preserved item {relative}: {}",
                            error.message
                        ),
                    )
                    .with_sys_error(error.sys_error)
                })?;
                make_tree_writable(&scratch)?;
                if !done {
                    self.journal.preserved_carried.push(relative.clone());
                    self.journal.preserved_carried =
                        journal::normalize_preserved(&self.journal.preserved_carried);
                    self.persist()?;
                    advanced = true;
                }
                failpoint::hit("preserve-copy");
                failpoint::hold("preserve-copy");
            }
            if !scratch.exists() {
                continue;
            }
            if landing.exists() {
                fsutil::remove_any(&landing).map_err(|error| {
                    Error::new(
                        error.code,
                        "preserve",
                        format!(
                            "failed to make room for preserved item {relative}: {}",
                            error.message
                        ),
                    )
                })?;
            }
            make_entity_movable(&scratch)?;
            fs::rename(&scratch, &landing).map_err(|error| {
                Error::new(
                    ErrorCode::FileLocked,
                    "preserve",
                    format!("failed to move preserved item {relative} into place: {error}"),
                )
                .with_sys_error(error.raw_os_error().unwrap_or(0))
            })?;
        }
        self.restore_preserved_modes()?;
        if advanced {
            self.persist()?;
        }
        Ok(())
    }

    fn restore_preserved_modes(&self) -> Result<()> {
        // `make_tree_writable` temporarily relaxes every directory in each
        // carried subtree. Restore all of them, children before parents, from
        // the untouched old tree; requested roots alone are insufficient.
        let mut roots = self.journal.preserved_paths.clone();
        roots.sort_by_key(|relative| Path::new(relative).components().count());
        for relative in roots {
            let source = self.old_path.join(Path::new(&relative));
            let destination = self.new_path.join(Path::new(&relative));
            if source.is_dir() && destination.is_dir() {
                restore_tree_modes(&source, &destination)?;
            }
        }
        Ok(())
    }

    fn drop_preserved_sources(&self) {
        if self.journal.install_mode != InstallMode::Tree {
            return;
        }
        for relative in &self.journal.preserved_carried {
            let source = self.old_path.join(Path::new(relative));
            if !source.exists() {
                continue;
            }
            if let Err(error) = fsutil::remove_any(&source) {
                transaction_note(
                    &self.policy,
                    &format!(
                        "preserved source remove failed: {relative} sys={} reason={}",
                        error.sys_error, error.message
                    ),
                );
            }
        }
    }

    fn swap_failure(&mut self, cause: Error) -> Error {
        match self.rollback_after(None, &cause) {
            Ok(()) => cause,
            Err(rollback_error) => append_cause(rollback_error, &cause),
        }
    }

    fn recover_applying(&mut self) -> Result<()> {
        self.journal.recovery_count = self.journal.recovery_count.saturating_add(1);
        let install = self.policy.install_entity(self.journal.install_mode);
        if self.journal.install_mode == InstallMode::Tree && self.new_path.exists() {
            // Old root is at `old/` and the new tree has not been renamed yet.
            // Re-entering swap is idempotent: leftover old is moved to rejected
            // only when install exists, and carry_preserved reconciles every
            // scratch/landing/source combination.
            if install.exists() && self.old_path.exists() {
                return Err(Error::new(
                    ErrorCode::InvalidJournal,
                    "recover",
                    "install and old both exist while new remains in transaction",
                ));
            }
            if !install.exists() && self.old_path.exists() {
                if let Err(error) = self.carry_preserved() {
                    return Err(self.swap_failure(error));
                }
                self.stage_landed_acl(self.journal.install_mode == InstallMode::Tree)?;
                fs::rename(&self.new_path, &install)?;
                self.transition(JournalState::Applied)?;
                return Ok(());
            }
        }

        // The new entity is already installed. Do not hash-compare here:
        // preserved files intentionally change the artifact hash.
        if !self.new_path.exists() && install.exists() {
            self.transition(JournalState::Applied)?;
            return Ok(());
        }
        if self.old_path.exists() {
            self.rollback_inner()?;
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
            self.stage_landed_acl(self.journal.install_mode == InstallMode::Tree)?;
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

    fn verify_platform(&mut self) -> Result<()> {
        let enabled = self.policy.require_platform_signature
            || self.policy.require_notarization
            || self.policy.require_signing_identity;
        let mode = if !enabled {
            "disabled"
        } else if self.policy.allow_untrusted_platform_signature {
            "log_only"
        } else {
            "strict"
        };
        let options = crate::platform::PlatformSignatureOptions {
            enabled,
            require_notarization: self.policy.require_notarization,
            notarized_cdhashes: self.policy.notarized_cdhashes.clone(),
            require_identity_match: self.policy.require_signing_identity,
            allow_untrusted: self.policy.allow_untrusted_platform_signature,
            reference: if self.policy.require_signing_identity {
                if self.journal.install_mode == InstallMode::File {
                    self.old_path.clone()
                } else {
                    self.old_path.join(&self.policy.relaunch_exe)
                }
            } else {
                PathBuf::new()
            },
        };
        if options.require_identity_match && !options.reference.is_file() {
            let error = Error::new(
                ErrorCode::SignatureInvalid,
                "platform-signature",
                "previous version signature reference is missing",
            );
            self.journal.platform_signature_mode = mode.to_string();
            self.journal.platform_signature_status = "invalid".to_string();
            self.journal.platform_signature_reason = error.message.clone();
            return Err(error);
        }
        let mut report = crate::platform::PlatformSignatureReport::default();
        let verified = if enabled {
            crate::platform::verify_with_options(
                &self.policy.relaunch_path(),
                &options,
                &mut report,
            )
        } else {
            Ok(())
        };
        self.journal.platform_signature_mode = mode.to_string();
        self.journal.platform_signature_status = report.status.clone();
        self.journal.platform_signature_code = report.reason_code.clone();
        self.journal.platform_signature_reason = report.message.clone();
        if enabled && report.status != "verified" {
            transaction_note(
                &self.policy,
                &format!(
                    "platform-signature mode={mode} status={} code={} reason={}",
                    report.status, report.reason_code, report.message
                ),
            );
        }
        verified
    }

    fn health(&mut self) -> Result<()> {
        if let Err(error) = self.verify_platform() {
            let cause = if error.code == ErrorCode::NotFound
                && error.stage == "platform-signature"
                && !self.policy.relaunch_path().is_file()
            {
                Error::new(
                    ErrorCode::NotFound,
                    "platform-signature",
                    format!(
                        "new executable {} is missing",
                        self.policy.relaunch_path().display()
                    ),
                )
            } else {
                error
            };
            return Err(self.swap_failure(cause));
        }
        self.journal.child_pid = 0;
        self.journal.child_start_id.clear();
        self.journal.health_passed = false;
        self.transition(JournalState::HealthWait)?;
        let relaunch = self.policy.relaunch_path();
        if !relaunch.exists() {
            let cause = Error::new(
                ErrorCode::NotFound,
                "health",
                format!("relaunch executable {} is missing", relaunch.display()),
            );
            self.rollback_after(None, &cause)?;
            return Err(cause);
        }

        let server = match HealthServer::bind_with_session_acl(
            &self.journal.update_id,
            self.policy.relaunch_in_active_session,
        ) {
            Ok(server) => server,
            Err(error) => {
                self.rollback_after(None, &error)?;
                return Err(error);
            }
        };
        let endpoint = server.endpoint();

        let environment = vec![
            (ENV_ENDPOINT.to_string(), endpoint),
            (ENV_UPDATE_ID.to_string(), self.journal.update_id.clone()),
            (ENV_NONCE.to_string(), self.journal.health_nonce.clone()),
        ];
        #[cfg(windows)]
        let client_token = Some(self.policy.relaunch_token).filter(|token| !token.is_null());
        #[cfg(not(windows))]
        let client_token = None;
        let mut spawned = match process::spawn_relaunch_with_audit(
            &relaunch,
            &self.policy.relaunch_args,
            &self.policy.install_root,
            &environment,
            self.policy.relaunch_in_active_session,
            client_token,
        ) {
            Ok(spawned) => spawned,
            Err(error) => {
                transaction_note(&self.policy, &format!("relaunch failed: {}", error.message));
                let cause = Error::new(
                    ErrorCode::Internal,
                    "health",
                    format!("failed to relaunch {}: {error}", relaunch.display()),
                );
                self.rollback_after(None, &cause)?;
                return Err(cause);
            }
        };
        #[cfg(windows)]
        {
            if !spawned.privilege_audit.is_empty() {
                transaction_note(&self.policy, &spawned.privilege_audit);
            }
            if !spawned.api.is_empty() {
                transaction_note(&self.policy, &format!("relaunch api={}", spawned.api));
            }
        }
        let mut child = spawned.child.take().expect("successful spawn has a child");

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
                        let cause = Error::new(
                            ErrorCode::Cancelled,
                            "health",
                            format!("application reported failure: {reason}"),
                        );
                        self.rollback_after(Some(&mut child), &cause)?;
                        return Ok(());
                    }
                },
                Ok(None) => {}
                Err(error) => {
                    // Invalid or unreadable report: never treat it as ready.
                    let cause = Error::new(
                        error.code,
                        "health",
                        format!("invalid or unreadable health report: {}", error.message),
                    );
                    self.rollback_after(Some(&mut child), &cause)?;
                    return Ok(());
                }
            }

            match child.try_wait() {
                Ok(Some(status)) => {
                    let cause = Error::new(
                        ErrorCode::Cancelled,
                        "health",
                        format!("new application exited before becoming ready: {status}"),
                    );
                    self.rollback_after(None, &cause)?;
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
                let cause = Error::new(
                    ErrorCode::Timeout,
                    "health",
                    "timed out waiting for a valid ready report",
                );
                self.rollback_after(Some(&mut child), &cause)?;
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

    fn rollback_after(
        &mut self,
        child: Option<&mut process::ChildHandle>,
        cause: &Error,
    ) -> Result<()> {
        self.rollback(child)
            .map_err(|rollback_error| append_cause(rollback_error, cause))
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
        self.rollback_inner()
    }

    fn rollback_inner(&mut self) -> Result<()> {
        let restored_old = self.restore_old_entity()?;
        // Match C++: `rolled_back` records that the filesystem was restored,
        // not that the old process started successfully. A relaunch error is
        // logged and returned for this attempt, but must not turn the already
        // restored filesystem back into a retryable rollback_pending state.
        self.transition(JournalState::RolledBack)?;
        if restored_old {
            self.relaunch_old_after_rollback()?;
        }
        Ok(())
    }

    /// Returns true only when this call moved `old/` back into the install
    /// position. Existing-install and first-install rollbacks return false.
    fn restore_old_entity(&mut self) -> Result<bool> {
        let install = self.policy.install_entity(self.journal.install_mode);
        if !self.old_path.exists() {
            // Crash after both rollback renames but before `rolled_back` was
            // persisted: old/ is gone, the new entity is in rejected/, and the
            // restored old entity occupies the install position. Recovery must
            // still perform the one old-process launch for this attempt.
            let restored_before_crash =
                install.exists() && !self.new_path.exists() && self.rejected_path.exists();
            // First install after the new entity was already installed: keep
            // it for inspection. Before swap, `new/` is still in the transaction
            // directory and there was no old entity to restore either.
            if restored_before_crash {
                return Ok(true);
            }
            if install.exists() || self.new_path.exists() {
                return Ok(false);
            }
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "rollback",
                "old entity is missing and neither install nor new payload exists",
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
        Ok(true)
    }

    fn relaunch_old_after_rollback(&self) -> Result<()> {
        let relaunch = self.policy.relaunch_path();
        if !relaunch.exists() {
            return Err(Error::new(
                ErrorCode::NotFound,
                "rollback",
                format!("旧版恢复后找不到重启程序 {}", relaunch.display()),
            ));
        }
        // Empty values make the old process ignore a stale handshake without
        // depending on platform-specific environment removal semantics.
        let environment = vec![
            (ENV_ENDPOINT.to_string(), String::new()),
            (ENV_UPDATE_ID.to_string(), String::new()),
            (ENV_NONCE.to_string(), String::new()),
        ];
        let result = process::spawn_relaunch_with_audit(
            &relaunch,
            &self.policy.relaunch_args,
            &self.policy.install_root,
            &environment,
            self.policy.relaunch_in_active_session,
            #[cfg(windows)]
            Some(self.policy.relaunch_token).filter(|token| !token.is_null()),
            #[cfg(not(windows))]
            None,
        );
        match result {
            Ok(spawned) => {
                #[cfg(windows)]
                {
                    if !spawned.privilege_audit.is_empty() {
                        transaction_note(&self.policy, &spawned.privilege_audit);
                    }
                    if !spawned.api.is_empty() {
                        transaction_note(
                            &self.policy,
                            &format!("relaunch old api={}", spawned.api),
                        );
                    }
                }
                let _ = spawned.child;
                Ok(())
            }
            Err(error) => {
                transaction_note(
                    &self.policy,
                    &format!("relaunch old failed: {}", error.message),
                );
                Err(Error::new(
                    error.code,
                    "rollback",
                    format!("旧版已恢复，但重启旧程序失败：{error}"),
                )
                .with_sys_error(error.sys_error))
            }
        }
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
        if self.journal.state != JournalState::Committed {
            self.record_applied_build()?;
            self.transition(JournalState::Committed)?;
            failpoint::hit("commit");
        }
        self.drop_preserved_sources();
        if self.policy.keep_backups == 0 {
            if let Err(error) = fsutil::remove_any(&self.old_path) {
                transaction_note(
                    &self.policy,
                    &format!(
                        "entity remove failed: old sys={} reason={}",
                        error.sys_error, error.message
                    ),
                );
            }
            if let Err(error) = fsutil::remove_any(&self.rejected_path) {
                transaction_note(
                    &self.policy,
                    &format!(
                        "entity remove failed: rejected sys={} reason={}",
                        error.sys_error, error.message
                    ),
                );
            }
        }
        Ok(())
    }
}

impl Transaction {
    fn stage_landed_acl(&self, target_is_directory: bool) -> Result<()> {
        let baseline = &self.policy.install_root;
        match crate::windows_acl::stage_transaction_dacl(
            &self.new_path,
            baseline,
            target_is_directory,
        ) {
            Ok(audit) => {
                #[cfg(windows)]
                transaction_note(&self.policy, &format!("transaction acl staged: {audit}"));
                #[cfg(not(windows))]
                let _ = audit;
                Ok(())
            }
            Err(fault) => {
                #[cfg(windows)]
                transaction_note(
                    &self.policy,
                    &format!(
                        "transaction acl staged: source=unknown users=absent entries=0/0 \
                         inherit=0 failed=1 code={} sys={} reason={}",
                        fault.code.as_str(),
                        fault.sys_error,
                        fault.message
                    ),
                );
                Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "materialize",
                    format!(
                        "无法为事务落地文件定型访问权：{}（原因：{}）",
                        self.new_path.display(),
                        fault.message
                    ),
                )
                .with_sys_error(fault.sys_error))
            }
        }
    }
}

fn append_cause(mut error: Error, cause: &Error) -> Error {
    error
        .message
        .push_str(&format!("；回滚前原因：{}: {}", cause.stage, cause.message));
    error
}

fn transaction_note(policy: &ApplyPolicy, line: &str) {
    eprintln!("{line}");
    if policy.work_root.as_os_str().is_empty() {
        return;
    }
    if fs::create_dir_all(&policy.work_root).is_err() {
        return;
    }
    use std::io::Write;
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(policy.work_root.join("relayup.log"))
    {
        let _ = writeln!(file, "{line}");
    }
}

fn copy_preserved_entity(source: &Path, destination: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(source)?;
    if crate::policy::path_is_link(source)? || !meta.file_type().is_file() && !meta.is_dir() {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "preserve",
            "preserved item must be a regular file or directory without links",
        ));
    }
    if meta.is_dir() {
        // No payload-wide quota applies to pre-existing user data; copy the
        // actual old tree while retaining its file modes and rejecting links.
        copy_preserved_tree(source, destination)
    } else {
        fsutil::copy_file_limited(source, destination, u64::MAX).map(|_| ())
    }
}

fn copy_preserved_tree(source: &Path, destination: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(source)?;
    if crate::policy::path_is_link(source)? {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "preserve",
            "preserved directories must not contain symbolic links",
        ));
    }
    if meta.is_dir() {
        fs::create_dir_all(destination)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_preserved_tree(&entry.path(), &destination.join(entry.file_name()))?;
        }
        // Make a read-only source directory writable long enough to create
        // children, then restore its original mode after the last entry.
        copy_tree_permissions(source, destination)?;
    } else if meta.is_file() {
        fsutil::copy_file_limited(source, destination, u64::MAX)?;
    } else {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "preserve",
            "preserved tree contains a special file",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn make_tree_writable(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(root)?;
    if meta.is_dir() {
        fs::set_permissions(
            root,
            fs::Permissions::from_mode(meta.permissions().mode() | 0o700),
        )?;
        for entry in fs::read_dir(root)? {
            make_tree_writable(&entry?.path())?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_tree_writable(_root: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn make_entity_movable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        let mode = meta.permissions().mode();
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700))?;
    }
    Ok(())
}

#[cfg(unix)]
fn restore_tree_modes(source: &Path, destination: &Path) -> Result<()> {
    // `old/` remains untouched until after commit, including its original
    // permission bits, so recovery can always restore the authoritative mode.
    let source_meta = fs::symlink_metadata(source)?;
    if source_meta.is_dir() {
        for entry in fs::read_dir(source)? {
            let source_child = entry?.path();
            let child_meta = fs::symlink_metadata(&source_child)?;
            if child_meta.is_dir() {
                let file_name = source_child.file_name().ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidState,
                        "preserve",
                        "invalid preserved child",
                    )
                })?;
                restore_tree_modes(&source_child, &destination.join(file_name))?;
            }
        }
        fs::set_permissions(destination, source_meta.permissions())?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_entity_movable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn restore_tree_modes(_source: &Path, _destination: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn copy_tree_permissions(source: &Path, destination: &Path) -> Result<()> {
    fs::set_permissions(destination, fs::metadata(source)?.permissions())?;
    Ok(())
}

#[cfg(not(unix))]
fn copy_tree_permissions(_source: &Path, _destination: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_error_keeps_its_code_and_appends_original_cause() {
        let rollback = Error::new(ErrorCode::FileLocked, "rollback", "new process is alive")
            .retryable()
            .with_sys_error(13);
        let cause = Error::new(ErrorCode::Timeout, "health", "ready report timed out");
        let combined = append_cause(rollback, &cause);
        assert_eq!(combined.code, ErrorCode::FileLocked);
        assert!(combined.retryable);
        assert_eq!(combined.sys_error, 13);
        assert!(combined.message.contains("new process is alive"));
        assert!(combined
            .message
            .contains("回滚前原因：health: ready report timed out"));
    }
}
