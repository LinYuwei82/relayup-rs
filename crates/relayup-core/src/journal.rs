use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{read_limited, write_atomic};
use crate::hash::is_lower_sha256_hex;
use crate::manifest::InstallMode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const JOURNAL_SCHEMA: u32 = 1;
pub const UPDATE_ID_DOMAIN: &[u8] = b"relayup-rs/update-id/v1";
pub const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum JournalState {
    #[default]
    Prepared,
    Materializing,
    Ready,
    Applying,
    Applied,
    HealthWait,
    HealthPassed,
    Committed,
    RollbackPending,
    RolledBack,
}

impl JournalState {
    pub fn as_str(self) -> &'static str {
        match self {
            JournalState::Prepared => "prepared",
            JournalState::Materializing => "materializing",
            JournalState::Ready => "ready",
            JournalState::Applying => "applying",
            JournalState::Applied => "applied",
            JournalState::HealthWait => "health_wait",
            JournalState::HealthPassed => "health_passed",
            JournalState::Committed => "committed",
            JournalState::RollbackPending => "rollback_pending",
            JournalState::RolledBack => "rolled_back",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, JournalState::Committed | JournalState::RolledBack)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub schema: u32,
    pub product: String,
    pub update_id: String,
    pub from_version: String,
    pub from_build: u64,
    pub to_version: String,
    pub to_build: u64,
    pub artifact_sha256: String,
    pub artifact_size: u64,
    pub install_mode: InstallMode,
    pub payload_name: String,
    pub manifest_raw: String,
    pub manifest_signature: String,
    pub manifest_key_id: String,
    pub state: JournalState,
    pub revision: u64,
    pub health_nonce: String,
    pub child_pid: u64,
    pub child_start_id: String,
    pub health_passed: bool,
    #[serde(default)]
    pub recovery_count: u32,
    /// Filled in by the host when the detached updater dies or the wait times
    /// out; the updater itself never writes this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updater_failure: Option<UpdaterFailure>,
}

/// Bounded diagnostic of a failed handoff. Never carries the full log so the
/// journal stays small.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterFailure {
    pub exit_code: Option<i32>,
    pub stderr_tail: String,
    pub log_path: String,
}

pub const STDERR_TAIL_BYTES: u64 = 4096;

impl UpdaterFailure {
    pub fn summary(&self) -> String {
        let code = match self.exit_code {
            Some(code) => format!("updater exited with code {code}"),
            None => "updater still running or exit code unavailable".to_string(),
        };
        if self.stderr_tail.is_empty() {
            format!("{code}; log: {}", self.log_path)
        } else {
            format!(
                "{code}; log: {}; stderr: {}",
                self.log_path, self.stderr_tail
            )
        }
    }
}

/// Last `max_bytes` of a file, dropping a partial first line when truncated.
pub fn read_tail(path: &Path, max_bytes: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(metadata) = std::fs::metadata(path) else {
        return String::new();
    };
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let truncated = metadata.len() > max_bytes;
    if truncated && file.seek(SeekFrom::End(-(max_bytes as i64))).is_err() {
        return String::new();
    }
    let mut buffer = Vec::new();
    if file.read_to_end(&mut buffer).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buffer).trim_end().to_string();
    match truncated.then(|| text.split_once('\n')).flatten() {
        Some((_, rest)) => rest.to_string(),
        None => text,
    }
}

/// Best-effort recording of a failed handoff. Leaves the journal untouched
/// once it reached a terminal state.
pub fn record_updater_failure(path: &Path, failure: &UpdaterFailure) -> Result<()> {
    let mut journal = read(path)?;
    if journal.state.is_terminal() {
        return Ok(());
    }
    journal.updater_failure = Some(failure.clone());
    write(&journal, path)
}

impl Journal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        product: &str,
        from_version: &str,
        from_build: u64,
        to_version: &str,
        to_build: u64,
        artifact_sha256: &str,
        artifact_size: u64,
        install_mode: InstallMode,
        manifest_raw: &[u8],
        manifest_signature: &str,
        manifest_key_id: &str,
        health_nonce: &str,
    ) -> Self {
        let update_id = derive_update_id(product, manifest_raw, manifest_signature);
        Self {
            schema: JOURNAL_SCHEMA,
            product: product.to_string(),
            update_id,
            from_version: from_version.to_string(),
            from_build,
            to_version: to_version.to_string(),
            to_build,
            artifact_sha256: artifact_sha256.to_string(),
            artifact_size,
            install_mode,
            payload_name: "payload".to_string(),
            manifest_raw: String::from_utf8_lossy(manifest_raw).into_owned(),
            manifest_signature: manifest_signature.to_string(),
            manifest_key_id: manifest_key_id.to_string(),
            state: JournalState::Prepared,
            revision: 0,
            health_nonce: health_nonce.to_string(),
            child_pid: 0,
            child_start_id: String::new(),
            health_passed: false,
            recovery_count: 0,
            updater_failure: None,
        }
    }

    pub fn validate_identity(&self) -> Result<()> {
        if self.schema != JOURNAL_SCHEMA {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                format!("unsupported journal schema {}", self.schema),
            ));
        }
        if self.product.trim().is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal product is empty",
            ));
        }
        if self.to_version.trim().is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal target version is empty",
            ));
        }
        if !is_lower_sha256_hex(&self.artifact_sha256) {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal artifact sha256 is invalid",
            ));
        }
        if self.manifest_raw.trim().is_empty()
            || self.manifest_signature.trim().is_empty()
            || self.health_nonce.trim().is_empty()
        {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal is missing manifest binding or health nonce",
            ));
        }
        let expected = derive_update_id(
            &self.product,
            self.manifest_raw.as_bytes(),
            &self.manifest_signature,
        );
        if expected != self.update_id {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal update_id does not match its manifest binding",
            ));
        }
        Ok(())
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self)
            .map_err(|error| Error::new(ErrorCode::InvalidJournal, "journal", error.to_string()))
    }
}

pub fn derive_update_id(product: &str, manifest_raw: &[u8], signature: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(UPDATE_ID_DOMAIN);
    hasher.update((product.len() as u64).to_be_bytes());
    hasher.update(product.as_bytes());
    hasher.update((manifest_raw.len() as u64).to_be_bytes());
    hasher.update(manifest_raw);
    hasher.update((signature.len() as u64).to_be_bytes());
    hasher.update(signature.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn parse(bytes: &[u8]) -> Result<Journal> {
    let journal: Journal = serde_json::from_slice(bytes).map_err(|error| {
        Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            format!("invalid journal JSON: {error}"),
        )
    })?;
    journal.validate_identity()?;
    Ok(journal)
}

pub fn read(path: &Path) -> Result<Journal> {
    let bytes = read_limited(path, MAX_JOURNAL_BYTES)?;
    parse(&bytes)
}

pub fn read_optional(path: &Path) -> Result<Option<Journal>> {
    match read(path) {
        Ok(journal) => Ok(Some(journal)),
        Err(error) if error.code == ErrorCode::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn write(journal: &Journal, path: &Path) -> Result<()> {
    write_atomic(path, &journal.serialize()?)
}

pub fn journal_path(work_root: &Path, update_id: &str) -> PathBuf {
    work_root.join(format!("journal-{update_id}.json"))
}

/// Returns pending (non-terminal) handoff journals, newest first. Unreadable
/// journals are skipped so one corrupt file cannot block recovery of others.
pub fn find_pending(work_root: &Path, limit: usize) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(work_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut pending: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_journal = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| name.starts_with("journal-") && name.ends_with(".json"))
            .unwrap_or(false);
        if !is_journal {
            continue;
        }
        match read(&path) {
            Ok(journal) if !journal.state.is_terminal() => {
                let modified = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                pending.push((modified, path));
            }
            _ => {}
        }
    }
    pending.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    pending.truncate(limit);
    Ok(pending.into_iter().map(|(_, path)| path).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Journal {
        Journal::new(
            "demo",
            "1.0.0",
            1,
            "2.0.0",
            2,
            &"a".repeat(64),
            0,
            InstallMode::Tree,
            b"{\"product\":\"demo\"}",
            "c2ln",
            "release",
            "00112233445566778899aabbccddeeff",
        )
    }

    #[test]
    fn update_id_is_deterministic_and_binds_inputs() {
        let first = derive_update_id("demo", b"manifest", "sig");
        let second = derive_update_id("demo", b"manifest", "sig");
        let third = derive_update_id("demo", b"manifest", "other");
        assert_eq!(first, second);
        assert_ne!(first, third);
    }

    #[test]
    fn journal_roundtrip_and_identity_validation() {
        let journal = sample();
        journal.validate_identity().unwrap();
        let bytes = journal.serialize().unwrap();
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed.update_id, journal.update_id);
        assert_eq!(parsed.state, JournalState::Prepared);
    }

    #[test]
    fn rejects_tampered_update_id() {
        let mut journal = sample();
        journal.update_id = "b".repeat(64);
        assert_eq!(
            journal.validate_identity().unwrap_err().code,
            ErrorCode::InvalidJournal
        );
    }

    #[test]
    fn journal_preserves_from_and_to_build_as_64bit() {
        let journal = Journal::new(
            "demo",
            "1.0.0",
            202612011500,
            "2.0.0",
            202612011501,
            &"a".repeat(64),
            0,
            InstallMode::Tree,
            b"{\"product\":\"demo\"}",
            "c2ln",
            "release",
            "00112233445566778899aabbccddeeff",
        );
        let parsed = parse(&journal.serialize().unwrap()).unwrap();
        assert_eq!(parsed.from_version, "1.0.0");
        assert_eq!(parsed.from_build, 202612011500);
        assert_eq!(parsed.to_build, 202612011501);
    }

    #[test]
    fn atomic_journal_write() {
        let root = tempfile::tempdir().unwrap();
        let path = journal_path(root.path(), &sample().update_id);
        let journal = sample();
        write(&journal, &path).unwrap();
        assert_eq!(read(&path).unwrap().update_id, journal.update_id);
    }
}
