use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{read_limited, write_atomic};
use crate::hash::is_lower_sha256_hex;
use crate::manifest::InstallMode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const JOURNAL_SCHEMA: u32 = 4;
/// Domain string of the update-id hash. Byte-compatible with the C++
/// reference implementation (`"relayup-update-v2"` + a NUL separator).
pub const UPDATE_ID_DOMAIN: &[u8] = b"relayup-update-v2";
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
    /// Tree-archive rollout fields; empty/zero for plain artifacts. The C++
    /// reference always writes them, so they serialize even when unset.
    #[serde(default)]
    pub archive_sha256: String,
    #[serde(default)]
    pub archive_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_expanded_size: Option<u64>,
    pub install_mode: InstallMode,
    /// Trusted-policy subset requested by this transaction, in canonical
    /// sorted/deduplicated form. Empty and therefore omitted by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_paths: Vec<String>,
    /// First-stage copy progress; always a subset of `preserved_paths`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_carried: Vec<String>,
    #[serde(rename = "payload_file")]
    pub payload_name: String,
    /// Raw (decoded) manifest payload bytes bound to the signature. Wire
    /// spelling is the canonical base64 text `manifest_payload_b64`.
    #[serde(
        rename = "manifest_payload_b64",
        serialize_with = "serialize_manifest_payload",
        deserialize_with = "deserialize_manifest_payload"
    )]
    pub manifest_raw: Vec<u8>,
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
    /// Platform code-signature verdict recorded by the helper/verifier. The
    /// C++ reference writes all four fields even when empty.
    #[serde(default)]
    pub platform_signature_mode: String,
    #[serde(default)]
    pub platform_signature_status: String,
    #[serde(default)]
    pub platform_signature_code: String,
    #[serde(default)]
    pub platform_signature_reason: String,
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

fn serialize_manifest_payload<S>(
    value: &[u8],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&crate::envelope::canonical_base64_encode(value))
}

fn deserialize_manifest_payload<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let text = String::deserialize(deserializer)?;
    crate::envelope::canonical_base64_decode(&text, crate::fsutil::MAX_MANIFEST_BYTES)
        .map_err(serde::de::Error::custom)
}

/// Canonical preserved-list form shared by policy, journals and helper config.
/// Empty entries are discarded; `String` ordering is raw UTF-8 byte ordering.
pub fn normalize_preserved<I, S>(paths: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut normalized: Vec<String> = paths
        .into_iter()
        .map(|path| path.as_ref().to_string())
        .filter(|path| !path.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

/// Platform-neutral shape gate for preserved paths. Native `Path::is_absolute`
/// alone disagrees between POSIX and Windows for `/x`, `C:x` and UNC paths, so
/// those forms are rejected from their leading bytes first.
pub fn is_safe_preserved_relative(relative: &str) -> bool {
    if relative.is_empty() || relative.starts_with('/') || relative.starts_with('\\') {
        return false;
    }
    let bytes = relative.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && (bytes[0].is_ascii_alphabetic()) {
        return false;
    }
    // Split the original text rather than relying on `Path::components()`:
    // Rust folds `./` and repeated separators before inspection. Empty
    // segments reject repeated/trailing separators; dot segments reject
    // non-canonical paths. On POSIX a backslash is an ordinary filename
    // character; Windows treats both '/' and '\\' as separators.
    for segment in relative.split(std::path::is_separator) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    let path = Path::new(relative);
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

pub(crate) fn validate_preserved_lists(journal: &Journal) -> Result<()> {
    if journal.install_mode == InstallMode::File && !journal.preserved_paths.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            "file install mode does not support preserved_paths",
        ));
    }
    if journal.preserved_paths != normalize_preserved(&journal.preserved_paths) {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            "preserved_paths must be sorted, deduplicated and canonical",
        ));
    }
    if journal.preserved_carried != normalize_preserved(&journal.preserved_carried) {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            "preserved_carried must be sorted, deduplicated and canonical",
        ));
    }
    for (index, relative) in journal.preserved_paths.iter().enumerate() {
        if !is_safe_preserved_relative(relative) {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                format!("preserved_paths item {index} is not a safe relative path"),
            ));
        }
    }
    if !journal
        .preserved_carried
        .iter()
        .all(|carried| journal.preserved_paths.binary_search(carried).is_ok())
    {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            "preserved_carried must be a subset of preserved_paths",
        ));
    }
    Ok(())
}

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

/// Best-effort recording of a failed handoff. Committed journals are final;
/// rolled-back journals can still carry the diagnostics of the failed attempt.
pub fn record_updater_failure(path: &Path, failure: &UpdaterFailure) -> Result<()> {
    let mut journal = read(path)?;
    if journal.state == JournalState::Committed {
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
            archive_sha256: String::new(),
            archive_size: 0,
            archive_expanded_size: None,
            install_mode,
            preserved_paths: Vec::new(),
            preserved_carried: Vec::new(),
            payload_name: "payload".to_string(),
            manifest_raw: manifest_raw.to_vec(),
            manifest_signature: manifest_signature.to_string(),
            manifest_key_id: manifest_key_id.to_string(),
            state: JournalState::Prepared,
            revision: 0,
            health_nonce: health_nonce.to_string(),
            child_pid: 0,
            child_start_id: String::new(),
            health_passed: false,
            recovery_count: 0,
            platform_signature_mode: String::new(),
            platform_signature_status: String::new(),
            platform_signature_code: String::new(),
            platform_signature_reason: String::new(),
            updater_failure: None,
        }
    }

    pub fn validate_identity(&self) -> Result<()> {
        if self.schema != JOURNAL_SCHEMA {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "journal",
                format!("only journal schema {JOURNAL_SCHEMA} is supported"),
            ));
        }
        if self.product.is_empty() || self.to_version.is_empty() || self.to_build == 0 {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal is missing product/version/build",
            ));
        }
        if !is_lower_sha256_hex(&self.artifact_sha256) {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal artifact sha256 is invalid",
            ));
        }
        if self.archive_sha256.is_empty() != self.archive_expanded_size.is_none()
            || (!self.archive_sha256.is_empty() && !is_lower_sha256_hex(&self.archive_sha256))
        {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "archive journals must carry both archive_sha256 and archive_expanded_size",
            ));
        }
        if self.manifest_raw.is_empty() || self.manifest_signature.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "v3 updates must bind a signed manifest",
            ));
        }
        if self.install_mode == InstallMode::File {
            let payload = Path::new(&self.payload_name);
            if self.payload_name.is_empty()
                || payload.is_absolute()
                || crate::policy::normalize_lexically(payload) != payload
                || self.payload_name.contains("..")
            {
                return Err(Error::new(
                    ErrorCode::InvalidJournal,
                    "journal",
                    "file-mode payload_file is invalid",
                ));
            }
        }
        if matches!(
            self.state,
            JournalState::HealthWait
                | JournalState::HealthPassed
                | JournalState::RollbackPending
                | JournalState::Committed
        ) && self.health_nonce.is_empty()
        {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "health transaction is missing its nonce",
            ));
        }
        if !self.platform_signature_mode.is_empty()
            && !matches!(
                self.platform_signature_mode.as_str(),
                "disabled" | "strict" | "log_only"
            )
        {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "unknown platform signature mode",
            ));
        }
        if !self.platform_signature_status.is_empty()
            && !matches!(
                self.platform_signature_status.as_str(),
                "verified"
                    | "unsigned"
                    | "untrusted"
                    | "expired"
                    | "revoked"
                    | "invalid"
                    | "unsupported"
                    | "not_checked"
            )
        {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "unknown platform signature status",
            ));
        }
        let expected =
            derive_update_id(&self.product, &self.manifest_raw, &self.manifest_signature);
        if expected != self.update_id {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                "journal update_id does not match its manifest binding",
            ));
        }
        validate_preserved_lists(self)?;
        Ok(())
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        self.validate_identity()?;
        let value = serde_json::to_value(self)
            .map_err(|error| Error::new(ErrorCode::InvalidJournal, "journal", error.to_string()))?;
        Ok(crate::wire::dump(&value, 2).into_bytes())
    }
}

/// Derives the update id exactly like the C++ reference:
/// SHA-256 over `"relayup-update-v2"` + NUL + three 64-bit big-endian
/// length-prefixed domains (product bytes, manifest payload bytes, signature
/// base64 text bytes), hex-encoded lowercase.
pub fn derive_update_id(product: &str, manifest_raw: &[u8], signature: &str) -> String {
    fn update_part(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    let mut hasher = Sha256::new();
    hasher.update(UPDATE_ID_DOMAIN);
    hasher.update([0u8]);
    update_part(&mut hasher, product.as_bytes());
    update_part(&mut hasher, manifest_raw);
    update_part(&mut hasher, signature.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn parse(bytes: &[u8]) -> Result<Journal> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
        Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            format!("invalid journal JSON: {error}"),
        )
    })?;
    if !value.is_object() {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            "journal JSON must be an object",
        ));
    }
    for forbidden in [
        "install_root",
        "staging_root",
        "backup_root",
        "relaunch_exe",
        "relaunch_args",
        "health_file",
    ] {
        if value.get(forbidden).is_some() {
            return Err(Error::new(
                ErrorCode::InvalidJournal,
                "journal",
                format!("journal must not contain execution path field {forbidden}"),
            ));
        }
    }
    // v2 used the raw-string `manifest_raw` field; v3 must never accept it.
    if value.get("manifest_raw").is_some() {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            "v3 journals must use manifest_payload_b64; the legacy manifest_raw field is not allowed",
        ));
    }
    if value.get("schema").and_then(serde_json::Value::as_u64) != Some(u64::from(JOURNAL_SCHEMA)) {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "journal",
            format!("only journal schema {JOURNAL_SCHEMA} is supported"),
        ));
    }
    let mut journal: Journal = serde_json::from_value(value).map_err(|error| {
        Error::new(
            ErrorCode::InvalidJournal,
            "journal",
            format!("invalid journal JSON: {error}"),
        )
    })?;
    // Online forms are permissive about order, duplicates and empty entries;
    // every parsed journal is normalized before identity/subset validation.
    journal.preserved_paths = normalize_preserved(&journal.preserved_paths);
    journal.preserved_carried = normalize_preserved(&journal.preserved_carried);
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
    let mut roots = vec![work_root.to_path_buf()];
    if let Some(parent) = work_root.parent() {
        roots.push(parent.to_path_buf());
    }
    let mut pending: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let is_handoff = name.starts_with("journal-") && name.ends_with(".json");
            let is_mirror = name == "journal" && path.is_dir();
            if !is_handoff && !is_mirror {
                continue;
            }
            let path = if is_mirror {
                path.join("journal.json")
            } else {
                path
            };
            if !path.is_file() || !seen.insert(path.clone()) {
                continue;
            }
            match read(&path) {
                Ok(journal) if !journal.state.is_terminal() => {
                    let modified = path
                        .metadata()
                        .and_then(|meta| meta.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    pending.push((modified, path));
                }
                _ => {}
            }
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
    fn update_id_matches_the_cpp_protocol_vector() {
        // tests/vectors/protocol_vectors.json helper_requests[0]: the Rust
        // derivation must be byte-compatible with the C++ reference.
        assert_eq!(
            derive_update_id("demo", b"{\"version\":\"1.3.0\"}", "c2ln"),
            "09bd7941dbab81345f13f0c82d47a9131d9f1bcbd5440a1f319538de1e05744d"
        );
    }

    #[test]
    fn journal_wire_uses_canonical_manifest_payload_b64() {
        let value: serde_json::Value =
            serde_json::from_slice(&sample().serialize().unwrap()).unwrap();
        assert_eq!(value["schema"], serde_json::json!(4));
        assert_eq!(
            value["manifest_payload_b64"],
            serde_json::json!(crate::envelope::canonical_base64_encode(
                b"{\"product\":\"demo\"}"
            ))
        );
        assert!(value.get("manifest_raw").is_none());
    }

    #[test]
    fn rejects_legacy_journal_wire_spellings() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&sample().serialize().unwrap()).unwrap();
        let object = value.as_object_mut().unwrap();
        let payload = object.remove("manifest_payload_b64").unwrap();
        object.insert("manifest_raw".to_string(), payload);
        let error = parse(&serde_json::to_vec(&value).unwrap()).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidJournal);
        assert!(error.message.contains("manifest_raw"), "{}", error.message);
    }

    #[test]
    fn rejects_invalid_identity_fields_like_cpp() {
        let mut journal = sample();
        journal.to_build = 0;
        assert_eq!(
            journal.validate_identity().unwrap_err().code,
            ErrorCode::InvalidJournal
        );

        let mut journal = sample();
        journal.archive_sha256 = "a".repeat(64);
        assert!(journal.validate_identity().is_err());
        journal.archive_expanded_size = Some(1);
        assert!(journal.validate_identity().is_ok());

        let mut journal = sample();
        journal.platform_signature_mode = "unknown".into();
        assert!(journal.validate_identity().is_err());
        journal.platform_signature_mode = "strict".into();
        journal.platform_signature_status = "unknown".into();
        assert!(journal.validate_identity().is_err());
        journal.platform_signature_status = "verified".into();
        assert!(journal.validate_identity().is_ok());
    }

    #[test]
    fn file_payload_and_execution_path_fields_are_rejected() {
        let mut journal = sample();
        journal.install_mode = InstallMode::File;
        journal.payload_name = "../outside".into();
        assert!(journal.validate_identity().is_err());
        journal.payload_name = "app.bin".into();
        assert!(journal.validate_identity().is_ok());

        let mut value: serde_json::Value =
            serde_json::from_slice(&sample().serialize().unwrap()).unwrap();
        value["relaunch_exe"] = "../evil".into();
        let error = parse(&serde_json::to_vec(&value).unwrap()).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidJournal);
        assert!(error.message.contains("relaunch_exe"));
    }

    #[test]
    fn prepared_journal_may_defer_nonce_but_health_states_must_have_one() {
        let mut journal = sample();
        journal.health_nonce.clear();
        assert!(journal.validate_identity().is_ok());
        journal.state = JournalState::HealthWait;
        assert!(journal.validate_identity().is_err());
        journal.health_nonce = "nonce".into();
        assert!(journal.validate_identity().is_ok());
    }

    #[test]
    fn rejects_old_journal_schema() {
        for schema in [1u32, 2, 3, 5] {
            let mut value: serde_json::Value =
                serde_json::from_slice(&sample().serialize().unwrap()).unwrap();
            value["schema"] = serde_json::json!(schema);
            let error = parse(&serde_json::to_vec(&value).unwrap()).unwrap_err();
            assert_eq!(error.code, ErrorCode::Unsupported, "schema {schema}");
            assert!(error.message.contains("schema 4"), "{}", error.message);
        }
    }

    #[test]
    fn rejects_non_canonical_manifest_payload_b64() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&sample().serialize().unwrap()).unwrap();
        value["manifest_payload_b64"] = serde_json::json!("abc");
        assert!(parse(&serde_json::to_vec(&value).unwrap()).is_err());
        value["manifest_payload_b64"] = serde_json::json!("eyJ2ZXJzaW9uIjoiMS4zLjAifQ=");
        assert!(parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn rejects_journal_without_manifest_binding() {
        let mut journal = sample();
        journal.manifest_raw = Vec::new();
        let error = journal.validate_identity().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidJournal);
        assert!(
            error.message.contains("signed manifest"),
            "{}",
            error.message
        );

        let mut journal = sample();
        journal.manifest_signature = "   ".to_string();
        assert_eq!(
            journal.validate_identity().unwrap_err().code,
            ErrorCode::InvalidJournal
        );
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
    fn preserved_lists_normalize_and_enforce_subset_and_mode() {
        let mut journal = sample();
        journal.preserved_paths =
            normalize_preserved([" data/b ", "data/a", "data/a", "", "data/b", "data/b"]);
        // Whitespace is an ordinary filename character; empty entries alone
        // are discarded by normalization.
        assert_eq!(journal.preserved_paths, [" data/b ", "data/a", "data/b"]);
        journal.preserved_paths = normalize_preserved(["settings", "data/a", "data/a"]);
        assert_eq!(journal.preserved_paths, ["data/a", "settings"]);
        journal.preserved_carried = vec!["data/a".into()];
        journal.validate_identity().unwrap();
        let bytes = journal.serialize().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["preserved_paths"],
            serde_json::json!(["data/a", "settings"])
        );
        assert_eq!(value["preserved_carried"], serde_json::json!(["data/a"]));

        let mut duplicate = journal.clone();
        duplicate.preserved_paths.push("data/a".into());
        assert_eq!(
            duplicate.validate_identity().unwrap_err().code,
            ErrorCode::InvalidJournal
        );

        let mut escaped = journal.clone();
        escaped.preserved_carried = vec!["other".into()];
        assert_eq!(
            escaped.validate_identity().unwrap_err().code,
            ErrorCode::InvalidJournal
        );

        let mut file_mode = journal;
        file_mode.install_mode = InstallMode::File;
        assert_eq!(
            file_mode.validate_identity().unwrap_err().code,
            ErrorCode::InvalidJournal
        );
    }

    #[test]
    fn preserved_relative_paths_reject_platform_escape_forms() {
        for path in [
            "",
            "/absolute",
            "\\rooted",
            "C:/windows",
            "C:relative",
            "../escape",
            "data/../../escape",
            "./data",
            "data/./file",
            "data//file",
            "data/",
        ] {
            assert!(!is_safe_preserved_relative(path), "accepted {path:?}");
        }
        for path in ["data/app.db", "settings/config.ini", "a/b/c"] {
            assert!(is_safe_preserved_relative(path), "rejected {path:?}");
        }
        #[cfg(unix)]
        {
            assert!(is_safe_preserved_relative("data\\file"));
            assert!(is_safe_preserved_relative("data\\"));
        }
        #[cfg(windows)]
        {
            // C++ accepts a native separator between normal components; only
            // trailing empty components and escapes are rejected.
            assert!(is_safe_preserved_relative("data\\file"));
            assert!(!is_safe_preserved_relative("data\\"));
            assert!(!is_safe_preserved_relative("data\\..\\escape"));
        }
    }

    #[test]
    fn malformed_preserved_arrays_are_invalid_journals() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&sample().serialize().unwrap()).unwrap();
        value["preserved_paths"] = serde_json::json!("data");
        assert_eq!(
            parse(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .code,
            ErrorCode::InvalidJournal
        );
        value["preserved_paths"] = serde_json::json!(["data", 7]);
        assert_eq!(
            parse(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .code,
            ErrorCode::InvalidJournal
        );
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
