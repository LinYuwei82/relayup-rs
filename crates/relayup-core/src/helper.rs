use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{copy_file_limited, copy_tree_limited, read_limited, remove_any};
use crate::hash::sha256_entity;
use crate::journal::{self, Journal};
use crate::manifest::InstallMode;
use crate::policy::ApplyPolicy;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const HELPER_PROTOCOL: u32 = 4;
pub const HELPER_CONFIG_SCHEMA: u32 = 1;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Frame cap mirroring the C++ helper's `kMaxMessage`.
const MAX_FRAME_BYTES: u32 = 1024 * 1024;

/// Frames on the helper socket/pipe are a big-endian uint32 length followed
/// by the canonical JSON message, exactly like the C++ reference helper.
fn encode_frame(text: &str) -> Vec<u8> {
    let mut out = (text.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(text.as_bytes());
    out
}

fn decode_frame_size(bytes: &[u8; 4]) -> Result<u32> {
    let size = u32::from_be_bytes(*bytes);
    if !(2..=MAX_FRAME_BYTES).contains(&size) {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "helper",
            format!("helper frame length {size} is out of range"),
        ));
    }
    Ok(size)
}

#[cfg(unix)]
fn read_frame<R: std::io::Read>(reader: &mut R) -> Result<String> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let size = decode_frame_size(&header)? as usize;
    let mut body = vec![0u8; size];
    reader.read_exact(&mut body)?;
    String::from_utf8(body).map_err(|_| {
        Error::new(
            ErrorCode::InvalidState,
            "helper",
            "helper frame is not UTF-8",
        )
    })
}

#[cfg(unix)]
fn write_frame<W: std::io::Write>(writer: &mut W, text: &str) -> Result<()> {
    writer.write_all(&encode_frame(text))?;
    writer.flush()?;
    Ok(())
}

/// Trusted helper configuration. In a real deployment this file is owned by
/// root/Administrator and is never derived from a journal or a client request.
/// `load` enforces that ownership (Unix uid 0; Windows SYSTEM, Administrators,
/// or the current elevated user). `load_with_owner_check(path, false)` is the
/// explicit development/test bypass and must not be used in production.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperConfig {
    #[serde(default = "default_schema")]
    pub schema: u32,
    pub socket_path: PathBuf,
    /// Only this uid may submit helper requests (Unix SO_PEERCRED). Optional
    /// in the file format so Windows configs can omit it; validation requires
    /// it on Unix.
    #[serde(default)]
    pub allowed_uid: Option<u32>,
    /// Only this Windows account may submit helper requests. Required on
    /// Windows, where the peer is identified by impersonating the named-pipe
    /// client and comparing the token SID instead of a uid.
    #[serde(default)]
    pub allowed_account: Option<String>,
    pub product: String,
    pub install_root: PathBuf,
    pub work_root: PathBuf,
    pub relaunch_exe: String,
    #[serde(default, deserialize_with = "string_array_or_null")]
    pub relaunch_args: Vec<String>,
    /// Trusted upper bound for client-requested preserved paths. This is
    /// configuration, never a value taken from the journal.
    #[serde(default, deserialize_with = "string_array_or_null")]
    pub preserved_paths: Vec<String>,
    #[serde(
        rename = "public_keys",
        alias = "manifest_public_keys",
        default,
        deserialize_with = "string_array_or_null"
    )]
    pub manifest_public_keys: Vec<String>,
    #[serde(default = "default_health_timeout_ms")]
    pub health_timeout_ms: u64,
    #[serde(default = "default_health_grace_ms")]
    pub health_grace_ms: u64,
    #[serde(default = "default_keep_backups")]
    pub keep_backups: u32,
    #[serde(default = "default_max_payload_bytes")]
    pub max_payload_bytes: u64,
    #[serde(default = "default_max_payload_files")]
    pub max_payload_files: u64,
    #[serde(default)]
    pub require_platform_signature: bool,
    #[serde(default)]
    pub require_notarization: bool,
    #[serde(default)]
    pub notarized_cdhashes: PathBuf,
    #[serde(default)]
    pub require_signing_identity: bool,
    #[serde(default)]
    pub allow_untrusted_platform_signature: bool,
    /// Windows only: relaunch the GUI application inside the active console
    /// user session. A helper hosted as a Windows service runs in Session 0,
    /// where a relaunched GUI would be invisible and the health handshake
    /// would fail; the service sets this to true.
    #[serde(default)]
    pub relaunch_in_active_session: bool,
}

fn string_array_or_null<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Vec<serde_json::Value>>::deserialize(deserializer)?;
    let Some(values) = value else {
        return Ok(Vec::new());
    };
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            value.as_str().map(str::to_owned).ok_or_else(|| {
                serde::de::Error::custom(format!(
                    "array item {index} must be a string; null is only valid for the whole array"
                ))
            })
        })
        .collect()
}

fn default_schema() -> u32 {
    HELPER_CONFIG_SCHEMA
}
fn default_health_timeout_ms() -> u64 {
    30_000
}
fn default_health_grace_ms() -> u64 {
    5_000
}
fn default_keep_backups() -> u32 {
    1
}
fn default_max_payload_bytes() -> u64 {
    8 * 1024 * 1024 * 1024
}
fn default_max_payload_files() -> u64 {
    100_000
}

impl HelperConfig {
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_with_owner_check(path, true)
    }

    /// Loads a helper config. `require_owner = false` is only for development
    /// and tests that run with a config owned by a non-root/non-admin account;
    /// production callers must use [`HelperConfig::load`].
    pub fn load_with_owner_check(path: &Path, require_owner: bool) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let meta = std::fs::metadata(path)?;
            let mode = meta.permissions().mode();
            if mode & 0o022 != 0 {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "helper",
                    format!(
                        "helper config {} must not be group/other writable",
                        path.display()
                    ),
                ));
            }
            if require_owner && meta.uid() != 0 {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "helper",
                    format!(
                        "helper config {} must be owned by root (uid 0), got uid {}",
                        path.display(),
                        meta.uid()
                    ),
                ));
            }
        }
        #[cfg(windows)]
        {
            if require_owner {
                let owner = platform::file_owner_sid(path)?;
                let current = platform::process_user_sid()?;
                let trusted = owner.eq_ignore_ascii_case("S-1-5-18")
                    || owner.eq_ignore_ascii_case("S-1-5-32-544")
                    || owner.eq_ignore_ascii_case(&current);
                if !trusted {
                    return Err(Error::new(
                        ErrorCode::PermissionDenied,
                        "helper",
                        format!(
                            "helper config {} must be owned by SYSTEM, Administrators, or the current elevated user (owner {owner})",
                            path.display()
                        ),
                    ));
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        let _ = require_owner;
        let raw = read_limited(path, MAX_CONFIG_BYTES)?;
        let mut config: Self = serde_json::from_slice(&raw).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("invalid helper config: {error}"),
            )
        })?;
        config.preserved_paths = journal::normalize_preserved(&config.preserved_paths);
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != HELPER_CONFIG_SCHEMA {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("unsupported helper config schema {}", self.schema),
            ));
        }
        if self.socket_path.as_os_str().is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "helper",
                "helper socket path is empty",
            ));
        }
        #[cfg(windows)]
        {
            let account = self.allowed_account.as_deref().unwrap_or_default();
            if account.trim().is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "helper",
                    "helper config must set allowed_account on Windows",
                ));
            }
            let pipe = self.socket_path.to_string_lossy();
            if !pipe.starts_with(r"\\.\pipe\") {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "helper",
                    format!("helper socket_path must be a named pipe path, got {pipe}"),
                ));
            }
        }
        #[cfg(unix)]
        {
            if self.allowed_uid.is_none() {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "helper",
                    "helper config must set allowed_uid on Unix",
                ));
            }
        }
        self.policy().validate()
    }

    pub fn policy(&self) -> ApplyPolicy {
        ApplyPolicy {
            product: self.product.clone(),
            install_root: self.install_root.clone(),
            work_root: self.work_root.clone(),
            relaunch_exe: self.relaunch_exe.clone(),
            relaunch_args: self.relaunch_args.clone(),
            preserved_paths: self.preserved_paths.clone(),
            manifest_public_keys: self.manifest_public_keys.clone(),
            health_timeout: Duration::from_millis(self.health_timeout_ms),
            health_grace: Duration::from_millis(self.health_grace_ms),
            keep_backups: self.keep_backups,
            max_payload_bytes: self.max_payload_bytes,
            max_payload_files: self.max_payload_files,
            require_platform_signature: self.require_platform_signature,
            require_notarization: self.require_notarization,
            notarized_cdhashes: self.notarized_cdhashes.clone(),
            require_signing_identity: self.require_signing_identity,
            allow_untrusted_platform_signature: self.allow_untrusted_platform_signature,
            relaunch_in_active_session: self.relaunch_in_active_session,
            #[cfg(windows)]
            relaunch_token: std::ptr::null_mut(),
        }
    }
}

/// One helper request: the full journal plus the staged payload path. The
/// C++ v3 wire embeds the journal (`update`) instead of a path reference, so
/// the helper never depends on client-readable files.
#[derive(Debug, Clone)]
pub struct HelperRequest {
    pub journal: Journal,
    pub payload_path: PathBuf,
}

/// Serializes a helper v3 request exactly like the C++ reference
/// `helper_request_json`: canonical sorted-key JSON with a trailing newline.
pub fn helper_request_json(request: &HelperRequest) -> Result<String> {
    let update = serde_json::to_value(&request.journal)
        .map_err(|error| Error::new(ErrorCode::Internal, "helper", error.to_string()))?;
    let mut root = serde_json::Map::new();
    root.insert("relayup".into(), serde_json::json!(HELPER_PROTOCOL));
    root.insert("action".into(), serde_json::json!("apply"));
    root.insert("update".into(), update);
    root.insert(
        "payload".into(),
        serde_json::json!(request.payload_path.to_string_lossy()),
    );
    Ok(crate::wire::dump(&serde_json::Value::Object(root), 0))
}

/// Parses a helper v3 request, mirroring the C++ `parse_helper_request`
/// failure taxonomy: foreign versions are Unsupported, a non-apply action or
/// bad payload reference is InvalidState, a missing/broken update block is an
/// InvalidJournal.
pub fn parse_helper_request(text: &str) -> Result<HelperRequest> {
    let root: serde_json::Value = serde_json::from_str(text).map_err(|error| {
        Error::new(
            ErrorCode::InvalidState,
            "helper",
            format!("助手请求不是合法 JSON: {error}"),
        )
    })?;
    let object = root
        .as_object()
        .ok_or_else(|| Error::new(ErrorCode::InvalidState, "helper", "助手请求不是 JSON 对象"))?;
    if object.get("relayup").and_then(serde_json::Value::as_u64) != Some(u64::from(HELPER_PROTOCOL))
    {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "helper",
            "助手协议版本不匹配",
        ));
    }
    if object.get("action").and_then(serde_json::Value::as_str) != Some("apply") {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "helper",
            "助手只接受 apply 动作",
        ));
    }
    let update = object.get("update").ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidJournal,
            "helper",
            "助手请求缺少 update 对象",
        )
    })?;
    let journal = journal::parse(
        serde_json::to_vec(update)
            .map_err(|error| Error::new(ErrorCode::InvalidJournal, "helper", error.to_string()))?
            .as_slice(),
    )?;
    let payload = object
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let payload_path = Path::new(payload);
    if payload.is_empty() || !payload_path.is_absolute() {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "helper",
            "payload 引用必须是绝对路径",
        ));
    }
    Ok(HelperRequest {
        journal,
        payload_path: payload_path.to_path_buf(),
    })
}

/// Serializes a helper v3 reply exactly like the C++ reference
/// `helper_reply_json`.
pub fn helper_reply_json(ok: bool, code: &str, message: &str) -> String {
    let mut root = serde_json::Map::new();
    root.insert("relayup".into(), serde_json::json!(HELPER_PROTOCOL));
    root.insert("ok".into(), serde_json::json!(ok));
    root.insert("code".into(), serde_json::json!(code));
    root.insert("message".into(), serde_json::json!(message));
    crate::wire::dump(&serde_json::Value::Object(root), 0)
}

/// Serializes a helper v3 reply with the Rust client's terminal-state
/// extension: the applied journal is embedded under `journal` so the client
/// can advance its own journal file. The C++ helper and C++ clients ignore
/// unknown reply members, and replies sealed without a journal stay
/// byte-identical to the reference `helper_reply_json`.
pub fn helper_reply_json_with_journal(
    ok: bool,
    code: &str,
    message: &str,
    final_journal: Option<&Journal>,
) -> String {
    let mut root = serde_json::Map::new();
    root.insert("relayup".into(), serde_json::json!(HELPER_PROTOCOL));
    root.insert("ok".into(), serde_json::json!(ok));
    root.insert("code".into(), serde_json::json!(code));
    root.insert("message".into(), serde_json::json!(message));
    if let Some(journal) = final_journal {
        match serde_json::to_value(journal) {
            Ok(value) => root.insert("journal".into(), value),
            Err(error) => root.insert(
                "message".into(),
                serde_json::json!(format!(
                    "{message}; cannot serialize the applied journal: {error}"
                )),
            ),
        };
    }
    crate::wire::dump(&serde_json::Value::Object(root), 0)
}

/// Parses a helper v3 reply, failing closed on a foreign protocol version.
/// An `ok` reply may carry the applied journal (see
/// [`helper_reply_json_with_journal`]).
fn parse_helper_reply(text: &str) -> Result<Option<Journal>> {
    let root: serde_json::Value = serde_json::from_str(text).map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            "helper",
            format!("助手响应不是 JSON 对象: {error}"),
        )
    })?;
    let object = root
        .as_object()
        .ok_or_else(|| Error::new(ErrorCode::Internal, "helper", "助手响应不是 JSON 对象"))?;
    if object.get("relayup").and_then(serde_json::Value::as_u64) != Some(u64::from(HELPER_PROTOCOL))
    {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "helper",
            "助手响应协议版本不匹配",
        ));
    }
    let ok = object
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !ok {
        let message = object
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        return Err(Error::new(
            ErrorCode::InvalidState,
            "helper",
            if message.is_empty() {
                "helper rejected the request".to_string()
            } else {
                format!("helper rejected: {message}")
            },
        ));
    }
    object
        .get("journal")
        .filter(|value| value.is_object())
        .map(|value| {
            journal::parse(
                serde_json::to_vec(value)
                    .map_err(|error| {
                        Error::new(ErrorCode::InvalidJournal, "helper", error.to_string())
                    })?
                    .as_slice(),
            )
        })
        .transpose()
}

/// Runs the helper accept loop. Unix listens on a socket, Windows on a named
/// pipe; both authorize the peer before touching a journal.
pub fn serve(config: &HelperConfig) -> Result<()> {
    serve_with_shutdown(
        config,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    )
}

/// Same as [`serve`], but returns once `stop` is set. A Windows service uses
/// this so a STOP control can end the blocking accept loop instead of being
/// killed by the SCM.
pub fn serve_with_shutdown(
    config: &HelperConfig,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<()> {
    platform::serve_with_shutdown(config, stop)
}

/// Sends one request to a running helper and returns the resulting journal.
pub fn request(socket: &Path, request: &HelperRequest) -> Result<Journal> {
    platform::request(socket, request)
}

/// Validates a helper request against the protected config, copies the payload
/// into the protected staging area and applies the journal. Transport
/// independent: the Unix socket and the Windows named pipe share this path.
/// The applied journal lives under the helper's own work root (like the C++
/// helper's handoff file), never at a client-supplied path.
fn execute_with_token(
    config: &HelperConfig,
    request: &HelperRequest,
    #[cfg(windows)] client_token: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(not(windows))] _client_token: (),
) -> Result<Journal> {
    let journal = &request.journal;
    if journal.product != config.product {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "helper",
            "helper request product does not match the protected config",
        ));
    }
    let policy = config.policy();
    #[cfg(windows)]
    let policy = ApplyPolicy {
        relaunch_token: client_token,
        ..policy
    };
    policy.authorize_preserved(&journal.preserved_paths)?;
    policy.validate_staging_root(
        &config
            .work_root
            .join(format!("stage-{}", journal.update_id)),
    )?;
    copy_payload(config, journal, &request.payload_path)?;
    let handoff = journal::journal_path(&config.work_root, &journal.update_id);
    journal::write(journal, &handoff)?;
    crate::transaction::apply_journal(&handoff, &policy)
}

#[cfg(not(windows))]
fn execute(config: &HelperConfig, request: &HelperRequest) -> Result<Journal> {
    execute_with_token(config, request, ())
}

fn copy_payload(config: &HelperConfig, journal: &Journal, source: &Path) -> Result<()> {
    if !source.exists() {
        return Err(Error::new(
            ErrorCode::NotFound,
            "helper",
            format!("payload {} does not exist", source.display()),
        ));
    }
    let staging_root = config
        .work_root
        .join(format!("stage-{}", journal.update_id));
    let destination = staging_root.join(&journal.payload_name);
    // When the host already staged into the helper's work root the payload
    // is verified in place; otherwise it is copied into the protected
    // staging area first (never renamed straight from a user-writable path).
    let already_staged = match (source.canonicalize(), destination.canonicalize()) {
        (Ok(source), Ok(destination)) => source == destination,
        _ => source == destination,
    };
    if !already_staged {
        remove_any(&staging_root)?;
        std::fs::create_dir_all(&staging_root)?;
    }
    if !already_staged {
        match journal.install_mode {
            InstallMode::Tree => {
                copy_tree_limited(
                    source,
                    &destination,
                    config.max_payload_bytes,
                    config.max_payload_files,
                )?;
            }
            InstallMode::File => {
                let copied = copy_file_limited(source, &destination, config.max_payload_bytes)?;
                if copied != journal.artifact_size {
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "helper",
                        "payload size does not match the journal",
                    ));
                }
            }
        }
    }
    let actual = sha256_entity(&destination, journal.install_mode == InstallMode::Tree)?;
    if actual != journal.artifact_sha256 {
        let _ = remove_any(&staging_root);
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "helper",
            "copied payload hash does not match the journal",
        ));
    }
    Ok(())
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    pub fn serve_with_shutdown(
        config: &HelperConfig,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<()> {
        use std::sync::atomic::Ordering;
        let socket = &config.socket_path;
        if let Some(parent) = socket.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(socket);
        let listener = UnixListener::bind(socket).map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                "helper",
                format!("failed to bind {}: {error}", socket.display()),
            )
        })?;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        while !stop.load(Ordering::SeqCst) {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Err(_) => continue,
            };
            // Filesystem permissions are not enough: a nonblocking accept loop
            // must not serve a peer that changed the socket ownership.
            stream.set_nonblocking(false)?;
            let response = match peer_uid(&stream) {
                Ok(uid) if config.allowed_uid == Some(uid) => {
                    handle_connection(&mut stream, config)
                }
                Ok(uid) => Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "helper",
                    format!("helper request from unauthorized uid {uid}"),
                )),
                Err(error) => Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "helper",
                    format!("cannot verify peer credentials: {error}"),
                )),
            };
            let reply = match response {
                Ok(applied) => {
                    helper_reply_json_with_journal(true, "None", "applied", Some(&applied))
                }
                Err(error) => helper_reply_json(false, error.code.as_str(), &error.message),
            };
            let _ = write_frame(&mut stream, &reply);
        }
        Ok(())
    }

    fn handle_connection(stream: &mut UnixStream, config: &HelperConfig) -> Result<Journal> {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let text = read_frame(stream)?;
        let request = parse_helper_request(&text)?;
        execute(config, &request)
    }

    pub fn request(socket: &Path, request: &HelperRequest) -> Result<Journal> {
        let mut stream = UnixStream::connect(socket).map_err(|error| {
            Error::new(
                ErrorCode::NotFound,
                "helper",
                format!("failed to connect to {}: {error}", socket.display()),
            )
        })?;
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        write_frame(&mut stream, &helper_request_json(request)?)?;
        let text = read_frame(&mut stream)?;
        // A C++ helper reply carries no journal; the request journal is the
        // best available view of the applied update then.
        Ok(parse_helper_reply(&text)?.unwrap_or_else(|| request.journal.clone()))
    }

    #[cfg(target_os = "macos")]
    fn peer_uid(stream: &UnixStream) -> Result<u32> {
        use std::os::fd::AsRawFd;
        // macOS exposes LOCAL_PEERCRED (xucred) instead of Linux SO_PEERCRED.
        let mut credentials: libc::xucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                0,
                libc::LOCAL_PEERCRED,
                &mut credentials as *mut _ as *mut libc::c_void,
                &mut length,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(credentials.cr_uid)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn peer_uid(stream: &UnixStream) -> Result<u32> {
        use std::os::fd::AsRawFd;
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut credentials as *mut _ as *mut libc::c_void,
                &mut length,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(credentials.uid)
    }

    pub fn is_elevated() -> bool {
        unsafe { libc::geteuid() == 0 }
    }
}

/// Whether the current process has the privileges the helper is designed to
/// run with (root on Unix, an elevated Administrator token on Windows).
pub fn is_elevated() -> bool {
    platform::is_elevated()
}

/// Whether a helper config is owned by an account a LocalSystem service can
/// trust. `relayup-service install` checks this up front so it fails with an
/// actionable message instead of installing a service that refuses to start.
#[cfg(windows)]
pub fn config_owner_trusted_for_system(path: &Path) -> Result<bool> {
    let owner = platform::file_owner_sid(path)?;
    Ok(owner.eq_ignore_ascii_case("S-1-5-18") || owner.eq_ignore_ascii_case("S-1-5-32-544"))
}

#[cfg(not(windows))]
pub fn config_owner_trusted_for_system(_path: &Path) -> Result<bool> {
    Ok(true)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_PIPE_CONNECTED,
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, GetTokenInformation, LookupAccountNameW, RevertToSelf,
        SecurityImpersonation, TokenElevation, TokenPrimary, TokenUser, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
        PeekNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    const PIPE_BUFFER: u32 = 64 * 1024;
    const CONNECT_WAIT_MS: u32 = 30_000;
    const SERVER_READ_TIMEOUT: Duration = Duration::from_secs(10);
    const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(120);
    const POLL_INTERVAL: Duration = Duration::from_millis(10);

    /// Owns a security descriptor parsed from SDDL so it outlives every
    /// CreateNamedPipeW call and is freed exactly once.
    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as _) };
            }
        }
    }

    impl SecurityDescriptor {
        fn from_sddl(sddl: &str) -> Result<Self> {
            let text = wide(sddl);
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                ));
            }
            Ok(Self(descriptor))
        }
    }

    pub fn serve_with_shutdown(
        config: &HelperConfig,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<()> {
        use std::sync::atomic::Ordering;
        let account = config.allowed_account.as_deref().unwrap_or_default().trim();
        let allowed_sid = account_sid(account)?;
        let pipe_name = wide(&config.socket_path.to_string_lossy());
        // SYSTEM and Administrators always, plus exactly the account allowed to
        // drive updates. Everybody else is rejected by the pipe ACL before a
        // request is read.
        let descriptor = SecurityDescriptor::from_sddl(&format!(
            "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{allowed_sid})"
        ))?;
        let attributes = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };

        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let pipe = unsafe {
                CreateNamedPipeW(
                    pipe_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    PIPE_BUFFER,
                    PIPE_BUFFER,
                    0,
                    &attributes,
                )
            };
            if pipe == INVALID_HANDLE_VALUE {
                return Err(last_error("CreateNamedPipeW"));
            }
            let connected = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } != 0
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !connected {
                unsafe { CloseHandle(pipe) };
                continue;
            }
            // A service STOP wakes ConnectNamedPipe with a throwaway client
            // connection; close the instance without serving it.
            if stop.load(Ordering::SeqCst) {
                unsafe { CloseHandle(pipe) };
                break;
            }
            let mut client_token = std::ptr::null_mut();
            let response = match authorize_client(pipe, &allowed_sid, &mut client_token) {
                Ok(()) => handle_pipe(pipe, config, client_token),
                Err(error) => Err(error),
            };
            if !client_token.is_null() {
                unsafe { CloseHandle(client_token) };
            }
            let payload = match response {
                Ok(applied) => {
                    helper_reply_json_with_journal(true, "None", "applied", Some(&applied))
                }
                Err(error) => helper_reply_json(false, error.code.as_str(), &error.message),
            };
            let _ = write_all(pipe, &encode_frame(&payload));
            unsafe {
                // Wait until the client has consumed the response: a plain
                // DisconnectNamedPipe discards unread bytes and the client
                // would see ERROR_PIPE_NOT_CONNECTED instead of the response.
                FlushFileBuffers(pipe);
                DisconnectNamedPipe(pipe);
                CloseHandle(pipe);
            }
        }
        Ok(())
    }

    /// Impersonates the pipe client and requires its token SID to equal the
    /// account named in the protected config. Impersonation is always reverted,
    /// including on the error path.
    fn authorize_client(pipe: HANDLE, expected_sid: &str, client_token: &mut HANDLE) -> Result<()> {
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(last_error("ImpersonateNamedPipeClient"));
        }
        let mut result = thread_user_sid();
        if let Ok(sid) = &result {
            if sid.eq_ignore_ascii_case(expected_sid) {
                let mut thread_token: HANDLE = std::ptr::null_mut();
                if unsafe {
                    OpenThreadToken(
                        GetCurrentThread(),
                        TOKEN_QUERY | TOKEN_DUPLICATE,
                        0,
                        &mut thread_token,
                    )
                } != 0
                {
                    let duplicated = unsafe {
                        DuplicateTokenEx(
                            thread_token,
                            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
                            std::ptr::null(),
                            SecurityImpersonation,
                            TokenPrimary,
                            client_token,
                        )
                    };
                    unsafe { CloseHandle(thread_token) };
                    if duplicated == 0 {
                        result = Err(last_error("DuplicateTokenEx(client primary)"));
                    }
                } else {
                    result = Err(last_error("OpenThreadToken(client)"));
                }
            }
        }
        unsafe { RevertToSelf() };
        match result {
            Ok(sid) if sid.eq_ignore_ascii_case(expected_sid) => Ok(()),
            Ok(sid) => Err(Error::new(
                ErrorCode::PermissionDenied,
                "helper",
                format!("helper request from unauthorized Windows SID {sid}"),
            )),
            Err(error) => Err(Error::new(
                ErrorCode::PermissionDenied,
                "helper",
                format!("cannot verify pipe client: {}", error.message),
            )),
        }
    }

    fn handle_pipe(pipe: HANDLE, config: &HelperConfig, client_token: HANDLE) -> Result<Journal> {
        let text = read_frame_pipe(pipe, SERVER_READ_TIMEOUT)?;
        let request = parse_helper_request(&text)?;
        execute_with_token(config, &request, client_token)
    }

    pub fn request(pipe_path: &Path, request: &HelperRequest) -> Result<Journal> {
        let name = wide(&pipe_path.to_string_lossy());
        if unsafe { WaitNamedPipeW(name.as_ptr(), CONNECT_WAIT_MS) } == 0 {
            return Err(Error::new(
                ErrorCode::NotFound,
                "helper",
                format!(
                    "cannot connect to {} (win32 error {})",
                    pipe_path.display(),
                    unsafe { GetLastError() }
                ),
            ));
        }
        // SECURITY_SQOS_PRESENT + SECURITY_IMPERSONATION lets the elevated
        // helper impersonate this client, which is how the SID check works.
        let pipe = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                std::ptr::null_mut(),
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(last_error("CreateFileW"));
        }
        let result = request_on_pipe(pipe, request);
        unsafe { CloseHandle(pipe) };
        result
    }

    fn request_on_pipe(pipe: HANDLE, request: &HelperRequest) -> Result<Journal> {
        write_all(pipe, &encode_frame(&helper_request_json(request)?))?;
        let text = read_frame_pipe(pipe, CLIENT_READ_TIMEOUT)?;
        // A C++ helper reply carries no journal; the request journal is the
        // best available view of the applied update then.
        Ok(parse_helper_reply(&text)?.unwrap_or_else(|| request.journal.clone()))
    }

    fn write_all(pipe: HANDLE, bytes: &[u8]) -> Result<()> {
        let mut written_total = 0usize;
        while written_total < bytes.len() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    pipe,
                    bytes[written_total..].as_ptr(),
                    (bytes.len() - written_total) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error("WriteFile"));
            }
            if written == 0 {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "helper",
                    "named pipe write made no progress",
                ));
            }
            written_total += written as usize;
        }
        Ok(())
    }

    /// Reads one newline-delimited message. Pipes have no read timeout, so the
    /// caller's deadline is enforced by polling PeekNamedPipe before reading.
    /// Reads a big-endian uint32 length prefix and exactly that many body
    /// bytes, matching the C++ helper framing. Pipes have no read timeout, so
    /// the deadline is enforced by polling PeekNamedPipe between reads.
    fn read_frame_pipe(pipe: HANDLE, timeout: Duration) -> Result<String> {
        let deadline = Instant::now() + timeout;
        let mut header = [0u8; 4];
        read_exact_pipe(pipe, &mut header, deadline)?;
        let size = decode_frame_size(&header)?;
        let mut body = vec![0u8; size as usize];
        read_exact_pipe(pipe, &mut body, deadline)?;
        String::from_utf8(body).map_err(|_| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                "helper frame is not UTF-8",
            )
        })
    }

    fn read_exact_pipe(pipe: HANDLE, buffer: &mut [u8], deadline: Instant) -> Result<()> {
        let mut offset = 0usize;
        while offset < buffer.len() {
            let mut available = 0u32;
            let ok = unsafe {
                PeekNamedPipe(
                    pipe,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error("PeekNamedPipe"));
            }
            if available == 0 {
                if Instant::now() >= deadline {
                    return Err(Error::new(
                        ErrorCode::Timeout,
                        "helper",
                        "timed out waiting for named pipe data",
                    ));
                }
                std::thread::sleep(POLL_INTERVAL);
                continue;
            }
            let wanted = available.min((buffer.len() - offset) as u32) as usize;
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    buffer[offset..].as_mut_ptr(),
                    wanted as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error("ReadFile"));
            }
            offset += read as usize;
        }
        Ok(())
    }

    pub fn is_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut size,
            )
        };
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    fn thread_user_sid() -> Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(last_error("OpenThreadToken"));
        }
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
        let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(last_error("GetTokenInformation"));
        }
        let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        sid_to_string(user.User.Sid)
    }

    pub(super) fn process_user_sid() -> Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
        let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(last_error("GetTokenInformation"));
        }
        let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        sid_to_string(user.User.Sid)
    }

    pub(super) fn file_owner_sid(path: &Path) -> Result<String> {
        let name = wide(&path.to_string_lossy());
        let mut owner: PSID = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "helper",
                format!(
                    "cannot read owner of helper config {} (win32 error {status})",
                    path.display()
                ),
            ));
        }
        let result = sid_to_string(owner);
        unsafe { LocalFree(descriptor as _) };
        result
    }

    pub(super) fn account_sid(account: &str) -> Result<String> {
        let name = wide(account);
        let mut sid_len = 0u32;
        let mut domain_len = 0u32;
        let mut use_kind: i32 = 0;
        // First call sizes the buffers and is expected to fail.
        unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut sid_len,
                std::ptr::null_mut(),
                &mut domain_len,
                &mut use_kind,
            )
        };
        if sid_len == 0 {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("cannot resolve Windows account {account}"),
            ));
        }
        let mut sid = vec![0u32; (sid_len as usize).div_ceil(4)];
        let mut domain = vec![0u16; domain_len as usize];
        let ok = unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                name.as_ptr(),
                sid.as_mut_ptr() as PSID,
                &mut sid_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut use_kind,
            )
        };
        if ok == 0 {
            return Err(last_error("LookupAccountNameW"));
        }
        sid_to_string(sid.as_mut_ptr() as PSID)
    }

    fn sid_to_string(sid: PSID) -> Result<String> {
        let mut raw: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let text = unsafe { wide_ptr_to_string(raw) };
        unsafe { LocalFree(raw as _) };
        Ok(text)
    }

    unsafe fn wide_ptr_to_string(raw: *const u16) -> String {
        let mut len = 0usize;
        while *raw.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(raw, len))
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error(context: &str) -> Error {
        let code = unsafe { GetLastError() };
        let error_code = if code == ERROR_ACCESS_DENIED {
            ErrorCode::PermissionDenied
        } else {
            ErrorCode::Internal
        };
        Error::new(
            error_code,
            "helper",
            format!("{context} failed (win32 error {code})"),
        )
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::*;

    pub fn serve_with_shutdown(
        _config: &HelperConfig,
        _stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<()> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "helper",
            "the privileged helper transport is not implemented on this platform",
        ))
    }

    pub fn request(_socket: &Path, _request: &HelperRequest) -> Result<Journal> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "helper",
            "the privileged helper transport is not implemented on this platform",
        ))
    }

    pub fn is_elevated() -> bool {
        false
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn unique_pipe() -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(r"\\.\pipe\relayup-test-{}-{nanos}", std::process::id())
    }

    fn test_config(pipe: String) -> HelperConfig {
        HelperConfig {
            schema: HELPER_CONFIG_SCHEMA,
            socket_path: PathBuf::from(pipe),
            allowed_uid: None,
            allowed_account: std::env::var("USERNAME").ok(),
            product: "relayup-test".to_string(),
            install_root: PathBuf::from(r"C:\relayup-test\install"),
            work_root: PathBuf::from(r"C:\relayup-test\work"),
            relaunch_exe: "app.exe".to_string(),
            relaunch_args: Vec::new(),
            preserved_paths: Vec::new(),
            manifest_public_keys: Vec::new(),
            health_timeout_ms: 1_000,
            health_grace_ms: 100,
            keep_backups: 1,
            max_payload_bytes: 1024,
            max_payload_files: 10,
            require_platform_signature: false,
            require_notarization: false,
            notarized_cdhashes: PathBuf::new(),
            require_signing_identity: false,
            allow_untrusted_platform_signature: false,
            relaunch_in_active_session: false,
        }
    }

    #[test]
    fn resolves_the_current_account_sid() {
        let account = std::env::var("USERNAME").unwrap();
        let sid = platform::account_sid(&account).unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
    }

    fn valid_config_json() -> serde_json::Value {
        let base = std::env::temp_dir();
        serde_json::json!({
            "socket_path": unique_pipe(),
            "allowed_account": std::env::var("USERNAME").unwrap(),
            "product": "relayup-test",
            "install_root": base.join("relayup-helper-install").to_string_lossy(),
            "work_root": base.join("relayup-helper-work").to_string_lossy(),
            "relaunch_exe": "app.exe",
            "manifest_public_keys": ["test-key=AAAA"]
        })
    }

    #[test]
    fn config_without_allowed_uid_is_accepted_on_windows() {
        let raw = valid_config_json();
        assert!(raw.get("allowed_uid").is_none());
        let config: HelperConfig = serde_json::from_value(raw).unwrap();
        assert!(config.allowed_uid.is_none());
        config.validate().unwrap();
    }

    #[test]
    fn config_without_allowed_account_is_rejected_on_windows() {
        let mut raw = valid_config_json();
        raw.as_object_mut().unwrap().remove("allowed_account");
        let config: HelperConfig = serde_json::from_value(raw).unwrap();
        let error = config.validate().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidState);
        assert!(
            error.message.contains("allowed_account"),
            "{}",
            error.message
        );
    }

    /// Exercises the named-pipe transport end to end: pipe ACL, client SID
    /// check, length-prefixed framing and the shared request validation path.
    /// The journal product does not match the protected config, so the helper
    /// rejects the request before touching the payload.
    #[test]
    fn named_pipe_rejects_a_mismatched_product() {
        let pipe = unique_pipe();
        let config = test_config(pipe.clone());
        std::thread::spawn(move || {
            let _ = serve(&config);
        });
        let journal = Journal::new(
            "other-product",
            "1.0.0",
            1,
            "2.0.0",
            2,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            10,
            InstallMode::Tree,
            b"{}",
            "AAAA",
            "",
            "nonce-1",
        );
        let request = HelperRequest {
            journal,
            payload_path: PathBuf::from(r"C:\relayup-test\payload"),
        };
        let mut last = String::from("pipe never accepted a connection");
        for _ in 0..200 {
            match platform::request(Path::new(&pipe), &request) {
                Ok(_) => panic!("helper accepted a foreign product"),
                Err(error) if error.code == ErrorCode::NotFound => {
                    last = error.message;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => {
                    assert!(error.message.contains("product"), "{}", error.message);
                    return;
                }
            }
        }
        panic!("named pipe helper did not come up: {last}");
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_config(dir: &Path) -> PathBuf {
        let path = dir.join("helper.json");
        let config = serde_json::json!({
            "schema": 1,
            "socket_path": dir.join("helper.sock"),
            "allowed_uid": unsafe { libc::geteuid() },
            "product": "demo",
            "install_root": dir.join("install"),
            "work_root": dir.join("work"),
            "relaunch_exe": "demo-app",
            "manifest_public_keys": ["test-key=AAAA"],
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn helper_config_requires_root_owner_and_allows_explicit_bypass() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path());
        let error = HelperConfig::load(&path).unwrap_err();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(
            error.message.contains("owned by root"),
            "unexpected error: {}",
            error.message
        );
        let config = HelperConfig::load_with_owner_check(&path, false).unwrap();
        assert_eq!(config.product, "demo");
    }

    #[test]
    fn service_mode_flag_reaches_the_apply_policy() {
        let dir = tempfile::tempdir().unwrap();
        let raw = serde_json::json!({
            "socket_path": dir.path().join("helper.sock"),
            "allowed_uid": unsafe { libc::geteuid() },
            "product": "demo",
            "install_root": dir.path().join("install"),
            "work_root": dir.path().join("work"),
            "relaunch_exe": "demo-app",
            "manifest_public_keys": ["test-key=AAAA"],
        });
        let config: HelperConfig = serde_json::from_value(raw.clone()).unwrap();
        assert!(!config.relaunch_in_active_session);
        assert!(!config.policy().relaunch_in_active_session);

        let mut raw = raw;
        raw["relaunch_in_active_session"] = serde_json::json!(true);
        let config: HelperConfig = serde_json::from_value(raw).unwrap();
        assert!(config.policy().relaunch_in_active_session);
    }

    #[test]
    fn serve_returns_when_the_shutdown_flag_is_set() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path());
        let config = HelperConfig::load_with_owner_check(&path, false).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let stop = Arc::clone(&stop);
            let config = config.clone();
            std::thread::spawn(move || serve_with_shutdown(&config, stop))
        };
        std::thread::sleep(Duration::from_millis(200));
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap().unwrap();
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    fn sample_journal() -> Journal {
        Journal::new(
            "demo",
            "1.0.0",
            1,
            "2.0.0",
            2,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            10,
            InstallMode::Tree,
            b"{}",
            "AAAA",
            "key-1",
            "nonce-1",
        )
    }

    fn config_json_for_array_validation() -> serde_json::Value {
        serde_json::json!({
            "schema": 1,
            "socket_path": "/tmp/relayup-helper.sock",
            "allowed_uid": 501,
            "product": "demo",
            "install_root": "/tmp/relayup-install",
            "work_root": "/tmp/relayup-work",
            "relaunch_exe": "demo-app",
            "manifest_public_keys": ["test-key=AAAA"]
        })
    }

    #[test]
    fn helper_array_config_rejects_wrong_shapes_instead_of_skipping_items() {
        for field in ["preserved_paths", "relaunch_args"] {
            for bad in [serde_json::json!("data"), serde_json::json!(["ok", 7])] {
                let mut raw = config_json_for_array_validation();
                raw[field] = bad;
                assert!(
                    serde_json::from_value::<HelperConfig>(raw).is_err(),
                    "{field} accepted a malformed array"
                );
            }
            let mut raw = config_json_for_array_validation();
            raw[field] = serde_json::Value::Null;
            let config: HelperConfig = serde_json::from_value(raw).unwrap();
            if field == "preserved_paths" {
                assert!(config.preserved_paths.is_empty());
            } else {
                assert!(config.relaunch_args.is_empty());
            }
        }
    }

    #[test]
    fn helper_config_accepts_cpp_public_keys_and_legacy_alias() {
        for key in ["public_keys", "manifest_public_keys"] {
            let mut raw = config_json_for_array_validation();
            let object = raw.as_object_mut().unwrap();
            let keys = object.remove("manifest_public_keys").unwrap();
            object.insert(key.to_string(), keys);
            let config: HelperConfig = serde_json::from_value(raw).unwrap();
            assert_eq!(config.manifest_public_keys, ["test-key=AAAA"]);
        }

        let mut raw = config_json_for_array_validation();
        raw["public_keys"] = serde_json::json!(["ok", 7]);
        assert!(serde_json::from_value::<HelperConfig>(raw).is_err());
    }

    #[test]
    fn request_with_foreign_protocol_version_is_unsupported() {
        let error = parse_helper_request(r#"{"relayup":999,"action":"apply"}"#).unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(
            error.message.contains("助手协议版本不匹配"),
            "{}",
            error.message
        );
    }

    #[test]
    fn request_roundtrip_carries_the_full_journal() {
        // A platform-native absolute path: "/tmp/..." has no drive prefix on
        // Windows and correctly fails the absolute-path gate there.
        let payload_path = std::env::temp_dir()
            .join("relayup-test-stage")
            .join("payload");
        let request = HelperRequest {
            journal: sample_journal(),
            payload_path,
        };
        let text = helper_request_json(&request).unwrap();
        let parsed = parse_helper_request(&text).unwrap();
        assert_eq!(parsed.journal.update_id, request.journal.update_id);
        assert_eq!(parsed.payload_path, request.payload_path);
    }

    #[test]
    fn reply_without_journal_is_byte_identical_to_the_reference() {
        // C++ protocol_vectors.json expectation (canonical dump, indent 0).
        assert_eq!(
            helper_reply_json(true, "None", "applied"),
            "{\n\"code\": \"None\",\n\"message\": \"applied\",\n\"ok\": true,\n\"relayup\": 4\n}\n"
        );
        assert_eq!(
            helper_reply_json(false, "PermissionDenied", "拒绝"),
            "{\n\"code\": \"PermissionDenied\",\n\"message\": \"拒绝\",\n\"ok\": false,\n\"relayup\": 4\n}\n"
        );
    }

    #[test]
    fn reply_journal_extension_roundtrips_and_stays_optional() {
        let plain = helper_reply_json(true, "None", "applied");
        assert!(parse_helper_reply(&plain).unwrap().is_none());
        let journal = sample_journal();
        let sealed = helper_reply_json_with_journal(true, "None", "applied", Some(&journal));
        // The base members keep their canonical order; journal sorts after it.
        assert!(sealed.contains("\"journal\": {"));
        let applied = parse_helper_reply(&sealed).unwrap().unwrap();
        assert_eq!(applied.update_id, journal.update_id);
        assert_eq!(applied.state, journal.state);
    }

    #[test]
    fn failure_reply_maps_to_helper_rejected() {
        let text = helper_reply_json(false, "PermissionDenied", "no peer uid");
        let error = parse_helper_reply(&text).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidState);
        assert!(
            error.message.contains("helper rejected: no peer uid"),
            "{}",
            error.message
        );
    }
}
