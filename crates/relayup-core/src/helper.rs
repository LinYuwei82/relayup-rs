use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{copy_file_limited, copy_tree_limited, read_limited, remove_any};
use crate::hash::sha256_entity;
use crate::journal::{self, Journal};
use crate::manifest::InstallMode;
use crate::policy::ApplyPolicy;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const HELPER_PROTOCOL: u32 = 2;
pub const HELPER_CONFIG_SCHEMA: u32 = 1;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 64 * 1024;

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
    #[serde(default)]
    pub relaunch_args: Vec<String>,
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
    /// Windows only: relaunch the GUI application inside the active console
    /// user session. A helper hosted as a Windows service runs in Session 0,
    /// where a relaunched GUI would be invisible and the health handshake
    /// would fail; the service sets this to true.
    #[serde(default)]
    pub relaunch_in_active_session: bool,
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
        let config: Self = serde_json::from_slice(&raw).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("invalid helper config: {error}"),
            )
        })?;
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
            manifest_public_keys: self.manifest_public_keys.clone(),
            health_timeout: Duration::from_millis(self.health_timeout_ms),
            health_grace: Duration::from_millis(self.health_grace_ms),
            keep_backups: self.keep_backups,
            max_payload_bytes: self.max_payload_bytes,
            max_payload_files: self.max_payload_files,
            relaunch_in_active_session: self.relaunch_in_active_session,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperRequest {
    #[serde(default = "default_protocol")]
    pub protocol: u32,
    pub update_id: String,
    pub journal_path: PathBuf,
    pub payload_path: PathBuf,
}

fn default_protocol() -> u32 {
    HELPER_PROTOCOL
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperResponse {
    pub protocol: u32,
    pub ok: bool,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub journal: Option<Journal>,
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
fn execute(config: &HelperConfig, request: &HelperRequest) -> Result<Journal> {
    if request.protocol != HELPER_PROTOCOL {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "helper",
            format!("unsupported helper protocol {}", request.protocol),
        ));
    }
    let journal = journal::read(&request.journal_path)?;
    if journal.update_id != request.update_id {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "helper",
            "helper request update_id does not match the journal",
        ));
    }
    if journal.product != config.product {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "helper",
            "helper request product does not match the protected config",
        ));
    }
    copy_payload(config, &journal, &request.payload_path)?;
    let policy = config.policy();
    crate::transaction::apply_journal(&request.journal_path, &policy)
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
    use std::io::{BufRead, BufReader, Read, Write};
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
            let payload = match response {
                Ok(journal) => HelperResponse {
                    protocol: HELPER_PROTOCOL,
                    ok: true,
                    message: "applied".to_string(),
                    journal: Some(journal),
                },
                Err(error) => HelperResponse {
                    protocol: HELPER_PROTOCOL,
                    ok: false,
                    message: error.to_string(),
                    journal: None,
                },
            };
            let _ = write_line(&mut stream, &payload);
        }
        Ok(())
    }

    fn handle_connection(stream: &mut UnixStream, config: &HelperConfig) -> Result<Journal> {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut line = String::new();
        BufReader::new(stream.try_clone()?)
            .take(MAX_REQUEST_BYTES as u64 + 1)
            .read_line(&mut line)?;
        if line.len() > MAX_REQUEST_BYTES {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "helper",
                "helper request is too large",
            ));
        }
        let request: HelperRequest = serde_json::from_str(line.trim()).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("invalid helper request: {error}"),
            )
        })?;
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
        let bytes = serde_json::to_vec(request)
            .map_err(|error| Error::new(ErrorCode::Internal, "helper", error.to_string()))?;
        stream.write_all(&bytes)?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut line = String::new();
        BufReader::new(stream)
            .take(MAX_REQUEST_BYTES as u64 + 1)
            .read_line(&mut line)?;
        if line.len() > MAX_REQUEST_BYTES {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "helper",
                "helper response is too large",
            ));
        }
        let response: HelperResponse = serde_json::from_str(line.trim()).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("invalid helper response: {error}"),
            )
        })?;
        if !response.ok {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "helper",
                response.message,
            ));
        }
        response.journal.ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                "helper response is missing the journal",
            )
        })
    }

    fn write_line(stream: &mut UnixStream, response: &HelperResponse) -> Result<()> {
        let bytes = serde_json::to_vec(response)
            .map_err(|error| Error::new(ErrorCode::Internal, "helper", error.to_string()))?;
        stream.write_all(&bytes)?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        Ok(())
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
        GetTokenInformation, LookupAccountNameW, RevertToSelf, TokenElevation, TokenUser,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_ELEVATION, TOKEN_QUERY,
        TOKEN_USER,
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
            let response = match authorize_client(pipe, &allowed_sid) {
                Ok(()) => handle_pipe(pipe, config),
                Err(error) => Err(error),
            };
            let payload = match response {
                Ok(journal) => HelperResponse {
                    protocol: HELPER_PROTOCOL,
                    ok: true,
                    message: "applied".to_string(),
                    journal: Some(journal),
                },
                Err(error) => HelperResponse {
                    protocol: HELPER_PROTOCOL,
                    ok: false,
                    message: error.to_string(),
                    journal: None,
                },
            };
            let _ = write_line(pipe, &payload);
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
    fn authorize_client(pipe: HANDLE, expected_sid: &str) -> Result<()> {
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(last_error("ImpersonateNamedPipeClient"));
        }
        let result = thread_user_sid();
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

    fn handle_pipe(pipe: HANDLE, config: &HelperConfig) -> Result<Journal> {
        let line = read_line(pipe, SERVER_READ_TIMEOUT)?;
        let request: HelperRequest = serde_json::from_str(line.trim()).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("invalid helper request: {error}"),
            )
        })?;
        execute(config, &request)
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
        let bytes = serde_json::to_vec(request)
            .map_err(|error| Error::new(ErrorCode::Internal, "helper", error.to_string()))?;
        write_all(pipe, &bytes)?;
        write_all(pipe, b"\n")?;
        let line = read_line(pipe, CLIENT_READ_TIMEOUT)?;
        let response: HelperResponse = serde_json::from_str(line.trim()).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                format!("invalid helper response: {error}"),
            )
        })?;
        if !response.ok {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "helper",
                response.message,
            ));
        }
        response.journal.ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidState,
                "helper",
                "helper response is missing the journal",
            )
        })
    }

    fn write_line(pipe: HANDLE, response: &HelperResponse) -> Result<()> {
        let bytes = serde_json::to_vec(response)
            .map_err(|error| Error::new(ErrorCode::Internal, "helper", error.to_string()))?;
        write_all(pipe, &bytes)?;
        write_all(pipe, b"\n")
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
    fn read_line(pipe: HANDLE, timeout: Duration) -> Result<String> {
        let deadline = Instant::now() + timeout;
        let mut buffer = Vec::new();
        loop {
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
            let wanted = available.min(4096) as usize;
            let mut chunk = vec![0u8; wanted];
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    chunk.as_mut_ptr(),
                    wanted as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error("ReadFile"));
            }
            for byte in &chunk[..read as usize] {
                if *byte == b'\n' {
                    return Ok(String::from_utf8_lossy(&buffer).trim().to_string());
                }
                buffer.push(*byte);
                if buffer.len() > MAX_REQUEST_BYTES {
                    return Err(Error::new(
                        ErrorCode::InvalidState,
                        "helper",
                        "helper message is too large",
                    ));
                }
            }
        }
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
            manifest_public_keys: Vec::new(),
            health_timeout_ms: 1_000,
            health_grace_ms: 100,
            keep_backups: 1,
            max_payload_bytes: 1024,
            max_payload_files: 10,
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
    /// check, newline framing and the shared request validation path. The
    /// request uses an unsupported protocol so no journal or payload is needed.
    #[test]
    fn named_pipe_rejects_unsupported_protocol() {
        let pipe = unique_pipe();
        let config = test_config(pipe.clone());
        std::thread::spawn(move || {
            let _ = serve(&config);
        });
        let request = HelperRequest {
            protocol: 999,
            update_id: "update-1".to_string(),
            journal_path: PathBuf::from(r"C:\relayup-test\journal.json"),
            payload_path: PathBuf::from(r"C:\relayup-test\payload"),
        };
        let mut last = String::from("pipe never accepted a connection");
        for _ in 0..200 {
            match platform::request(Path::new(&pipe), &request) {
                Ok(_) => panic!("helper accepted an unsupported protocol"),
                Err(error) if error.code == ErrorCode::NotFound => {
                    last = error.message;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => {
                    assert!(
                        error.message.contains("unsupported helper protocol"),
                        "{}",
                        error.message
                    );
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
