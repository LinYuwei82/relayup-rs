use crate::error::{Error, ErrorCode, Result};
use std::time::Duration;

pub const HEALTH_PROTOCOL: u32 = 2;
pub const ENV_ENDPOINT: &str = "RELAYUP_HEALTH_ENDPOINT";
pub const ENV_UPDATE_ID: &str = "RELAYUP_UPDATE_ID";
pub const ENV_NONCE: &str = "RELAYUP_HEALTH_NONCE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Ready,
    Failure,
}

#[derive(Debug, Clone)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub reason: String,
    pub pid: u32,
    pub start_id: String,
}

#[derive(Debug, Clone)]
pub struct ExpectedHealth {
    pub update_id: String,
    pub nonce: String,
    pub build: u64,
    pub pid: u32,
    pub child_start_id: String,
}

/// Builds one health protocol v2 message exactly like the C++ reference
/// `detail::health_message`: canonical JSON (sorted keys, one member per
/// line, trailing newline) over `relayup`/`action`/`update_id`/`nonce`/
/// `build`/`pid`, with `reason` omitted when empty.
pub fn health_message(
    action: &str,
    update_id: &str,
    nonce: &str,
    build: u64,
    pid: u64,
    reason: &str,
) -> String {
    let mut root = serde_json::Map::new();
    root.insert("relayup".into(), serde_json::json!(HEALTH_PROTOCOL));
    root.insert("action".into(), serde_json::json!(action));
    root.insert("update_id".into(), serde_json::json!(update_id));
    root.insert("nonce".into(), serde_json::json!(nonce));
    root.insert("build".into(), serde_json::json!(build));
    root.insert("pid".into(), serde_json::json!(pid));
    if !reason.is_empty() {
        root.insert("reason".into(), serde_json::json!(reason));
    }
    crate::wire::dump(&serde_json::Value::Object(root), 0)
}

#[derive(Debug)]
struct WireMessage {
    action: String,
    update_id: String,
    nonce: String,
    build: u64,
    pid: u64,
    reason: String,
}

/// Parses one health v2 message, failing closed on a missing or foreign
/// `relayup` version and on any malformed identity member.
fn parse_message(text: &str) -> Result<WireMessage> {
    if text.len() > 8192 {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            "health message is too large",
        ));
    }
    let root: serde_json::Value = serde_json::from_str(text.trim()).map_err(|error| {
        Error::new(
            ErrorCode::InvalidState,
            "health",
            format!("invalid health message: {error}"),
        )
    })?;
    let object = root.as_object().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidState,
            "health",
            "health message is not an object",
        )
    })?;
    if object.get("relayup").and_then(serde_json::Value::as_u64) != Some(u64::from(HEALTH_PROTOCOL))
    {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "health",
            "health message protocol version mismatch",
        ));
    }
    let member = |name: &str| -> Result<String> {
        object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidState,
                    "health",
                    format!("health message is missing {name}"),
                )
            })
    };
    let action = member("action")?;
    let update_id = member("update_id")?;
    let nonce = member("nonce")?;
    let number = |name: &str| -> Result<u64> {
        object
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidState,
                    "health",
                    format!("health message is missing {name}"),
                )
            })
    };
    let build = number("build")?;
    let pid = number("pid")?;
    let reason = object
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(WireMessage {
        action,
        update_id,
        nonce,
        build,
        pid,
        reason,
    })
}

/// Validates one incoming report against the supervised update. `peer_pid`
/// comes from the transport credentials, not from the JSON message.
fn parse_report(
    text: &str,
    expected: &ExpectedHealth,
    peer_pid: u32,
    start_id: String,
) -> Result<HealthReport> {
    let message = parse_message(text)?;
    if message.update_id != expected.update_id
        || message.nonce != expected.nonce
        || message.build != expected.build
        || message.pid != u64::from(peer_pid)
        || (expected.pid != 0 && peer_pid != expected.pid)
        || (expected.pid != 0
            && !expected.child_start_id.is_empty()
            && start_id != expected.child_start_id)
    {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            "health report identity does not match the supervised update",
        ));
    }
    let status = match message.action.as_str() {
        "ready" => HealthStatus::Ready,
        "failure" => HealthStatus::Failure,
        other => {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "health",
                format!("unknown health action: {other}"),
            ))
        }
    };
    Ok(HealthReport {
        status,
        reason: message.reason,
        pid: peer_pid,
        start_id,
    })
}

/// Validates the supervisor's ack for the message the child just sent. The
/// C++ supervisor answers `ack` on success and `reject` (with a reason) on a
/// mismatched identity.
fn parse_ack(text: &str, update_id: &str, nonce: &str) -> Result<()> {
    let message = parse_message(text)?;
    if message.update_id != update_id || message.nonce != nonce {
        return Err(Error::new(
            ErrorCode::SignatureInvalid,
            "health",
            "health ack identity does not match the report",
        ));
    }
    match message.action.as_str() {
        "ack" => Ok(()),
        "reject" => Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            if message.reason.is_empty() {
                "health supervisor rejected the report".to_string()
            } else {
                format!("health supervisor rejected the report: {}", message.reason)
            },
        )),
        other => Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            format!("unknown health ack action: {other}"),
        )),
    }
}

/// Accumulates bytes until they hold exactly one JSON object. The canonical
/// v2 messages are multi-line, so newline framing no longer delimits them.
#[derive(Debug, PartialEq, Eq)]
enum JsonScan {
    Done,
    Incomplete,
    Malformed,
}

fn scan_json_object(bytes: &[u8]) -> JsonScan {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(_) => JsonScan::Done,
        Err(error) => {
            if error.to_string().starts_with("EOF while parsing") {
                JsonScan::Incomplete
            } else {
                JsonScan::Malformed
            }
        }
    }
}

#[cfg(unix)]
const MAX_HEALTH_MESSAGE_BYTES: usize = 8192;

/// Reads exactly one canonical JSON message from a byte stream (one message
/// per connection on both transports).
#[cfg(unix)]
fn read_json_stream<R: std::io::Read>(reader: &mut R) -> Result<String> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match scan_json_object(&buffer) {
            JsonScan::Done => {
                return String::from_utf8(buffer).map_err(|_| {
                    Error::new(
                        ErrorCode::InvalidState,
                        "health",
                        "health message is not UTF-8",
                    )
                })
            }
            JsonScan::Malformed => {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "health",
                    "health message is not a single JSON object",
                ))
            }
            JsonScan::Incomplete => {}
        }
        if buffer.len() >= MAX_HEALTH_MESSAGE_BYTES {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "health",
                "health message is too large",
            ));
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "health",
                    "health connection closed before a complete message",
                ))
            }
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Error::new(
                    ErrorCode::Timeout,
                    "health",
                    "timed out reading the health message",
                ))
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub fn handoff_active() -> bool {
    std::env::var(ENV_ENDPOINT)
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
}

pub fn report_ready(build: u64) -> Result<bool> {
    report(HealthStatus::Ready, build, "")
}

pub fn report_failure(build: u64, reason: &str) -> Result<bool> {
    report(HealthStatus::Failure, build, reason)
}

fn report(status: HealthStatus, build: u64, reason: &str) -> Result<bool> {
    let endpoint = match std::env::var(ENV_ENDPOINT) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => return Ok(false),
    };
    let update_id = std::env::var(ENV_UPDATE_ID).map_err(|_| {
        Error::new(
            ErrorCode::InvalidState,
            "health",
            "health handoff is missing RELAYUP_UPDATE_ID",
        )
    })?;
    let nonce = std::env::var(ENV_NONCE).map_err(|_| {
        Error::new(
            ErrorCode::InvalidState,
            "health",
            "health handoff is missing RELAYUP_HEALTH_NONCE",
        )
    })?;

    let request = health_message(
        match status {
            HealthStatus::Ready => "ready",
            HealthStatus::Failure => "failure",
        },
        &update_id,
        &nonce,
        build,
        u64::from(std::process::id()),
        reason,
    );
    let payload = request.into_bytes();

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect(&endpoint).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "health",
                format!("failed to connect to {endpoint}: {error}"),
            )
        })?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(&payload)?;
        stream.flush()?;
        let line = read_json_stream(&mut stream)?;
        parse_ack(&line, &update_id, &nonce)?;
        Ok(true)
    }
    #[cfg(windows)]
    {
        windows_report(&payload, &endpoint, &update_id, &nonce)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (payload, endpoint);
        Err(Error::new(
            ErrorCode::Unsupported,
            "health",
            "health IPC is not implemented on this platform",
        ))
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    pub struct HealthServer {
        path: PathBuf,
        listener: UnixListener,
    }

    pub struct PendingReport {
        pub report: HealthReport,
        expected: ExpectedHealth,
        stream: UnixStream,
    }

    impl HealthServer {
        pub fn bind(update_id: &str, nonce: &str) -> Result<Self> {
            Self::bind_with_session_acl(update_id, nonce, false)
        }

        /// `allow_interactive_session` widens the named-pipe ACL to Interactive
        /// Users for the Windows service relaunch path. The nonce/pid checks
        /// still authenticate the report; the ACL only lets the relaunched
        /// process reach the pipe at all.
        pub fn bind_with_session_acl(
            update_id: &str,
            nonce: &str,
            allow_interactive_session: bool,
        ) -> Result<Self> {
            let path = endpoint_path(update_id, nonce);
            let _ = allow_interactive_session;
            let directory = path.parent().expect("health socket has a parent directory");
            std::fs::create_dir_all(directory)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
            }
            if let Ok(metadata) = std::fs::symlink_metadata(&path) {
                if !metadata.file_type().is_socket() {
                    return Err(Error::new(
                        ErrorCode::PermissionDenied,
                        "health",
                        "stale health endpoint is not a Unix socket",
                    ));
                }
                std::fs::remove_file(&path)?;
            }
            let listener = UnixListener::bind(&path).map_err(|error| {
                Error::new(
                    ErrorCode::Internal,
                    "health",
                    format!("failed to bind {}: {error}", path.display()),
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
            listener.set_nonblocking(true)?;
            Ok(Self { path, listener })
        }

        pub fn endpoint(&self) -> String {
            self.path.to_string_lossy().into_owned()
        }

        pub fn try_accept(&self, expected: &ExpectedHealth) -> Result<Option<PendingReport>> {
            let (stream, _) = match self.listener.accept() {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            stream.set_write_timeout(Some(Duration::from_secs(3)))?;
            let text = {
                let mut reader = stream.try_clone()?;
                read_json_stream(&mut reader)?
            };
            let peer_pid = peer_pid(&stream)?;
            let start_id = crate::process::start_id(peer_pid);
            if start_id.is_empty() {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "health",
                    "failed to read the health peer process start identity",
                ));
            }
            Ok(Some(PendingReport {
                report: parse_report(&text, expected, peer_pid, start_id)?,
                expected: expected.clone(),
                stream,
            }))
        }
    }

    impl PendingReport {
        pub fn ack(mut self, accepted: bool, message: &str) -> Result<()> {
            let ack = health_message(
                if accepted { "ack" } else { "reject" },
                &self.expected.update_id,
                &self.expected.nonce,
                self.expected.build,
                u64::from(std::process::id()),
                if accepted { "" } else { message },
            );
            self.stream.write_all(ack.as_bytes())?;
            self.stream.flush()?;
            Ok(())
        }
    }

    impl Drop for HealthServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            if let Some(directory) = self.path.parent() {
                let _ = std::fs::remove_dir(directory);
            }
        }
    }

    fn peer_pid(stream: &UnixStream) -> Result<u32> {
        #[cfg(target_os = "linux")]
        {
            let mut credentials = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let result = unsafe {
                libc::getsockopt(
                    std::os::unix::io::AsRawFd::as_raw_fd(stream),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut credentials as *mut libc::ucred).cast(),
                    &mut length,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(credentials.pid as u32)
        }
        #[cfg(target_os = "macos")]
        {
            let mut pid: libc::pid_t = 0;
            let mut length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            let result = unsafe {
                libc::getsockopt(
                    std::os::unix::io::AsRawFd::as_raw_fd(stream),
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut length,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(pid as u32)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = stream;
            Err(Error::new(
                ErrorCode::Unsupported,
                "health",
                "peer process credentials are unsupported on this Unix platform",
            ))
        }
    }

    pub(super) fn endpoint_path(update_id: &str, nonce: &str) -> PathBuf {
        let digest = crate::hash::sha256_bytes(format!("{update_id}\0{nonce}").as_bytes());
        let euid = unsafe { libc::geteuid() };
        #[cfg(target_os = "linux")]
        let base = if euid == 0 {
            PathBuf::from("/run/relayup")
        } else {
            PathBuf::from("/tmp")
        };
        #[cfg(not(target_os = "linux"))]
        let base = PathBuf::from("/tmp");
        base.join(format!("relayup-{euid}-{digest}"))
            .join("health.sock")
    }
}

#[cfg(windows)]
mod winpipe {
    use super::*;
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
        HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PeekNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    const PIPE_BUFFER: u32 = 8192;
    const POLL_INTERVAL: Duration = Duration::from_millis(10);

    pub(super) fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Owns an SDDL-derived security descriptor until the pipe is created.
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

    pub(super) fn create_instance(name: &str, allow_interactive_session: bool) -> Result<HANDLE> {
        let wide = wide(name);
        let descriptor = if allow_interactive_session {
            Some(SecurityDescriptor::from_sddl(
                "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)",
            )?)
        } else {
            None
        };
        let attributes = descriptor.as_ref().map(|descriptor| SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        });
        let attributes = attributes
            .as_ref()
            .map_or(std::ptr::null(), |attributes| attributes as *const _);
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error("CreateNamedPipeW"));
        }
        Ok(handle)
    }

    pub(super) fn accept(handle: HANDLE) -> bool {
        (unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) }) != 0
            || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
    }

    pub(super) fn client_pid(handle: HANDLE) -> Result<u32> {
        let mut pid = 0u32;
        if unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } == 0 {
            return Err(last_error("GetNamedPipeClientProcessId"));
        }
        Ok(pid)
    }

    /// Reads one canonical (multi-line) JSON message from the pipe: bytes are
    /// accumulated until they parse as a complete JSON object, since newline
    /// framing no longer delimits health v2 messages.
    pub(super) fn read_line(handle: HANDLE, timeout: Duration, limit: usize) -> Result<String> {
        let deadline = Instant::now() + timeout;
        let mut buffer = Vec::new();
        loop {
            match scan_json_object(&buffer) {
                JsonScan::Done => {
                    return String::from_utf8(buffer).map_err(|_| {
                        Error::new(
                            ErrorCode::InvalidState,
                            "health",
                            "health message is not UTF-8",
                        )
                    })
                }
                JsonScan::Malformed => {
                    return Err(Error::new(
                        ErrorCode::InvalidState,
                        "health",
                        "health message is not a single JSON object",
                    ))
                }
                JsonScan::Incomplete => {}
            }
            let mut available = 0u32;
            let ok = unsafe {
                PeekNamedPipe(
                    handle,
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
                        "health",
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
                    handle,
                    chunk.as_mut_ptr(),
                    wanted as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_error("ReadFile"));
            }
            buffer.extend_from_slice(&chunk[..read as usize]);
            if buffer.len() > limit {
                return Err(Error::new(
                    ErrorCode::InvalidState,
                    "health",
                    "health message is too large",
                ));
            }
        }
    }

    pub(super) fn write_all(handle: HANDLE, bytes: &[u8]) -> Result<()> {
        let mut written_total = 0usize;
        while written_total < bytes.len() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    handle,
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
                    "health",
                    "named pipe write made no progress",
                ));
            }
            written_total += written as usize;
        }
        Ok(())
    }

    /// Waits for the supervisor's pipe instance to appear. CreateFileW on a
    /// named pipe fails while no instance exists, so this polls until the
    /// probe deadline instead of reporting a spurious connection failure.
    pub(super) fn connect(endpoint: &str) -> Result<HANDLE> {
        let wide = wide(endpoint);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if unsafe { WaitNamedPipeW(wide.as_ptr(), 200) } != 0 {
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                        std::ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    return Ok(handle);
                }
            }
            if Instant::now() >= deadline {
                return Err(last_error("WaitNamedPipeW"));
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    pub(super) fn disconnect(handle: HANDLE) {
        unsafe {
            DisconnectNamedPipe(handle);
        }
    }

    pub(super) fn close(handle: HANDLE) {
        unsafe {
            CloseHandle(handle);
        }
    }

    fn last_error(context: &str) -> Error {
        let code = unsafe { GetLastError() };
        Error::new(
            ErrorCode::InvalidState,
            "health",
            format!("{context} failed (win32 error {code})"),
        )
    }
}

#[cfg(windows)]
fn windows_report(payload: &[u8], endpoint: &str, update_id: &str, nonce: &str) -> Result<bool> {
    let handle = winpipe::connect(endpoint)?;
    let result = (|| {
        winpipe::write_all(handle, payload)?;
        let line = winpipe::read_line(handle, Duration::from_secs(5), 8192)?;
        parse_ack(&line, update_id, nonce)?;
        Ok(true)
    })();
    winpipe::close(handle);
    result
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::sync::mpsc::{self, Receiver, TryRecvError};
    use windows_sys::Win32::Foundation::HANDLE;

    struct Incoming {
        handle: Pipe,
        line: String,
    }

    /// Raw pipe handles are thread-affine to the OS, but a named-pipe handle
    /// may be used from another thread. This wrapper carries the handle across
    /// the accept thread boundary.
    struct Pipe(HANDLE);

    unsafe impl Send for Pipe {}

    pub struct HealthServer {
        endpoint: String,
        rx: Receiver<Incoming>,
    }

    pub struct PendingReport {
        pub report: HealthReport,
        expected: ExpectedHealth,
        handle: Pipe,
    }

    impl HealthServer {
        pub fn bind(update_id: &str, nonce: &str) -> Result<Self> {
            Self::bind_with_session_acl(update_id, nonce, false)
        }

        pub fn bind_with_session_acl(
            update_id: &str,
            nonce: &str,
            allow_interactive_session: bool,
        ) -> Result<Self> {
            let endpoint = endpoint_name(update_id, nonce);
            let first = Pipe(winpipe::create_instance(
                &endpoint,
                allow_interactive_session,
            )?);
            let (tx, rx) = mpsc::channel();
            let name = endpoint.clone();
            std::thread::spawn(move || {
                let mut current = first;
                loop {
                    if !winpipe::accept(current.0) {
                        winpipe::close(current.0);
                        break;
                    }
                    let line = winpipe::read_line(current.0, Duration::from_secs(3), 8192)
                        .unwrap_or_default();
                    if tx
                        .send(Incoming {
                            handle: current,
                            line,
                        })
                        .is_err()
                    {
                        break;
                    }
                    current = match winpipe::create_instance(&name, allow_interactive_session) {
                        Ok(handle) => Pipe(handle),
                        Err(_) => break,
                    };
                }
            });
            Ok(Self { endpoint, rx })
        }

        pub fn endpoint(&self) -> String {
            self.endpoint.clone()
        }

        pub fn try_accept(&self, expected: &ExpectedHealth) -> Result<Option<PendingReport>> {
            let incoming = match self.rx.try_recv() {
                Ok(value) => value,
                Err(TryRecvError::Empty) => return Ok(None),
                Err(TryRecvError::Disconnected) => {
                    return Err(Error::new(
                        ErrorCode::Internal,
                        "health",
                        "health listener stopped",
                    ))
                }
            };
            let peer_pid = match winpipe::client_pid(incoming.handle.0) {
                Ok(pid) => pid,
                Err(error) => {
                    winpipe::close(incoming.handle.0);
                    return Err(error);
                }
            };
            let start_id = crate::process::start_id(peer_pid);
            if start_id.is_empty() {
                winpipe::close(incoming.handle.0);
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "health",
                    "failed to read the health peer process start identity",
                ));
            }
            match parse_report(&incoming.line, expected, peer_pid, start_id) {
                Ok(report) => Ok(Some(PendingReport {
                    report,
                    expected: expected.clone(),
                    handle: incoming.handle,
                })),
                Err(error) => {
                    winpipe::close(incoming.handle.0);
                    Err(error)
                }
            }
        }
    }

    impl PendingReport {
        pub fn ack(mut self, accepted: bool, message: &str) -> Result<()> {
            let ack = health_message(
                if accepted { "ack" } else { "reject" },
                &self.expected.update_id,
                &self.expected.nonce,
                self.expected.build,
                u64::from(std::process::id()),
                if accepted { "" } else { message },
            );
            let result = winpipe::write_all(self.handle.0, ack.as_bytes());
            winpipe::disconnect(self.handle.0);
            winpipe::close(self.handle.0);
            self.handle = Pipe(std::ptr::null_mut());
            result
        }
    }

    impl Drop for PendingReport {
        fn drop(&mut self) {
            if !self.handle.0.is_null() {
                winpipe::close(self.handle.0);
            }
        }
    }

    pub(super) fn endpoint_name(update_id: &str, nonce: &str) -> String {
        let digest = crate::hash::sha256_bytes(format!("{update_id}\0{nonce}").as_bytes());
        format!(r"\\.\pipe\relayup-{digest}")
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::*;

    pub struct HealthServer;

    pub struct PendingReport {
        pub report: HealthReport,
    }

    impl HealthServer {
        pub fn bind(_update_id: &str) -> Result<Self> {
            Err(Error::new(
                ErrorCode::Unsupported,
                "health",
                "health IPC is not implemented on this platform",
            ))
        }

        pub fn endpoint(&self) -> String {
            String::new()
        }

        pub fn try_accept(&self, _expected: &ExpectedHealth) -> Result<Option<PendingReport>> {
            Err(Error::new(
                ErrorCode::Unsupported,
                "health",
                "health IPC is not implemented on this platform",
            ))
        }
    }

    impl PendingReport {
        pub fn ack(self, _accepted: bool, _message: &str) -> Result<()> {
            Err(Error::new(
                ErrorCode::Unsupported,
                "health",
                "health IPC is not implemented on this platform",
            ))
        }
    }
}

pub use platform::{HealthServer, PendingReport};

#[cfg(test)]
mod tests {
    use super::*;

    fn expected(pid: u32, start_id: &str) -> ExpectedHealth {
        ExpectedHealth {
            update_id: "update".into(),
            nonce: "nonce".into(),
            build: 42,
            pid,
            child_start_id: start_id.into(),
        }
    }

    #[test]
    fn first_report_can_supply_missing_child_identity() {
        let text = health_message("ready", "update", "nonce", 42, 77, "");
        let report = parse_report(&text, &expected(0, ""), 77, "start-77".into()).unwrap();
        assert_eq!(report.pid, 77);
        assert_eq!(report.start_id, "start-77");
        assert_eq!(report.status, HealthStatus::Ready);
    }

    #[cfg(windows)]
    #[test]
    fn endpoint_matches_cpp_full_sha256_pipe_name() {
        let expected = crate::hash::sha256_bytes(b"update\0nonce");
        assert_eq!(
            platform::endpoint_name("update", "nonce"),
            format!(r"\\.\pipe\relayup-{expected}")
        );
    }

    #[cfg(unix)]
    #[test]
    fn endpoint_matches_cpp_uid_scoped_socket_directory() {
        let path = platform::endpoint_path("update", "nonce");
        let expected = crate::hash::sha256_bytes(b"update\0nonce");
        let euid = unsafe { libc::geteuid() };
        assert_eq!(path.file_name().unwrap(), "health.sock");
        assert_eq!(
            path.parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy(),
            format!("relayup-{euid}-{expected}")
        );
    }

    #[test]
    fn report_must_match_transport_pid_and_recorded_start_id() {
        let text = health_message("ready", "update", "nonce", 42, 77, "");
        assert!(parse_report(&text, &expected(77, "start-77"), 78, "start-77".into()).is_err());
        assert!(parse_report(&text, &expected(77, "other-start"), 77, "start-77".into()).is_err());
        assert!(parse_report(&text, &expected(77, "start-77"), 77, "start-77".into()).is_ok());

        let forged_pid = health_message("ready", "update", "nonce", 42, 999, "");
        assert!(parse_report(&forged_pid, &expected(0, ""), 77, "start-77".into()).is_err());
    }
}
