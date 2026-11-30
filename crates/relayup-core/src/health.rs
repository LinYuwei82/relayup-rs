use crate::error::{Error, ErrorCode, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const HEALTH_PROTOCOL: u32 = 1;
pub const ENV_ENDPOINT: &str = "RELAYUP_HEALTH_ENDPOINT";
pub const ENV_UPDATE_ID: &str = "RELAYUP_HEALTH_UPDATE_ID";
pub const ENV_NONCE: &str = "RELAYUP_HEALTH_NONCE";
pub const ENV_BUILD: &str = "RELAYUP_HEALTH_BUILD";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Ready,
    Failure,
}

#[derive(Debug, Clone)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ExpectedHealth {
    pub update_id: String,
    pub nonce: String,
    pub build: u64,
    pub pid: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct HealthRequest {
    protocol: u32,
    update_id: String,
    nonce: String,
    build: u64,
    pid: u32,
    status: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct HealthAck {
    protocol: u32,
    ok: bool,
    #[serde(default)]
    message: String,
}

/// Validates one incoming report against the supervised update.
fn parse_report(line: &str, expected: &ExpectedHealth) -> Result<HealthReport> {
    if line.len() > 4096 {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            "health report is too large",
        ));
    }
    let request: HealthRequest = serde_json::from_str(line.trim()).map_err(|error| {
        Error::new(
            ErrorCode::InvalidState,
            "health",
            format!("invalid health report: {error}"),
        )
    })?;
    if request.protocol != HEALTH_PROTOCOL
        || request.update_id != expected.update_id
        || request.nonce != expected.nonce
        || request.build != expected.build
        || request.pid != expected.pid
    {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            "health report identity does not match the supervised update",
        ));
    }
    let status = match request.status.as_str() {
        "ready" => HealthStatus::Ready,
        "failure" => HealthStatus::Failure,
        other => {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "health",
                format!("unknown health status: {other}"),
            ))
        }
    };
    Ok(HealthReport {
        status,
        reason: request.reason,
    })
}

fn parse_ack(line: &str) -> Result<()> {
    let ack: HealthAck = serde_json::from_str(line.trim()).map_err(|error| {
        Error::new(
            ErrorCode::InvalidState,
            "health",
            format!("invalid health ack: {error}"),
        )
    })?;
    if ack.protocol != HEALTH_PROTOCOL || !ack.ok {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            if ack.message.is_empty() {
                "health supervisor rejected the report".to_string()
            } else {
                format!("health supervisor rejected the report: {}", ack.message)
            },
        ));
    }
    Ok(())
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
            "health handoff is missing RELAYUP_HEALTH_UPDATE_ID",
        )
    })?;
    let nonce = std::env::var(ENV_NONCE).map_err(|_| {
        Error::new(
            ErrorCode::InvalidState,
            "health",
            "health handoff is missing RELAYUP_HEALTH_NONCE",
        )
    })?;
    let build = std::env::var(ENV_BUILD)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(build);

    let request = HealthRequest {
        protocol: HEALTH_PROTOCOL,
        update_id,
        nonce,
        build,
        pid: std::process::id(),
        status: match status {
            HealthStatus::Ready => "ready".to_string(),
            HealthStatus::Failure => "failure".to_string(),
        },
        reason: reason.to_string(),
    };
    let payload = serde_json::to_vec(&request)
        .map_err(|error| Error::new(ErrorCode::Internal, "health", error.to_string()))?;

    #[cfg(unix)]
    {
        use std::io::{BufRead, BufReader, Write};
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
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line)?;
        parse_ack(&line)?;
        Ok(true)
    }
    #[cfg(windows)]
    {
        windows_report(&payload, &endpoint)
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
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    pub struct HealthServer {
        path: PathBuf,
        listener: UnixListener,
    }

    pub struct PendingReport {
        pub report: HealthReport,
        stream: UnixStream,
    }

    impl HealthServer {
        pub fn bind(update_id: &str) -> Result<Self> {
            Self::bind_with_session_acl(update_id, false)
        }

        /// `allow_interactive_session` widens the named-pipe ACL to Interactive
        /// Users for the Windows service relaunch path. The nonce/pid checks
        /// still authenticate the report; the ACL only lets the relaunched
        /// process reach the pipe at all.
        pub fn bind_with_session_acl(
            update_id: &str,
            allow_interactive_session: bool,
        ) -> Result<Self> {
            let path = endpoint_path(update_id);
            let _ = allow_interactive_session;
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).map_err(|error| {
                Error::new(
                    ErrorCode::Internal,
                    "health",
                    format!("failed to bind {}: {error}", path.display()),
                )
            })?;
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
            let mut line = String::new();
            {
                let mut reader = BufReader::new(stream.try_clone()?);
                reader.read_line(&mut line)?;
            }
            Ok(Some(PendingReport {
                report: parse_report(&line, expected)?,
                stream,
            }))
        }
    }

    impl PendingReport {
        pub fn ack(mut self, accepted: bool, message: &str) -> Result<()> {
            let ack = HealthAck {
                protocol: HEALTH_PROTOCOL,
                ok: accepted,
                message: message.to_string(),
            };
            let bytes = serde_json::to_vec(&ack)
                .map_err(|error| Error::new(ErrorCode::Internal, "health", error.to_string()))?;
            self.stream.write_all(&bytes)?;
            self.stream.write_all(b"\n")?;
            self.stream.flush()?;
            Ok(())
        }
    }

    impl Drop for HealthServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn endpoint_path(update_id: &str) -> PathBuf {
        let short: String = update_id.chars().take(16).collect();
        let name = format!("relayup-rs-{}-{}.sock", std::process::id(), short);
        let temp = std::env::temp_dir().join(&name);
        if temp.as_os_str().len() <= 100 {
            temp
        } else {
            PathBuf::from("/tmp").join(name)
        }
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
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PeekNamedPipe, WaitNamedPipeW,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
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

    pub(super) fn read_line(handle: HANDLE, timeout: Duration, limit: usize) -> Result<String> {
        let deadline = Instant::now() + timeout;
        let mut buffer = Vec::new();
        loop {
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
            for byte in &chunk[..read as usize] {
                if *byte == b'\n' {
                    return Ok(String::from_utf8_lossy(&buffer).trim().to_string());
                }
                buffer.push(*byte);
                if buffer.len() > limit {
                    return Err(Error::new(
                        ErrorCode::InvalidState,
                        "health",
                        "health message is too large",
                    ));
                }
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
fn windows_report(payload: &[u8], endpoint: &str) -> Result<bool> {
    let handle = winpipe::connect(endpoint)?;
    let result = (|| {
        winpipe::write_all(handle, payload)?;
        winpipe::write_all(handle, b"\n")?;
        let line = winpipe::read_line(handle, Duration::from_secs(5), 4096)?;
        parse_ack(&line)?;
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
        handle: Pipe,
    }

    impl HealthServer {
        pub fn bind(update_id: &str) -> Result<Self> {
            Self::bind_with_session_acl(update_id, false)
        }

        pub fn bind_with_session_acl(
            update_id: &str,
            allow_interactive_session: bool,
        ) -> Result<Self> {
            let endpoint = endpoint_name(update_id);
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
                    let line = winpipe::read_line(current.0, Duration::from_secs(3), 4096)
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
            match parse_report(&incoming.line, expected) {
                Ok(report) => Ok(Some(PendingReport {
                    report,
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
            let ack = HealthAck {
                protocol: HEALTH_PROTOCOL,
                ok: accepted,
                message: message.to_string(),
            };
            let bytes = serde_json::to_vec(&ack)
                .map_err(|error| Error::new(ErrorCode::Internal, "health", error.to_string()))?;
            let result = winpipe::write_all(self.handle.0, &bytes)
                .and_then(|_| winpipe::write_all(self.handle.0, b"\n"));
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

    fn endpoint_name(update_id: &str) -> String {
        let short: String = update_id.chars().take(16).collect();
        format!(r"\\.\pipe\relayup-rs-{}-{}", std::process::id(), short)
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
