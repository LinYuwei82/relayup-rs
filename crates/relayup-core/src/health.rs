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
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = (payload, endpoint);
        Err(Error::new(
            ErrorCode::Unsupported,
            "health",
            "health IPC is only implemented on Unix in the skeleton",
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
            let path = endpoint_path(update_id);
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
            Ok(Some(PendingReport {
                report: HealthReport {
                    status,
                    reason: request.reason,
                },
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

#[cfg(not(unix))]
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
                "health IPC is only implemented on Unix in the skeleton",
            ))
        }

        pub fn endpoint(&self) -> String {
            String::new()
        }

        pub fn try_accept(&self, _expected: &ExpectedHealth) -> Result<Option<PendingReport>> {
            Err(Error::new(
                ErrorCode::Unsupported,
                "health",
                "health IPC is only implemented on Unix in the skeleton",
            ))
        }
    }

    impl PendingReport {
        pub fn ack(self, _accepted: bool, _message: &str) -> Result<()> {
            Err(Error::new(
                ErrorCode::Unsupported,
                "health",
                "health IPC is only implemented on Unix in the skeleton",
            ))
        }
    }
}

pub use platform::{HealthServer, PendingReport};
