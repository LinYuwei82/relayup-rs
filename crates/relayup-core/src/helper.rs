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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperConfig {
    #[serde(default = "default_schema")]
    pub schema: u32,
    pub socket_path: PathBuf,
    /// Only this uid may submit helper requests (Unix SO_PEERCRED).
    pub allowed_uid: u32,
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode();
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
        }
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

/// Runs the helper accept loop. On Windows the named-pipe transport is not
/// implemented yet and this returns `Unsupported`.
pub fn serve(config: &HelperConfig) -> Result<()> {
    #[cfg(unix)]
    {
        platform::serve(config)
    }
    #[cfg(not(unix))]
    {
        let _ = config;
        Err(Error::new(
            ErrorCode::Unsupported,
            "helper",
            "the privileged helper transport is only implemented on Unix",
        ))
    }
}

/// Sends one request to a running helper and returns the resulting journal.
pub fn request(socket: &Path, request: &HelperRequest) -> Result<Journal> {
    platform::request(socket, request)
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    pub fn serve(config: &HelperConfig) -> Result<()> {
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

        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(stream) => stream,
                Err(_) => continue,
            };
            let response = match peer_uid(&stream) {
                Ok(uid) if uid == config.allowed_uid => handle_connection(&mut stream, config),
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
}

#[cfg(not(unix))]
mod platform {
    use super::*;

    pub fn request(_socket: &Path, _request: &HelperRequest) -> Result<Journal> {
        Err(Error::new(
            ErrorCode::Unsupported,
            "helper",
            "the privileged helper transport is only implemented on Unix",
        ))
    }
}
