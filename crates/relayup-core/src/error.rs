use serde::Serialize;
use std::fmt;

/// Error codes mirror relayup's `relayup::ErrorCode` so the two projects can be
/// compared and eventually bridged without translating semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ErrorCode {
    None,
    Network,
    HttpStatus,
    HashMismatch,
    SignatureInvalid,
    DiskFull,
    PermissionDenied,
    FileLocked,
    Timeout,
    Cancelled,
    DowngradeRejected,
    InvalidManifest,
    InvalidJournal,
    InvalidState,
    NotFound,
    AlreadyRunning,
    Unsupported,
    Internal,
    InvalidPatch,
    /// 对应 C++ `ErrorCode::Security` / `RELAYUP_ERROR_SECURITY = 19`。
    Security,
    /// SPKI pin 校验失败：确定性安全错误，不重试、不换源。
    PinMismatch,
    /// 代理要求认证或认证失败：确定性错误，不进入退避循环。
    ProxyAuthRequired,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::None => "None",
            ErrorCode::Network => "Network",
            ErrorCode::HttpStatus => "HttpStatus",
            ErrorCode::HashMismatch => "HashMismatch",
            ErrorCode::SignatureInvalid => "SignatureInvalid",
            ErrorCode::DiskFull => "DiskFull",
            ErrorCode::PermissionDenied => "PermissionDenied",
            ErrorCode::FileLocked => "FileLocked",
            ErrorCode::Timeout => "Timeout",
            ErrorCode::Cancelled => "Cancelled",
            ErrorCode::DowngradeRejected => "DowngradeRejected",
            ErrorCode::InvalidManifest => "InvalidManifest",
            ErrorCode::InvalidJournal => "InvalidJournal",
            ErrorCode::InvalidState => "InvalidState",
            ErrorCode::NotFound => "NotFound",
            ErrorCode::AlreadyRunning => "AlreadyRunning",
            ErrorCode::Unsupported => "Unsupported",
            ErrorCode::Internal => "Internal",
            ErrorCode::InvalidPatch => "InvalidPatch",
            ErrorCode::Security => "Security",
            ErrorCode::PinMismatch => "PinMismatch",
            ErrorCode::ProxyAuthRequired => "ProxyAuthRequired",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
    pub stage: String,
    pub retryable: bool,
    pub sys_error: i32,
}

impl Error {
    pub fn new(code: ErrorCode, stage: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            stage: stage.into(),
            retryable: false,
            sys_error: 0,
        }
    }

    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    pub fn with_sys_error(mut self, sys_error: i32) -> Self {
        self.sys_error = sys_error;
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (stage={})",
            self.code.as_str(),
            self.message,
            self.stage
        )
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        let code = match error.kind() {
            std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            std::io::ErrorKind::NotFound => ErrorCode::NotFound,
            std::io::ErrorKind::AlreadyExists => ErrorCode::FileLocked,
            std::io::ErrorKind::TimedOut => ErrorCode::Timeout,
            _ => match error.raw_os_error() {
                Some(libc_enospc) if cfg!(unix) && libc_enospc == 28 => ErrorCode::DiskFull,
                _ => ErrorCode::Internal,
            },
        };
        Error::new(code, "io", error.to_string()).with_sys_error(error.raw_os_error().unwrap_or(0))
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Error::new(ErrorCode::Internal, "json", error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::ErrorCode;

    #[test]
    fn security_error_codes_match_cpp_positions() {
        assert_eq!(ErrorCode::Security as i32, 19);
        assert_eq!(ErrorCode::PinMismatch as i32, 20);
        assert_eq!(ErrorCode::ProxyAuthRequired as i32, 21);
        assert_eq!(ErrorCode::PinMismatch.as_str(), "PinMismatch");
        assert_eq!(ErrorCode::ProxyAuthRequired.as_str(), "ProxyAuthRequired");
    }
}
