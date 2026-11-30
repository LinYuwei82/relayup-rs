use crate::error::{Error, ErrorCode, Result};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct PlatformSignature {
    pub verified: bool,
    pub detail: String,
}

/// Verifies the platform code signature of an executable or app bundle.
///
/// macOS runs `codesign --verify --deep --strict` followed by `spctl -a -t
/// exec`. Other platforms return `Unsupported` (Authenticode is a later
/// milestone). This is an additional trust signal on top of the manifest
/// Ed25519 signature, never a replacement for it.
pub fn verify(path: &Path) -> Result<PlatformSignature> {
    if !path.exists() {
        return Err(Error::new(
            ErrorCode::NotFound,
            "platform_signature",
            format!("{} does not exist", path.display()),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let codesign = run(
            "/usr/bin/codesign",
            &["--verify", "--deep", "--strict"],
            path,
        )?;
        let Some(codesign) = codesign else {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "platform_signature",
                "codesign is not available",
            ));
        };
        let spctl = run("/usr/sbin/spctl", &["-a", "-t", "exec"], path)?;
        let (spctl_ok, spctl_detail) = spctl.unwrap_or((false, "spctl unavailable".to_string()));
        let verified = codesign.0 && spctl_ok;
        Ok(PlatformSignature {
            verified,
            detail: format!(
                "codesign: {}; spctl: {}",
                if codesign.0 { "ok" } else { &codesign.1 },
                if spctl_ok { "ok" } else { &spctl_detail },
            ),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Err(Error::new(
            ErrorCode::Unsupported,
            "platform_signature",
            "platform signature verification is only implemented on macOS",
        ))
    }
}

#[cfg(target_os = "macos")]
fn run(program: &str, args: &[&str], path: &Path) -> Result<Option<(bool, String)>> {
    match std::process::Command::new(program)
        .args(args)
        .arg(path)
        .output()
    {
        Ok(output) => {
            let detail = if output.stderr.is_empty() {
                String::from_utf8_lossy(&output.stdout).trim().to_string()
            } else {
                String::from_utf8_lossy(&output.stderr).trim().to_string()
            };
            Ok(Some((output.status.success(), detail)))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::new(
            ErrorCode::Internal,
            "platform_signature",
            format!("failed to run {program}: {error}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_not_found() {
        let error = verify(Path::new("/definitely/not/here")).unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unsigned_file_is_reported_not_verified() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("plain");
        std::fs::write(&file, b"not a signed binary").unwrap();
        let report = verify(&file).unwrap();
        assert!(!report.verified);
    }
}
