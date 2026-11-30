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
    #[cfg(windows)]
    {
        authenticode(path)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = path;
        Err(Error::new(
            ErrorCode::Unsupported,
            "platform_signature",
            "platform signature verification is only implemented on macOS and Windows",
        ))
    }
}

/// Windows Authenticode verification through WinVerifyTrust. A missing or
/// untrusted signature is reported as `verified: false` (a degraded trust
/// signal, not a hard error) so callers keep using the manifest Ed25519
/// signature as the trust anchor. Revocation and chain building are offline
/// (cache only) so an update check never blocks on the network.
#[cfg(windows)]
fn authenticode(path: &Path) -> Result<PlatformSignature> {
    use std::ffi::c_void;
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
    };

    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    data.dwUIContext = WTD_UICONTEXT_EXECUTE;

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut _ as *mut c_void,
        )
    };
    // Releases the state WinVerifyTrust allocated for this verification.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut _ as *mut c_void,
        )
    };

    Ok(PlatformSignature {
        verified: status == 0,
        detail: describe_authenticode_status(status),
    })
}

#[cfg(windows)]
fn describe_authenticode_status(status: i32) -> String {
    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x80096010u32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B0111u32 as i32;
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B0109u32 as i32;
    const CERT_E_EXPIRED: i32 = 0x800B0101u32 as i32;
    const CERT_E_REVOKED: i32 = 0x800B010Cu32 as i32;

    match status {
        0 => "authenticode: ok".to_string(),
        TRUST_E_NOSIGNATURE => format!("authenticode: unsigned (0x{:08X})", status as u32),
        TRUST_E_BAD_DIGEST => format!("authenticode: bad digest (0x{:08X})", status as u32),
        TRUST_E_EXPLICIT_DISTRUST => {
            format!(
                "authenticode: explicitly distrusted (0x{:08X})",
                status as u32
            )
        }
        CERT_E_UNTRUSTEDROOT => format!("authenticode: untrusted root (0x{:08X})", status as u32),
        CERT_E_EXPIRED => format!(
            "authenticode: certificate expired (0x{:08X})",
            status as u32
        ),
        CERT_E_REVOKED => format!(
            "authenticode: certificate revoked (0x{:08X})",
            status as u32
        ),
        _ => format!("authenticode: not trusted (0x{:08X})", status as u32),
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

    #[cfg(windows)]
    #[test]
    fn unsigned_file_is_reported_not_verified() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("plain.exe");
        std::fs::write(&file, b"not a signed binary").unwrap();
        let report = verify(&file).unwrap();
        assert!(!report.verified);
        assert!(report.detail.contains("authenticode"), "{}", report.detail);
    }
}
