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

/// Current OS version in the numeric dot format used by `minimum_os`.
///
/// macOS uses `kern.osproductversion`, Linux prefers `/etc/os-release`
/// `VERSION_ID` and falls back to the kernel release, Windows uses
/// `RtlGetVersion`. An empty string means the platform could not report it;
/// callers with a `minimum_os` requirement fail closed in that case.
pub fn os_version() -> String {
    #[cfg(target_os = "macos")]
    {
        for (program, args) in [
            ("/usr/sbin/sysctl", &["-n", "kern.osproductversion"][..]),
            ("/usr/bin/sw_vers", &["-productVersion"][..]),
        ] {
            if let Ok(output) = std::process::Command::new(program).args(args).output() {
                if output.status.success() {
                    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if !value.is_empty() {
                        return value;
                    }
                }
            }
        }
        String::new()
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
            for line in text.lines() {
                if let Some(value) = line.strip_prefix("VERSION_ID=") {
                    let value = value.trim().trim_matches('"');
                    if !value.is_empty() {
                        return value.to_string();
                    }
                }
            }
        }
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|value| {
                value
                    .trim()
                    .split('-')
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
            .unwrap_or_default()
    }
    #[cfg(windows)]
    {
        windows_version()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        String::new()
    }
}

/// Numeric component comparison used by `minimum_os`, matching the C++
/// mainline: components are compared as integers, missing components are zero
/// and non-digit characters other than `.` are ignored.
pub fn version_at_least(current: &str, minimum: &str) -> bool {
    compare_versions(current, minimum) >= 0
}

fn compare_versions(left: &str, right: &str) -> i32 {
    let left_parts = version_parts(left);
    let right_parts = version_parts(right);
    let count = left_parts.len().max(right_parts.len());
    for index in 0..count {
        let a = left_parts.get(index).copied().unwrap_or(0);
        let b = right_parts.get(index).copied().unwrap_or(0);
        if a != b {
            return if a < b { -1 } else { 1 };
        }
    }
    0
}

fn version_parts(value: &str) -> Vec<u64> {
    let mut parts = Vec::new();
    let mut current = 0u64;
    let mut have_digits = false;
    for character in value.chars() {
        if character.is_ascii_digit() {
            current = current
                .saturating_mul(10)
                .saturating_add(character.to_digit(10).unwrap_or(0) as u64);
            have_digits = true;
        } else if character == '.' {
            parts.push(if have_digits { current } else { 0 });
            current = 0;
            have_digits = false;
        }
    }
    parts.push(if have_digits { current } else { 0 });
    parts
}

#[cfg(windows)]
fn windows_version() -> String {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    #[repr(C)]
    struct RtlOsVersionInfoW {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform_id: u32,
        csd_version: [u16; 128],
    }

    let module_name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    unsafe {
        let module = GetModuleHandleW(module_name.as_ptr());
        if module.is_null() {
            return String::new();
        }
        let Some(procedure) = GetProcAddress(module, c"RtlGetVersion".as_ptr() as *const u8) else {
            return String::new();
        };
        let rtl_get_version: unsafe extern "system" fn(*mut RtlOsVersionInfoW) -> i32 =
            std::mem::transmute(procedure);
        let mut info = RtlOsVersionInfoW {
            size: std::mem::size_of::<RtlOsVersionInfoW>() as u32,
            major: 0,
            minor: 0,
            build: 0,
            platform_id: 0,
            csd_version: [0; 128],
        };
        if rtl_get_version(&mut info) == 0 {
            return format!("{}.{}.{}", info.major, info.minor, info.build);
        }
    }
    String::new()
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

    #[test]
    fn version_comparison_uses_numeric_components() {
        assert!(version_at_least("10.15.7", "10.15.7"));
        assert!(version_at_least("10.15", "10.15.0"));
        assert!(version_at_least("10.15.1", "10.15"));
        assert!(!version_at_least("10.14.6", "10.15"));
        assert!(version_at_least("22.04", "20.04"));
        assert!(version_at_least("10.0.22631", "10.0.19045"));
        assert!(!version_at_least("", "1.0"));
        assert!(version_at_least("1.0", ""));
    }

    #[test]
    fn current_os_version_is_numeric_or_empty() {
        let version = os_version();
        assert!(
            version.is_empty()
                || version
                    .chars()
                    .next()
                    .is_some_and(|character| character.is_ascii_digit()),
            "unexpected OS version: {version}"
        );
    }
}
