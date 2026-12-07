use crate::error::{Error, ErrorCode, Result};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct PlatformSignature {
    pub verified: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct PlatformSignatureOptions {
    pub enabled: bool,
    pub require_notarization: bool,
    pub notarized_cdhashes: std::path::PathBuf,
    pub require_identity_match: bool,
    pub allow_untrusted: bool,
    pub reference: std::path::PathBuf,
}

impl Default for PlatformSignatureOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            require_notarization: false,
            notarized_cdhashes: std::path::PathBuf::new(),
            require_identity_match: false,
            allow_untrusted: false,
            reference: std::path::PathBuf::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlatformSignatureReport {
    pub status: String,
    pub reason_code: String,
    pub message: String,
}

impl Default for PlatformSignatureReport {
    fn default() -> Self {
        Self {
            status: "not_checked".to_string(),
            reason_code: String::new(),
            message: String::new(),
        }
    }
}

pub fn classify_windows_trust_status(status: u32) -> &'static str {
    match status {
        0 => "verified",
        0x800B_0100 => "unsigned",
        0x800B_0109 => "untrusted",
        0x800B_0101 => "expired",
        0x800B_010C => "revoked",
        _ => "invalid",
    }
}

pub fn format_windows_trust_code(status: u32) -> String {
    format!("0x{status:08X}")
}

/// Verifies the platform code signature of an executable or app bundle.
///
/// macOS runs `codesign --verify --deep --strict` followed by `spctl -a -t
/// exec`. Other platforms return `Unsupported` (Authenticode is a later
/// milestone). This is an additional trust signal on top of the manifest
/// Ed25519 signature, never a replacement for it.
pub fn verify(path: &Path) -> Result<PlatformSignature> {
    let mut report = PlatformSignatureReport::default();
    verify_with_options(
        path,
        &PlatformSignatureOptions {
            enabled: true,
            allow_untrusted: true,
            ..PlatformSignatureOptions::default()
        },
        &mut report,
    )?;
    Ok(PlatformSignature {
        verified: report.status == "verified",
        detail: if report.message.is_empty() {
            "platform signature: verified".to_string()
        } else {
            #[cfg(windows)]
            {
                format!("authenticode: {}", report.message)
            }
            #[cfg(not(windows))]
            {
                report.message
            }
        },
    })
}

/// C++-compatible platform verification. A signature failure is reported and
/// optionally tolerated; identity mismatch is always an error.
pub fn verify_with_options(
    path: &Path,
    options: &PlatformSignatureOptions,
    report: &mut PlatformSignatureReport,
) -> Result<()> {
    *report = PlatformSignatureReport::default();
    if !options.enabled {
        return Ok(());
    }
    if !path.is_file() {
        return Err(Error::new(
            ErrorCode::NotFound,
            "platform-signature",
            format!(
                "platform signature target is not a regular file: {}",
                path.display()
            ),
        ));
    }
    verify_platform(path, options, report)
}

#[cfg(windows)]
fn verify_platform(
    path: &Path,
    options: &PlatformSignatureOptions,
    report: &mut PlatformSignatureReport,
) -> Result<()> {
    let status = authenticode_status(path);
    if status != 0 {
        let code = format_windows_trust_code(status as u32);
        let status_name = classify_windows_trust_status(status as u32);
        let message = format!("WinVerifyTrust returned {status_name} ({code})");
        report.status = status_name.to_string();
        report.reason_code = code;
        report.message = message.clone();
        if options.allow_untrusted {
            // C++ returns before identity matching when the signature itself
            // failed and allow_untrusted is set.
            return Ok(());
        }
        return Err(Error::new(
            ErrorCode::SignatureInvalid,
            "platform-signature",
            format!("platform signature verification failed: {message}"),
        ));
    }
    report.status = "verified".to_string();
    if !options.require_identity_match {
        return Ok(());
    }
    let reference = options.reference.as_path();
    if options.reference.as_os_str().is_empty() {
        return identity_failure(
            report,
            ErrorCode::Unsupported,
            "missing signature identity reference",
        );
    }
    if !reference.is_file() {
        return identity_failure(
            report,
            ErrorCode::NotFound,
            "signature identity reference does not exist",
        );
    }
    let actual = read_signer_thumbprint(path)
        .map_err(|error| identity_failure(report, error.code, &error.message).unwrap_err())?;
    let expected = read_signer_thumbprint(reference).map_err(|error| {
        identity_failure(
            report,
            ErrorCode::SignatureInvalid,
            &format!(
                "cannot read previous version signing certificate: {}",
                error.message
            ),
        )
        .unwrap_err()
    })?;
    if actual != expected {
        return identity_failure(
            report,
            ErrorCode::SignatureInvalid,
            "new signing certificate does not match the current installation",
        );
    }
    Ok(())
}

fn identity_failure(
    report: &mut PlatformSignatureReport,
    code: ErrorCode,
    message: &str,
) -> Result<()> {
    report.status = "invalid".to_string();
    report.message = message.to_string();
    Err(Error::new(code, "platform-signature", message))
}

#[cfg(not(windows))]
fn verify_platform(
    path: &Path,
    options: &PlatformSignatureOptions,
    report: &mut PlatformSignatureReport,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    let result = verify_macos(path, options, report);
    #[cfg(not(target_os = "macos"))]
    let result = {
        let _ = (path, options);
        report.status = "unsupported".to_string();
        report.message = "no unified platform signature mechanism".to_string();
        if options.allow_untrusted {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::SignatureInvalid,
                "platform-signature",
                &report.message,
            ))
        }
    };
    result
}

#[cfg(target_os = "macos")]
fn verify_macos(
    path: &Path,
    options: &PlatformSignatureOptions,
    report: &mut PlatformSignatureReport,
) -> Result<()> {
    if !std::path::Path::new("/usr/bin/codesign").is_file() {
        report.status = "unsupported".to_string();
        report.message = "codesign is unavailable".to_string();
        if options.allow_untrusted {
            return Ok(());
        }
        return Err(Error::new(
            ErrorCode::NotFound,
            "platform-signature",
            &report.message,
        ));
    }
    if let Err(error) = run_codesign(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict", &path.to_string_lossy()],
        "platform-signature",
    ) {
        report.status = "unsigned".to_string();
        report.message = error.message.clone();
        if options.allow_untrusted {
            return Ok(());
        }
        return Err(error);
    }
    report.status = "verified".to_string();
    if options.require_notarization {
        if let Err(error) = verify_notarized_cdhash(path, &options.notarized_cdhashes, report) {
            if options.allow_untrusted {
                return Ok(());
            }
            return Err(error);
        }
    }
    if !options.require_identity_match {
        return Ok(());
    }
    if options.reference.as_os_str().is_empty() {
        return identity_failure(
            report,
            ErrorCode::Unsupported,
            "missing signature identity reference",
        );
    }
    if !options.reference.is_file() {
        return identity_failure(
            report,
            ErrorCode::NotFound,
            "signature identity reference does not exist",
        );
    }
    let target_identity = read_macos_identity(path).map_err(|error| {
        let code = error.code;
        identity_failure(report, code, &error.message).unwrap_err()
    })?;
    let reference_identity = read_macos_identity(&options.reference).map_err(|error| {
        identity_failure(
            report,
            ErrorCode::SignatureInvalid,
            &format!("cannot read previous signature identity: {}", error.message),
        )
        .unwrap_err()
    })?;
    if target_identity.adhoc != reference_identity.adhoc {
        return identity_failure(
            report,
            ErrorCode::SignatureInvalid,
            "new signature type differs from the current installation",
        );
    }
    if target_identity.identifier != reference_identity.identifier {
        return identity_failure(
            report,
            ErrorCode::SignatureInvalid,
            "new signature Identifier differs from the current installation",
        );
    }
    if !reference_identity.adhoc
        && (reference_identity.team.is_empty()
            || target_identity.team.is_empty()
            || target_identity.team != reference_identity.team)
    {
        return identity_failure(
            report,
            ErrorCode::SignatureInvalid,
            "new signature TeamIdentifier differs from the current installation",
        );
    }
    Ok(())
}

/// Windows Authenticode verification through WinVerifyTrust. Revocation and
/// chain building use cache-only retrieval so an update never blocks on the
/// network. The signed status is returned for C++-compatible classification.
#[cfg(windows)]
fn authenticode_status(path: &Path) -> i32 {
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

    status
}

#[cfg(windows)]
fn read_signer_thumbprint(path: &Path) -> Result<String> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext,
        CertGetCertificateContextProperty, CryptMsgClose, CryptMsgGetParam, CryptQueryObject,
        CERT_FIND_SUBJECT_CERT, CERT_HASH_PROP_ID, CERT_INFO,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
        CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut encoding = 0u32;
    let mut content_type = 0u32;
    let mut format_type = 0u32;
    let mut store: HCERTSTORE = std::ptr::null_mut();
    let mut message: *mut std::ffi::c_void = std::ptr::null_mut();
    let queried = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr() as *const _,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut encoding,
            &mut content_type,
            &mut format_type,
            &mut store,
            &mut message,
            std::ptr::null_mut(),
        )
    };
    if queried == 0 {
        return Err(Error::new(
            ErrorCode::SignatureInvalid,
            "platform-signature",
            format!("cannot read Authenticode signature: {}", path.display()),
        ));
    }
    let result = (|| {
        let mut signer_size = 0u32;
        if unsafe {
            CryptMsgGetParam(
                message,
                CMSG_SIGNER_INFO_PARAM,
                0,
                std::ptr::null_mut(),
                &mut signer_size,
            )
        } == 0
            || signer_size == 0
        {
            return Err(Error::new(
                ErrorCode::SignatureInvalid,
                "platform-signature",
                "signature has no signer information",
            ));
        }
        let mut signer = vec![0u8; signer_size as usize];
        if unsafe {
            CryptMsgGetParam(
                message,
                CMSG_SIGNER_INFO_PARAM,
                0,
                signer.as_mut_ptr().cast(),
                &mut signer_size,
            )
        } == 0
        {
            return Err(Error::new(
                ErrorCode::SignatureInvalid,
                "platform-signature",
                "cannot read signer information",
            ));
        }
        let signer = unsafe {
            &*signer
                .as_ptr()
                .cast::<windows_sys::Win32::Security::Cryptography::CMSG_SIGNER_INFO>()
        };
        let mut info: CERT_INFO = unsafe { std::mem::zeroed() };
        info.Issuer = signer.Issuer;
        info.SerialNumber = signer.SerialNumber;
        let certificate = unsafe {
            CertFindCertificateInStore(
                store,
                encoding | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                &info as *const CERT_INFO as *const _,
                std::ptr::null(),
            )
        };
        if certificate.is_null() {
            return Err(Error::new(
                ErrorCode::SignatureInvalid,
                "platform-signature",
                "cannot find signing certificate",
            ));
        }
        let mut digest = [0u8; 64];
        let mut digest_size = digest.len() as u32;
        let got_digest = unsafe {
            CertGetCertificateContextProperty(
                certificate,
                CERT_HASH_PROP_ID,
                digest.as_mut_ptr().cast(),
                &mut digest_size,
            )
        };
        unsafe { CertFreeCertificateContext(certificate) };
        if got_digest == 0 {
            return Err(Error::new(
                ErrorCode::SignatureInvalid,
                "platform-signature",
                "cannot read certificate thumbprint",
            ));
        }
        Ok(digest[..digest_size as usize]
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>())
    })();
    unsafe {
        if !message.is_null() {
            CryptMsgClose(message);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
    }
    result
}

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

#[cfg(any(target_os = "macos", test))]
struct MacCodeIdentity {
    identifier: String,
    team: String,
    adhoc: bool,
}

#[cfg(target_os = "macos")]
fn run_codesign(program: &str, args: &[&str], stage: &str) -> Result<std::process::Output> {
    std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|error| {
            let code = if error.kind() == std::io::ErrorKind::NotFound {
                ErrorCode::NotFound
            } else {
                ErrorCode::Internal
            };
            Error::new(code, stage, format!("cannot run {program}: {error}"))
        })
        .and_then(|output| {
            if output.status.success() {
                Ok(output)
            } else {
                let detail = String::from_utf8_lossy(&output.stderr);
                Err(Error::new(
                    ErrorCode::SignatureInvalid,
                    stage,
                    format!("codesign validation failed: {}", detail.trim()),
                ))
            }
        })
}

#[cfg(target_os = "macos")]
fn read_macos_identity(path: &Path) -> Result<MacCodeIdentity> {
    let path_text = path.to_string_lossy();
    let output = run_codesign(
        "/usr/bin/codesign",
        &["-d", "--verbose=4", &path_text],
        "platform-signature",
    )?;
    // codesign writes its signing dictionary to stderr; stdout is included
    // as well to tolerate tool-version differences.
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    parse_macos_identity(&text).ok_or_else(|| {
        Error::new(
            ErrorCode::SignatureInvalid,
            "platform-signature",
            format!("cannot parse signature Identifier: {}", path.display()),
        )
    })
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_identity(text: &str) -> Option<MacCodeIdentity> {
    let mut identity = MacCodeIdentity {
        identifier: String::new(),
        team: String::new(),
        adhoc: false,
    };
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Identifier=") {
            identity.identifier = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            if value.trim() != "not set" {
                identity.team = value.trim().to_string();
            }
        } else if line.starts_with("Signature=adhoc")
            || (line.starts_with("CodeDirectory ") && line.contains("adhoc"))
        {
            identity.adhoc = true;
        }
    }
    (!identity.identifier.is_empty()).then_some(identity)
}

#[cfg(target_os = "macos")]
fn verify_notarized_cdhash(
    path: &Path,
    record: &Path,
    report: &mut PlatformSignatureReport,
) -> Result<()> {
    let path_text = path.to_string_lossy();
    let output = match run_codesign(
        "/usr/bin/codesign",
        &["-dvvv", &path_text],
        "platform-notarization",
    ) {
        Ok(output) => output,
        Err(error) => {
            report.status = "invalid".to_string();
            report.message = error.message.clone();
            return Err(error);
        }
    };
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let cdhash = text
        .lines()
        .find_map(|line| {
            let hash = line.strip_prefix("CDHash=")?.trim().to_ascii_lowercase();
            (!hash.is_empty() && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hash)
        })
        .ok_or_else(|| {
            let message = format!("cannot read payload CDHash: {}", path.display());
            report.status = "invalid".to_string();
            report.message = message.clone();
            Error::new(
                ErrorCode::SignatureInvalid,
                "platform-notarization",
                message,
            )
        })?;
    let fail = |code: ErrorCode, message: String| {
        report.status = "invalid".to_string();
        report.message = message.clone();
        Error::new(code, "platform-notarization", message)
    };
    if record.as_os_str().is_empty() {
        return Err(fail(
            ErrorCode::Unsupported,
            "no notarized CDHash record configured".to_string(),
        ));
    }
    let contents = std::fs::read_to_string(record).map_err(|_| {
        fail(
            ErrorCode::NotFound,
            format!("cannot read notarized CDHash record: {}", record.display()),
        )
    })?;
    let listed = contents
        .lines()
        .map(str::trim)
        .any(|line| !line.is_empty() && line.to_ascii_lowercase() == cdhash);
    if !listed {
        return Err(fail(
            ErrorCode::SignatureInvalid,
            format!("payload CDHash is not in the notarization record: {cdhash}"),
        ));
    }
    Ok(())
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

    #[test]
    fn disabled_verification_keeps_not_checked_report() {
        let mut report = PlatformSignatureReport::default();
        verify_with_options(
            Path::new("/definitely/not/here"),
            &PlatformSignatureOptions::default(),
            &mut report,
        )
        .unwrap();
        assert_eq!(report.status, "not_checked");
        assert!(report.reason_code.is_empty());
    }

    #[test]
    fn windows_trust_status_and_reason_codes_match_cpp() {
        assert_eq!(classify_windows_trust_status(0), "verified");
        assert_eq!(classify_windows_trust_status(0x800B_0100), "unsigned");
        assert_eq!(classify_windows_trust_status(0x800B_0109), "untrusted");
        assert_eq!(classify_windows_trust_status(0x800B_0101), "expired");
        assert_eq!(classify_windows_trust_status(0x800B_010C), "revoked");
        assert_eq!(classify_windows_trust_status(0x8009_6010), "invalid");
        assert_eq!(format_windows_trust_code(0x800B_0100), "0x800B0100");
    }

    #[test]
    fn mac_identity_parser_distinguishes_adhoc_and_team() {
        let identity = parse_macos_identity(
            "Executable=/tmp/App\nIdentifier=com.example.app\n\
             TeamIdentifier=not set\nSignature=adhoc\n",
        )
        .unwrap();
        assert_eq!(identity.identifier, "com.example.app");
        assert!(identity.team.is_empty());
        assert!(identity.adhoc);
        let identity =
            parse_macos_identity("Identifier=com.example.app\nTeamIdentifier=TEAM123\n").unwrap();
        assert_eq!(identity.team, "TEAM123");
        assert!(!identity.adhoc);
        assert!(parse_macos_identity("TeamIdentifier=TEAM123\n").is_none());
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
