use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallPrivilege {
    Writable,
    NeedsElevation,
    BlockedBySandbox,
}

pub fn is_app_sandboxed() -> bool {
    #[cfg(windows)]
    {
        windows_token_bool(29)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some()
    }
}

pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        windows_token_bool(20)
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

#[cfg(windows)]
fn windows_token_bool(class: i32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut value = 0u32;
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            class,
            &mut value as *mut _ as *mut _,
            std::mem::size_of::<u32>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && value != 0
    }
}

pub fn is_directory_writable(directory: &Path) -> bool {
    if !directory.is_dir() {
        return false;
    }
    let probe = directory.join(format!(
        ".relayup-write-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0)
    ));
    let result = std::fs::write(&probe, b"probe");
    if result.is_ok() {
        let _ = std::fs::remove_file(&probe);
    }
    result.is_ok()
}

pub fn classify_install_privilege(install_root: &Path) -> InstallPrivilege {
    if is_directory_writable(install_root) {
        InstallPrivilege::Writable
    } else if is_app_sandboxed() {
        InstallPrivilege::BlockedBySandbox
    } else {
        InstallPrivilege::NeedsElevation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_directory_needs_elevation_and_temp_directory_is_writable() {
        let root = tempfile::tempdir().unwrap();
        assert!(is_directory_writable(root.path()));
        assert_eq!(
            classify_install_privilege(root.path()),
            InstallPrivilege::Writable
        );
        assert!(!is_directory_writable(&root.path().join("missing")));
    }

    #[test]
    fn current_process_token_queries_do_not_panic() {
        let _ = is_app_sandboxed();
        let _ = is_process_elevated();
    }
}
