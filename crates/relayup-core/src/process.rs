use crate::error::{Error, ErrorCode, Result};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct SpawnOptions {
    pub working_dir: Option<std::path::PathBuf>,
    pub environment: Vec<(String, String)>,
    pub inherit_stdio: bool,
    /// When stdin/stdout are not inherited, the child's stderr is redirected to
    /// this file so a detached failure leaves a trace the parent can report.
    pub stderr_log: Option<std::path::PathBuf>,
}

/// Starts a process that survives the parent. Returns the child handle so a
/// waiting parent can poll `try_wait()` for its exit status.
pub fn spawn_detached(
    exe: &Path,
    args: &[String],
    options: &SpawnOptions,
) -> Result<std::process::Child> {
    let mut command = Command::new(exe);
    command.args(args);
    if let Some(working_dir) = &options.working_dir {
        command.current_dir(working_dir);
    }
    for (key, value) in &options.environment {
        command.env(key, value);
    }
    if options.inherit_stdio {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    } else {
        let stderr = match &options.stderr_log {
            Some(path) => Stdio::from(std::fs::File::create(path).map_err(|error| {
                Error::new(
                    ErrorCode::Internal,
                    "process",
                    format!("failed to create {}: {error}", path.display()),
                )
            })?),
            None => Stdio::null(),
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr);
    }

    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            // New session: the updater must not die with the host application.
            libc::setsid();
            Ok(())
        });
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    let child = command.spawn().map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            "process",
            format!("failed to start {}: {error}", exe.display()),
        )
    })?;
    Ok(child)
}

/// Handle to a process relaunched by the health check. Windows service mode
/// starts the GUI with `CreateProcessAsUserW`, which does not produce a
/// `std::process::Child`; this wrapper exposes the polling API the update
/// transaction needs for both forms.
pub struct ChildHandle {
    inner: ChildInner,
}

enum ChildInner {
    Std(std::process::Child),
    #[cfg(windows)]
    Windows(WindowsChild),
}

impl ChildHandle {
    pub fn id(&self) -> u32 {
        match &self.inner {
            ChildInner::Std(child) => child.id(),
            #[cfg(windows)]
            ChildInner::Windows(child) => child.pid,
        }
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match &mut self.inner {
            ChildInner::Std(child) => child.try_wait(),
            #[cfg(windows)]
            ChildInner::Windows(child) => child.try_wait(),
        }
    }
}

/// Starts the relaunch target used by the health handshake. `active_session`
/// is Windows-only: a helper running as a service lives in Session 0, so the
/// GUI must be started with the active console user's token to be visible and
/// able to answer the health report.
pub struct RelaunchSpawn {
    pub child: Option<ChildHandle>,
    pub api: String,
    pub privilege_audit: String,
}

pub fn spawn_relaunch(
    exe: &Path,
    args: &[String],
    working_dir: &Path,
    environment: &[(String, String)],
    active_session: bool,
) -> Result<ChildHandle> {
    spawn_relaunch_with_audit(
        exe,
        args,
        working_dir,
        environment,
        active_session,
        #[cfg(windows)]
        None,
        #[cfg(not(windows))]
        None,
    )
    .map(|spawned| {
        spawned
            .child
            .expect("ordinary relaunch always returns a child")
    })
}

pub fn spawn_relaunch_with_audit(
    exe: &Path,
    args: &[String],
    working_dir: &Path,
    environment: &[(String, String)],
    active_session: bool,
    #[cfg(windows)] user_token: Option<windows_sys::Win32::Foundation::HANDLE>,
    #[cfg(not(windows))] _user_token: Option<()>,
) -> Result<RelaunchSpawn> {
    #[cfg(windows)]
    {
        if let Some(token) = user_token {
            return windows_spawn_with_user_token(exe, args, working_dir, environment, token);
        }
        if active_session {
            return windows_spawn_in_active_session(exe, args, working_dir, environment);
        }
    }
    let _ = active_session;
    let mut command = Command::new(exe);
    command.args(args).current_dir(working_dir);
    for (key, value) in environment {
        command.env(key, value);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            "process",
            format!("failed to start {}: {error}", exe.display()),
        )
    })?;
    Ok(RelaunchSpawn {
        child: Some(ChildHandle {
            inner: ChildInner::Std(child),
        }),
        api: String::new(),
        privilege_audit: String::new(),
    })
}

#[cfg(windows)]
struct WindowsChild {
    process: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
}

#[cfg(windows)]
impl Drop for WindowsChild {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.process) };
    }
}

#[cfg(windows)]
impl WindowsChild {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        use std::os::windows::process::ExitStatusExt;
        use windows_sys::Win32::Foundation::STILL_ACTIVE;
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if code == STILL_ACTIVE as u32 {
            Ok(None)
        } else {
            Ok(Some(std::process::ExitStatus::from_raw(code)))
        }
    }
}

/// Starts a GUI application in the active console user's session. A helper
/// hosted as a Windows service runs in Session 0, where a relaunched GUI is
/// invisible and its health handshake fails. `CreateProcessAsUserW` is used
/// instead of `CreateProcessWithTokenW`: the latter produced
/// `STATUS_DLL_INIT_FAILED` for processes started across sessions. Both paths
/// require the caller (LocalSystem) to hold SE_TCB / SE_ASSIGNPRIMARYTOKEN.
#[cfg(windows)]
fn windows_spawn_in_active_session(
    exe: &Path,
    args: &[String],
    working_dir: &Path,
    environment: &[(String, String)],
) -> Result<RelaunchSpawn> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSGetActiveConsoleSessionId, WTSQueryUserToken,
    };

    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "process",
            "no active console session to relaunch the application into",
        ));
    }
    let mut user_token: HANDLE = std::ptr::null_mut();
    if unsafe { WTSQueryUserToken(session, &mut user_token) } == 0 {
        let code = unsafe { GetLastError() };
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "process",
            format!(
                "WTSQueryUserToken failed for session {session} (win32 error {code}); \
                 relaunching into the active session requires the helper to run as LocalSystem"
            ),
        ));
    }
    let result = windows_spawn_with_user_token(exe, args, working_dir, environment, user_token);
    unsafe { CloseHandle(user_token) };
    result
}

#[cfg(windows)]
fn windows_spawn_with_user_token(
    exe: &Path,
    args: &[String],
    working_dir: &Path,
    environment: &[(String, String)],
    user_token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<RelaunchSpawn> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CreateProcessWithTokenW, CREATE_UNICODE_ENVIRONMENT,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    if user_token.is_null() || user_token == -1isize as HANDLE {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "spawn",
            "authorized client token is invalid",
        ));
    }
    let mut privileges = crate::windows_relaunch::EnabledPrivileges::acquire_for_relaunch()?;
    let api = privileges.capability().api;
    let audit = format!("relaunch privilege acquire: {}", privileges.audit_text());
    let launch_context = format!("{}；{audit}", api.audit_name());
    if api == crate::windows_relaunch::RelaunchApi::Unsupported {
        let message = privileges.unavailable_message();
        return Err(Error::new(ErrorCode::PermissionDenied, "spawn", message));
    }

    let child_sddl = child_process_sddl(user_token)?;
    let sddl: Vec<u16> = child_sddl
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut child_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut child_sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(win32_error(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ));
    }
    struct ChildSd(PSECURITY_DESCRIPTOR);
    impl Drop for ChildSd {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as windows_sys::Win32::Foundation::HLOCAL) };
            }
        }
    }
    struct DuplicateToken(HANDLE);
    impl Drop for DuplicateToken {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    let child_sd = ChildSd(child_sd);
    let mut launch_token = user_token;
    let mut duplicate = DuplicateToken(std::ptr::null_mut());
    if api == crate::windows_relaunch::RelaunchApi::WithToken {
        duplicate.0 =
            crate::windows_relaunch::duplicate_token_with_default_dacl(user_token, child_sd.0)
                .map_err(|error| with_context(error, &launch_context))?;
        launch_token = duplicate.0;
    }

    let env_block = environment_block(launch_token, environment, true)
        .map_err(|error| with_context(error, &launch_context))?;
    let app = wide(&exe.to_string_lossy());
    let mut command_line: Vec<u16> = command_line(exe, args)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let cwd = wide(&working_dir.to_string_lossy());
    let desktop = wide(r"winsta0\default");
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    startup.lpDesktop = desktop.as_ptr() as *mut u16;
    let mut process_attributes: SECURITY_ATTRIBUTES = unsafe { std::mem::zeroed() };
    process_attributes.nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
    process_attributes.lpSecurityDescriptor = child_sd.0;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = CREATE_UNICODE_ENVIRONMENT;

    let created = if api == crate::windows_relaunch::RelaunchApi::AsUser {
        unsafe {
            CreateProcessAsUserW(
                launch_token,
                app.as_ptr(),
                command_line.as_mut_ptr(),
                &process_attributes,
                std::ptr::null(),
                0,
                flags,
                env_block.as_ptr() as *const c_void,
                cwd.as_ptr(),
                &startup,
                &mut info,
            )
        }
    } else {
        unsafe {
            CreateProcessWithTokenW(
                launch_token,
                0,
                app.as_ptr(),
                command_line.as_mut_ptr(),
                flags,
                env_block.as_ptr() as *const c_void,
                cwd.as_ptr(),
                &startup,
                &mut info,
            )
        }
    };
    let error = if created == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    let restored = privileges.restore();
    if created != 0 && restored.is_err() {
        unsafe {
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
        }
        return Err(with_context(
            Error::new(
                ErrorCode::PermissionDenied,
                "spawn",
                "重启已完成但提权令牌的特权未能还原",
            )
            .with_sys_error(1300),
            &launch_context,
        ));
    }
    if let Err(error) = restored {
        return Err(with_context(error, &launch_context));
    }
    if created == 0 {
        return Err(with_context(
            Error::new(
                ErrorCode::Internal,
                "spawn",
                format!(
                    "{} failed (GetLastError={error})",
                    if api == crate::windows_relaunch::RelaunchApi::AsUser {
                        "CreateProcessAsUserW"
                    } else {
                        "CreateProcessWithTokenW"
                    }
                ),
            )
            .with_sys_error(error as i32),
            &launch_context,
        ));
    }
    unsafe { CloseHandle(info.hThread) };
    Ok(RelaunchSpawn {
        child: Some(ChildHandle {
            inner: ChildInner::Windows(WindowsChild {
                process: info.hProcess,
                pid: info.dwProcessId,
            }),
        }),
        api: api.audit_name().to_string(),
        privilege_audit: audit,
    })
}

#[cfg(windows)]
fn with_context(mut error: Error, context: &str) -> Error {
    error.message.push_str(&format!("（{context}）"));
    error
}

#[cfg(windows)]
fn token_user_sid(token: windows_sys::Win32::Foundation::HANDLE) -> Result<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    let mut buffer = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(win32_error("GetTokenInformation(TokenUser)"));
    }
    let user = buffer.as_ptr() as *const TOKEN_USER;
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW((*user).User.Sid, &mut text) } == 0 {
        return Err(win32_error("ConvertSidToStringSidW"));
    }
    let mut len = 0usize;
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    let result = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe { LocalFree(text as windows_sys::Win32::Foundation::HLOCAL) };
    Ok(result)
}

#[cfg(windows)]
fn child_process_sddl(user_token: windows_sys::Win32::Foundation::HANDLE) -> Result<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut self_token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut self_token) } == 0 {
        return Err(win32_error("OpenProcessToken(self)"));
    }
    let self_sid = token_user_sid(self_token);
    unsafe { CloseHandle(self_token) };
    let self_sid = self_sid?;
    let user_sid = token_user_sid(user_token)?;
    Ok(format!(
        "D:(A;;GA;;;SY)(A;;GA;;;{user_sid})(A;;0x101001;;;{self_sid})"
    ))
}

/// Builds the child environment from the interactive user's profile and adds
/// the health handshake variables. Passing NULL would inherit the service's
/// Session 0 environment, which loses `%TEMP%` and the user profile.
#[cfg(windows)]
fn environment_block(
    token: windows_sys::Win32::Foundation::HANDLE,
    extra: &[(String, String)],
    required: bool,
) -> Result<Vec<u16>> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };

    let mut raw: *mut c_void = std::ptr::null_mut();
    let mut entries: Vec<String> = Vec::new();
    let impersonating = unsafe { ImpersonateLoggedOnUser(token) } != 0;
    let loaded = unsafe { CreateEnvironmentBlock(&mut raw, token, 0) };
    let load_error = if loaded == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    if impersonating {
        unsafe { RevertToSelf() };
    }
    if loaded != 0 {
        unsafe {
            let mut current = raw as *const u16;
            while *current != 0 {
                let mut len = 0usize;
                while *current.add(len) != 0 {
                    len += 1;
                }
                entries.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                    current, len,
                )));
                current = current.add(len + 1);
            }
            DestroyEnvironmentBlock(raw);
        }
    } else if required {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "spawn",
            format!("CreateEnvironmentBlock failed for desktop user (win32 error {load_error})"),
        )
        .with_sys_error(load_error as i32));
    }
    merge_environment_entries(&mut entries, extra)?;
    entries.sort_by(|left, right| left_environment_name(left, right));
    Ok(encode_environment(&entries))
}

#[cfg(windows)]
fn merge_environment_entries(entries: &mut Vec<String>, extra: &[(String, String)]) -> Result<()> {
    for (name, value) in extra {
        if name.is_empty() || name.contains('=') || name.contains('\0') || value.contains('\0') {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "spawn",
                "invalid process environment variable name or value",
            ));
        }
        entries.retain(|entry| {
            environment_name(entry).is_none_or(|entry_name| !entry_name.eq_ignore_ascii_case(name))
        });
        entries.push(format!("{name}={value}"));
    }
    Ok(())
}

#[cfg(windows)]
fn environment_name(entry: &str) -> Option<&str> {
    if entry.is_empty() {
        return None;
    }
    let separator = entry
        .find('=')
        .filter(|position| *position != 0 || entry.starts_with('='))?;
    Some(&entry[..separator])
}

#[cfg(windows)]
fn left_environment_name(left: &str, right: &str) -> std::cmp::Ordering {
    use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_LESS_THAN};
    let left = wide(environment_name(left).unwrap_or(left));
    let right = wide(environment_name(right).unwrap_or(right));
    // CompareStringOrdinal(..., TRUE): case-insensitive ordinal ordering.
    let ordering = unsafe {
        CompareStringOrdinal(
            left.as_ptr(),
            (left.len() - 1) as i32,
            right.as_ptr(),
            (right.len() - 1) as i32,
            1,
        )
    };
    if ordering == CSTR_LESS_THAN {
        std::cmp::Ordering::Less
    } else if ordering == 2 {
        std::cmp::Ordering::Greater
    } else {
        std::cmp::Ordering::Equal
    }
}

#[cfg(windows)]
fn encode_environment(entries: &[String]) -> Vec<u16> {
    let mut block = Vec::new();
    for entry in entries {
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(windows)]
fn command_line(exe: &Path, args: &[String]) -> String {
    let mut line = quote_argument(&exe.to_string_lossy());
    for arg in args {
        line.push(' ');
        line.push_str(&quote_argument(arg));
    }
    line
}

/// Quotes one argv element for the Windows command-line parser. Bare
/// executables and flags stay readable; arguments with spaces, tabs or quotes
/// follow the backslash/quote rules used by `CommandLineToArgvW`.
#[cfg(windows)]
fn quote_argument(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for character in arg.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                quoted.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.extend(std::iter::repeat_n('\\', backslashes));
                quoted.push(character);
                backslashes = 0;
            }
        }
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn win32_error(context: &str) -> Error {
    let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    Error::new(
        ErrorCode::Internal,
        "process",
        format!("{context} failed (win32 error {code})"),
    )
}

#[cfg(unix)]
pub fn is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if result == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}
#[cfg(windows)]
pub fn is_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code) != 0;
        CloseHandle(handle);
        ok && code == STILL_ACTIVE as u32
    }
}

/// Best-effort process start identity used to detect PID reuse. Linux reads
/// `/proc/<pid>/stat`, macOS uses `ps -o lstart`, Windows uses the process
/// creation time from `GetProcessTimes`.
/// C++ `process_matches`: an absent pid/start id can never prove that the
/// recorded process is still the same instance.
pub fn matches_start_id(pid: u32, expected_start_id: &str) -> bool {
    if pid == 0 || expected_start_id.is_empty() {
        return false;
    }
    let actual = start_id(pid);
    !actual.is_empty() && actual == expected_start_id
}

pub fn start_id(pid: u32) -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(rest) = stat.rsplit_once(')').map(|(_, rest)| rest) {
                let fields: Vec<&str> = rest.split_whitespace().collect();
                if let Some(value) = fields.get(19) {
                    return (*value).to_string();
                }
            }
        }
        String::new()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let output = Command::new("ps")
            .args(["-o", "lstart=", "-p", &pid.to_string()])
            .stdin(Stdio::null())
            .output();
        match output {
            Ok(output) if output.status.success() => {
                String::from_utf8_lossy(&output.stdout).trim().to_string()
            }
            _ => String::new(),
        }
    }
    #[cfg(windows)]
    {
        windows_start_id(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        String::new()
    }
}

#[cfg(windows)]
fn windows_start_id(pid: u32) -> String {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return String::new();
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return String::new();
        }
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut kernel = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut user = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        CloseHandle(handle);
        if ok == 0 {
            return String::new();
        }
        let value = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
        value.to_string()
    }
}

pub fn wait_for_exit(pid: u32, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_alive(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !is_alive(pid) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::Timeout,
        "process",
        format!("process {pid} is still alive after {timeout:?}"),
    )
    .retryable())
}

/// Forcibly terminates a process. Tests use this to exercise a real
/// TerminateProcess/SIGKILL crash instead of the in-process abort failpoint.
pub fn terminate(pid: u32) -> Result<()> {
    if pid == 0 {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let result = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error.into());
            }
        }
        wait_for_exit(pid, Duration::from_secs(5))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            if !is_alive(pid) {
                return Ok(());
            }
            let code = unsafe { GetLastError() };
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "process",
                format!("cannot open process {pid} for termination (win32 error {code})"),
            ));
        }
        let terminated = unsafe { TerminateProcess(handle, 1) };
        unsafe { CloseHandle(handle) };
        if terminated == 0 {
            let code = unsafe { GetLastError() };
            return Err(Error::new(
                ErrorCode::Internal,
                "process",
                format!("TerminateProcess failed for {pid} (win32 error {code})"),
            ));
        }
        wait_for_exit(pid, Duration::from_secs(5))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn child_handle_reports_a_finished_process() {
        let mut child = spawn_relaunch(
            Path::new("/bin/sh"),
            &["-c".to_string(), "exit 3".to_string()],
            Path::new("/"),
            &[],
            false,
        )
        .unwrap();
        assert!(child.id() > 0);
        for _ in 0..250 {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(3));
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("spawned process did not exit");
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn environment_overrides_replace_case_insensitively_and_sort() {
        let mut entries = vec![
            "Path=C:\\old".into(),
            "TEMP=C:\\temp".into(),
            "=C:=C:\\work".into(),
        ];
        merge_environment_entries(
            &mut entries,
            &[
                ("path".into(), "C:\\new".into()),
                ("RELAYUP_HEALTH".into(), "ready".into()),
            ],
        )
        .unwrap();
        entries.sort_by(|left, right| left_environment_name(left, right));
        let joined = entries.join("\n");
        assert!(!joined.contains("C:\\old"));
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.starts_with("Path=") || entry.starts_with("path="))
                .count(),
            1
        );
        assert_eq!(entries[0], "=C:=C:\\work");
        assert!(entries.windows(2).all(|pair| {
            left_environment_name(&pair[0], &pair[1]) != std::cmp::Ordering::Greater
        }));
    }

    #[test]
    fn invalid_environment_names_are_rejected() {
        let mut entries = Vec::new();
        assert!(merge_environment_entries(&mut entries, &[("=bad".into(), "x".into())]).is_err());
        assert!(merge_environment_entries(&mut entries, &[("A=B".into(), "x".into())]).is_err());
        assert!(merge_environment_entries(&mut entries, &[("A".into(), "x\0y".into())]).is_err());
    }

    #[test]
    fn start_id_is_stable_for_a_live_process() {
        let mut child = Command::new("cmd")
            .args(["/C", "ping", "-n", "3", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let first = start_id(child.id());
        assert!(!first.is_empty(), "Windows start_id must not be empty");
        assert_eq!(first, start_id(child.id()));
        let _ = child.kill();
        let _ = child.wait();
    }
}
