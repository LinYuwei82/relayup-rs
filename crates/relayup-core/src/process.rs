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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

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
