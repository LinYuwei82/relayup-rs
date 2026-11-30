use clap::{Parser, Subcommand};
use relayup_core::error::{Error, ErrorCode, Result};
use std::path::{Path, PathBuf};

const DEFAULT_SERVICE_NAME: &str = "relayup-helper";
#[allow(dead_code)]
const DEFAULT_DISPLAY_NAME: &str = "relayup-rs privileged helper";

#[derive(Parser)]
#[command(
    name = "relayup-service",
    version,
    about = "Host relayup-helper as a Windows service"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register the helper as an auto-start Windows service (requires Administrator).
    Install {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
        #[arg(long)]
        display_name: Option<String>,
        /// Start the service after installing it.
        #[arg(long)]
        start: bool,
    },
    /// Stop and delete the service.
    Uninstall {
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Service entry point invoked by the Service Control Manager.
    Run {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
        /// Append service lifecycle lines to this file.
        #[arg(long)]
        log: Option<PathBuf>,
    },
    Start {
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    Stop {
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Print the current service state and PID.
    Status {
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
}

fn main() {
    if let Err(error) = run() {
        let text = serde_json::to_string(&error).unwrap_or_else(|_| error.to_string());
        eprintln!("{text}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(windows)]
    {
        imp::run(cli)
    }
    #[cfg(not(windows))]
    {
        let _ = cli;
        Err(Error::new(
            ErrorCode::Unsupported,
            "service",
            "relayup-service is only implemented on Windows",
        ))
    }
}

#[allow(dead_code)]
fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 256 {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "service",
            "service name must be 1-256 characters",
        ));
    }
    if name.contains(['/', '\\']) || name.contains('\0') {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "service",
            format!("service name must not contain path separators: {name}"),
        ));
    }
    Ok(())
}

#[allow(dead_code)]
fn quote_path(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

/// The SCM stores one command line as the service image. Arguments are quoted
/// so paths with spaces (for example under `Program Files`) survive the SCM's
/// command-line parsing.
#[allow(dead_code)]
fn build_image_path(exe: &Path, config: &Path, name: &str, log: Option<&Path>) -> String {
    let mut line = format!(
        "{} run --config {} --name {}",
        quote_path(exe),
        quote_path(config),
        quote_path(Path::new(name))
    );
    if let Some(log) = log {
        line.push_str(" --log ");
        line.push_str(&quote_path(log));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_rejects_path_separators() {
        assert!(validate_service_name("relayup-helper").is_ok());
        assert!(validate_service_name("").is_err());
        assert!(validate_service_name("bad/name").is_err());
        assert!(validate_service_name("bad\\name").is_err());
    }

    #[test]
    fn image_path_quotes_every_argument() {
        let image = build_image_path(
            Path::new(r"C:\Program Files\relayup\relayup-service.exe"),
            Path::new(r"C:\ProgramData\relayup\helper.json"),
            "relayup-helper",
            Some(Path::new(r"C:\ProgramData\relayup\relayup-service.log")),
        );
        assert_eq!(
            image,
            r#""C:\Program Files\relayup\relayup-service.exe" run --config "C:\ProgramData\relayup\helper.json" --name "relayup-helper" --log "C:\ProgramData\relayup\relayup-service.log""#
        );
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use relayup_core::helper::{self, HelperConfig};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SERVICE_EXISTS, ERROR_SERVICE_NOT_ACTIVE, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, DELETE, OPEN_EXISTING};
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW,
        SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW, SC_ACTION, SC_ACTION_RESTART,
        SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
        SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
        SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS,
        SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, SetEvent, WaitForSingleObject, INFINITE,
    };

    static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static STOP_EVENT: AtomicIsize = AtomicIsize::new(0);
    static RUN_ARGS: OnceLock<RunArgs> = OnceLock::new();

    /// `SERVICE_STOP` is the SCM access right; windows-sys 0.59 exports the
    /// control code but not this bit.
    const SERVICE_STOP_ACCESS: u32 = 0x0020;

    #[derive(Clone)]
    struct RunArgs {
        config: PathBuf,
        name: String,
        log: Option<PathBuf>,
    }

    pub fn run(cli: Cli) -> Result<()> {
        match cli.command {
            Command::Install {
                config,
                name,
                display_name,
                start,
            } => install(&config, &name, display_name.as_deref(), start),
            Command::Uninstall { name } => uninstall(&name),
            Command::Run { config, name, log } => {
                validate_service_name(&name)?;
                let config = std::fs::canonicalize(&config).map_err(|error| {
                    Error::new(
                        ErrorCode::NotFound,
                        "service",
                        format!("cannot resolve config {}: {error}", config.display()),
                    )
                })?;
                let _ = RUN_ARGS.set(RunArgs {
                    config,
                    name: name.clone(),
                    log,
                });
                dispatch(&name)
            }
            Command::Start { name } => start(&name),
            Command::Stop { name } => stop(&name),
            Command::Status { name } => status(&name),
        }
    }

    struct ScHandle(*mut c_void);

    impl ScHandle {
        fn new(handle: *mut c_void, context: &str) -> Result<Self> {
            if handle.is_null() {
                Err(win32_error(context, unsafe { GetLastError() }))
            } else {
                Ok(Self(handle))
            }
        }
    }

    impl Drop for ScHandle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    fn open_scm(access: u32) -> Result<ScHandle> {
        ScHandle::new(
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) },
            "OpenSCManagerW",
        )
    }

    fn open_service(scm: &ScHandle, name: &str, access: u32) -> Result<ScHandle> {
        let name = wide(name);
        ScHandle::new(
            unsafe { OpenServiceW(scm.0, name.as_ptr(), access) },
            "OpenServiceW",
        )
    }

    fn install(
        config: &Path,
        name: &str,
        display_name: Option<&str>,
        start_after: bool,
    ) -> Result<()> {
        validate_service_name(name)?;
        if !helper::is_elevated() {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "service",
                "installing a Windows service requires an elevated Administrator token",
            ));
        }
        let config = std::fs::canonicalize(config).map_err(|error| {
            Error::new(
                ErrorCode::NotFound,
                "service",
                format!("cannot resolve config {}: {error}", config.display()),
            )
        })?;
        // Validate the config now, and make sure the LocalSystem service will
        // pass the owner check at startup.
        HelperConfig::load(&config)?;
        if !helper::config_owner_trusted_for_system(&config)? {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "service",
                format!(
                    "helper config {} must be owned by SYSTEM or Administrators before a \
                     LocalSystem service can trust it; run: icacls \"{}\" /setowner \"BUILTIN\\Administrators\"",
                    config.display(),
                    config.display()
                ),
            ));
        }
        let exe = std::env::current_exe().map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                "service",
                format!("cannot locate relayup-service.exe: {error}"),
            )
        })?;
        let log = config.with_file_name("relayup-service.log");
        let image = build_image_path(&exe, &config, name, Some(&log));
        let display = display_name.unwrap_or(DEFAULT_DISPLAY_NAME);

        let scm = open_scm(SC_MANAGER_CREATE_SERVICE)?;
        let name_w = wide(name);
        let display_w = wide(display);
        let image_w = wide(&image);
        let account_w = wide("LocalSystem");
        let service = unsafe {
            CreateServiceW(
                scm.0,
                name_w.as_ptr(),
                display_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                image_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                account_w.as_ptr(),
                std::ptr::null(),
            )
        };
        if service.is_null() {
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_EXISTS {
                return Err(Error::new(
                    ErrorCode::AlreadyRunning,
                    "service",
                    format!("service {name} already exists; uninstall it first"),
                ));
            }
            return Err(win32_error("CreateServiceW", code));
        }
        let service = ScHandle(service);

        let description = wide(&format!(
            "relayup-rs privileged helper for {}",
            config.display()
        ));
        let description = SERVICE_DESCRIPTIONW {
            lpDescription: description.as_ptr() as *mut u16,
        };
        change_config(
            &service,
            SERVICE_CONFIG_DESCRIPTION,
            &description as *const _ as *const c_void,
        )?;

        // Restart 5s / 10s / 30s after failures, including non-crash exits so
        // a helper that gives up cannot silently stay stopped.
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 10_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
        ];
        let failure_actions = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        change_config(
            &service,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &failure_actions as *const _ as *const c_void,
        )?;
        let failure_flag = SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: 1,
        };
        change_config(
            &service,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            &failure_flag as *const _ as *const c_void,
        )?;

        println!(
            "{}",
            serde_json::json!({
                "installed": true,
                "name": name,
                "display_name": display,
                "start_type": "auto",
                "account": "LocalSystem",
                "image_path": image,
                "config": config,
                "log": log,
            })
        );
        if start_after {
            start(name)?;
        }
        Ok(())
    }

    fn change_config(service: &ScHandle, level: u32, info: *const c_void) -> Result<()> {
        if unsafe { ChangeServiceConfig2W(service.0, level, info) } == 0 {
            let code = unsafe { GetLastError() };
            return Err(win32_error("ChangeServiceConfig2W", code));
        }
        Ok(())
    }

    fn uninstall(name: &str) -> Result<()> {
        validate_service_name(name)?;
        if !helper::is_elevated() {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                "service",
                "uninstalling a Windows service requires an elevated Administrator token",
            ));
        }
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let service = open_service(
            &scm,
            name,
            DELETE | SERVICE_QUERY_STATUS | SERVICE_STOP_ACCESS,
        )?;
        stop_handle(&service, name)?;
        if unsafe { DeleteService(service.0) } == 0 {
            let code = unsafe { GetLastError() };
            return Err(win32_error("DeleteService", code));
        }
        println!(
            "{}",
            serde_json::json!({ "uninstalled": true, "name": name })
        );
        Ok(())
    }

    fn start(name: &str) -> Result<()> {
        validate_service_name(name)?;
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(win32_error("StartServiceW", code));
            }
        }
        let state = wait_for_state(&service, SERVICE_RUNNING, Duration::from_secs(30))?;
        if state.0 != SERVICE_RUNNING {
            return Err(Error::new(
                ErrorCode::Timeout,
                "service",
                format!(
                    "service {name} did not reach running (state={})",
                    state_name(state.0)
                ),
            ));
        }
        println!(
            "{}",
            serde_json::json!({ "name": name, "state": state_name(state.0), "pid": state.1 })
        );
        Ok(())
    }

    fn stop(name: &str) -> Result<()> {
        validate_service_name(name)?;
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, name, SERVICE_STOP_ACCESS | SERVICE_QUERY_STATUS)?;
        stop_handle(&service, name)?;
        println!(
            "{}",
            serde_json::json!({ "name": name, "state": "stopped" })
        );
        Ok(())
    }

    fn stop_handle(service: &ScHandle, name: &str) -> Result<()> {
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            let code = unsafe { GetLastError() };
            if code != ERROR_SERVICE_NOT_ACTIVE {
                return Err(win32_error("ControlService(STOP)", code));
            }
            return Ok(());
        }
        let state = wait_for_state(service, SERVICE_STOPPED, Duration::from_secs(60))?;
        if state.0 != SERVICE_STOPPED {
            return Err(Error::new(
                ErrorCode::Timeout,
                "service",
                format!("service {name} did not stop in time"),
            ));
        }
        Ok(())
    }

    fn status(name: &str) -> Result<()> {
        validate_service_name(name)?;
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let service = open_service(&scm, name, SERVICE_QUERY_STATUS)?;
        let (state, pid) = query_status(&service)?;
        println!(
            "{}",
            serde_json::json!({ "name": name, "state": state_name(state), "pid": pid })
        );
        Ok(())
    }

    fn query_status(service: &ScHandle) -> Result<(u32, u32)> {
        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32;
        let mut needed = 0u32;
        let ok = unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                &mut status as *mut _ as *mut u8,
                size,
                &mut needed,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(win32_error("QueryServiceStatusEx", code));
        }
        Ok((status.dwCurrentState, status.dwProcessId))
    }

    fn wait_for_state(service: &ScHandle, wanted: u32, timeout: Duration) -> Result<(u32, u32)> {
        let deadline = Instant::now() + timeout;
        loop {
            let (state, pid) = query_status(service)?;
            if state == wanted || Instant::now() >= deadline {
                return Ok((state, pid));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn state_name(state: u32) -> &'static str {
        match state {
            windows_sys::Win32::System::Services::SERVICE_STOPPED => "stopped",
            windows_sys::Win32::System::Services::SERVICE_START_PENDING => "start_pending",
            windows_sys::Win32::System::Services::SERVICE_STOP_PENDING => "stop_pending",
            windows_sys::Win32::System::Services::SERVICE_RUNNING => "running",
            windows_sys::Win32::System::Services::SERVICE_CONTINUE_PENDING => "continue_pending",
            windows_sys::Win32::System::Services::SERVICE_PAUSE_PENDING => "pause_pending",
            windows_sys::Win32::System::Services::SERVICE_PAUSED => "paused",
            _ => "unknown",
        }
    }

    fn dispatch(name: &str) -> Result<()> {
        let name_w = wide(name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_ptr() as *mut u16,
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            let code = unsafe { GetLastError() };
            return Err(Error::new(
                ErrorCode::InvalidState,
                "service",
                format!(
                    "StartServiceCtrlDispatcherW failed (win32 error {code}); \
                     run this subcommand through the Service Control Manager"
                ),
            ));
        }
        Ok(())
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let Some(args) = RUN_ARGS.get().cloned() else {
            return;
        };
        let name = wide(&args.name);
        let status =
            RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), std::ptr::null());
        if status.is_null() {
            return;
        }
        STATUS_HANDLE.store(status as isize, Ordering::SeqCst);
        let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        if event.is_null() {
            set_status(SERVICE_STOPPED, 0, 0);
            STATUS_HANDLE.store(0, Ordering::SeqCst);
            return;
        }
        STOP_EVENT.store(event as isize, Ordering::SeqCst);
        set_status(SERVICE_START_PENDING, 0, 30_000);

        let result = run_helper(&args);
        if let Err(error) = result {
            log_line(&args, &format!("service failed: {error}"));
        }
        set_status(SERVICE_STOPPED, 0, 0);
        unsafe { CloseHandle(event) };
        STOP_EVENT.store(0, Ordering::SeqCst);
        STATUS_HANDLE.store(0, Ordering::SeqCst);
    }

    unsafe extern "system" fn service_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            set_status(SERVICE_STOP_PENDING, 0, 60_000);
            let event = STOP_EVENT.load(Ordering::SeqCst) as HANDLE;
            if !event.is_null() {
                SetEvent(event);
            }
        }
        0
    }

    fn set_status(state: u32, accepted: u32, wait_hint: u32) {
        let handle = STATUS_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
        if handle.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe { SetServiceStatus(handle, &status) };
    }

    fn run_helper(args: &RunArgs) -> Result<()> {
        let mut config = HelperConfig::load(&args.config)?;
        // A service runs in Session 0; the GUI must be relaunched with the
        // active console user's token or health checks would fail invisibly.
        config.relaunch_in_active_session = true;
        let stop = Arc::new(AtomicBool::new(false));
        spawn_stop_bridge(stop.clone(), config.socket_path.clone());
        log_line(args, "helper starting");
        set_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        );
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            match helper::serve_with_shutdown(&config, stop.clone()) {
                Ok(()) => {
                    log_line(args, "helper stopped");
                    break;
                }
                Err(error) => {
                    log_line(args, &format!("helper exited with error: {error}"));
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    log_line(args, "restarting helper in 5s");
                    if sleep_unless_stopped(&stop, Duration::from_secs(5)) {
                        break;
                    }
                }
            }
        }
        log_line(args, "service stopped");
        Ok(())
    }

    fn spawn_stop_bridge(stop: Arc<AtomicBool>, pipe: PathBuf) {
        // Raw HANDLEs are not Send; the integer form is.
        let event = STOP_EVENT.load(Ordering::SeqCst) as HANDLE as isize;
        std::thread::spawn(move || {
            unsafe { WaitForSingleObject(event as HANDLE, INFINITE) };
            stop.store(true, Ordering::SeqCst);
            // ConnectNamedPipe is blocking; a throwaway client wakes the
            // accept loop so it can observe the stop flag and return.
            wake_pipe(&pipe, Duration::from_secs(60));
        });
    }

    fn wake_pipe(pipe: &Path, timeout: Duration) -> bool {
        let name = wide(&pipe.to_string_lossy());
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(handle) };
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn sleep_unless_stopped(stop: &AtomicBool, total: Duration) -> bool {
        let deadline = Instant::now() + total;
        while Instant::now() < deadline {
            if stop.load(Ordering::SeqCst) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        stop.load(Ordering::SeqCst)
    }

    fn log_line(args: &RunArgs, message: &str) {
        let Some(path) = &args.log else {
            return;
        };
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            use std::io::Write;
            let _ = writeln!(file, "[{seconds}] {message}");
        }
    }

    fn win32_error(context: &str, code: u32) -> Error {
        let error_code = if code == ERROR_ACCESS_DENIED {
            ErrorCode::PermissionDenied
        } else if code == ERROR_SERVICE_NOT_ACTIVE {
            ErrorCode::InvalidState
        } else {
            ErrorCode::Internal
        };
        Error::new(
            error_code,
            "service",
            format!("{context} failed (win32 error {code})"),
        )
        .with_sys_error(code as i32)
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }
}
