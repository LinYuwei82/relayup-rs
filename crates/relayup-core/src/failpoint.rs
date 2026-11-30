/// Abrupt-process test hook. `RELAYUP_FAILPOINT=name1,name2` aborts the current
/// process at a named transaction boundary, simulating a crash between two
/// rename steps.
pub fn hit(name: &str) {
    let Ok(value) = std::env::var("RELAYUP_FAILPOINT") else {
        return;
    };
    if value
        .split(',')
        .map(str::trim)
        .any(|candidate| !candidate.is_empty() && candidate == name)
    {
        std::process::abort();
    }
}

/// Pauses at a named boundary so a test can terminate the process externally.
/// `RELAYUP_HOLD_FAILPOINT=name`; optional `RELAYUP_HOLD_MARKER=<path>` and
/// `RELAYUP_HOLD_MS` (default 60s). Unlike [`hit`], the process keeps running
/// until killed, which exercises a real TerminateProcess/SIGKILL crash.
pub fn hold(name: &str) {
    let Ok(value) = std::env::var("RELAYUP_HOLD_FAILPOINT") else {
        return;
    };
    if !value
        .split(',')
        .map(str::trim)
        .any(|candidate| !candidate.is_empty() && candidate == name)
    {
        return;
    }
    if let Ok(path) = std::env::var("RELAYUP_HOLD_MARKER") {
        let _ = std::fs::write(path, name);
    }
    let millis = std::env::var("RELAYUP_HOLD_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(60_000);
    std::thread::sleep(std::time::Duration::from_millis(millis));
}
