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
