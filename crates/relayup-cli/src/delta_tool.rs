use std::path::Path;

use relayup_core::error::Result;

pub const DEFAULT_MAX_OUTPUT: u64 = 8 * 1024 * 1024 * 1024;

pub fn make(old: &Path, new: &Path, output: &Path, memory_budget: u64) -> Result<()> {
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let stats = relayup_core::delta::create_file_with_budget(old, new, output, memory_budget)?;
    println!(
        "{}",
        serde_json::json!({
            "format": "RLDP2",
            "base_sha256": relayup_core::hash::sha256_file(old)?,
            "result_sha256": relayup_core::hash::sha256_file(new)?,
            "patch_sha256": relayup_core::hash::sha256_file(output)?,
            "patch_size": stats.patch_bytes,
            "result_size": std::fs::metadata(new)?.len(),
            "op_count": stats.op_count,
            "copied_bytes": stats.copied_bytes,
            "literal_bytes": stats.literal_bytes,
            "memory_budget": stats.memory_budget,
            "memory_bytes": stats.memory_bytes,
            "index_slots": stats.index_slots,
        })
    );
    Ok(())
}

pub fn apply(base: &Path, patch: &Path, output: &Path, max_output: u64) -> Result<()> {
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    relayup_core::delta::apply_file(base, patch, output, max_output)?;
    println!(
        "{}",
        serde_json::json!({
            "output": output,
            "size": std::fs::metadata(output)?.len(),
            "result_sha256": relayup_core::hash::sha256_file(output)?,
        })
    );
    Ok(())
}
