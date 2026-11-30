//! Minimal tree-level delta experiment.
//!
//! Run with:
//! `cargo run -p relayup-core --release --example tree_delta_lab`
//!
//! The harness is deliberately outside the update pipeline: it measures the
//! package format, tree identity check, apply/verify, chain-gap fallback and
//! pre-swap rollback. It does not claim a production integration.

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use relayup_core::fsutil::{copy_tree_limited, remove_any};
use relayup_core::hash::sha256_tree;
use relayup_core::tree_delta;
use std::fs::{self, File};
use std::path::Path;
use std::time::Instant;

const UNCHANGED_FILES: usize = 280;
const MODIFIED_FILES: usize = 20;
const DELETED_FILES: usize = 20;
const ADDED_FILES: usize = 20;
const FILE_BYTES: usize = 48 * 1024;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let work = tempfile::tempdir()?;
    let root = work.path();
    let base = root.join("base");
    let target = root.join("target");
    make_tree(&base, &target)?;

    let base_hash_ms = timed(|| sha256_tree(&base).map(|_| ()))?;
    let base_hash = sha256_tree(&base)?;
    let target_hash = sha256_tree(&target)?;
    let base_bytes = tree_bytes(&base)?;

    let full_archive = root.join("full.tar.gz");
    let full_ms = timed(|| tar_gz(&target, &full_archive))?;
    let full_archive_bytes = fs::metadata(&full_archive)?.len();

    let package = root.join("delta");
    let build_ms = timed(|| tree_delta::build(&base, &target, &package))?;
    let delta_archive = root.join("delta.tar.gz");
    tar_gz(&package, &delta_archive)?;
    let delta_archive_bytes = fs::metadata(&delta_archive)?.len();

    let out = root.join("out");
    let delta_ms = timed(|| tree_delta::apply(&base, &package, &out))?;
    let delta_applied_hash = sha256_tree(&out)?;
    assert_eq!(delta_applied_hash, target_hash);
    remove_any(&out)?;

    let full_out = root.join("full-out");
    let full_apply_ms = timed(|| {
        unpack_tar_gz(&full_archive, &full_out)?;
        let hash = sha256_tree(&full_out)?;
        assert_eq!(hash, target_hash);
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    remove_any(&full_out)?;

    // Chain gap: current tree does not match the delta base. Fall back to full.
    let missing = root.join("missing-version");
    copy_tree_limited(&base, &missing, 1 << 30, 100_000)?;
    fs::write(
        missing.join("files/f000.bin"),
        b"different intermediate build",
    )?;
    let gap_out = root.join("gap-out");
    let gap = tree_delta::apply(&missing, &package, &gap_out);
    let gap_code = gap.as_ref().unwrap_err().code.as_str().to_string();
    let gap_message = gap.as_ref().unwrap_err().message.clone();
    assert!(!gap_out.exists());
    let fallback_out = root.join("fallback-out");
    let fallback_ms = timed(|| {
        unpack_tar_gz(&full_archive, &fallback_out)?;
        let hash = sha256_tree(&fallback_out)?;
        assert_eq!(hash, target_hash);
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    remove_any(&fallback_out)?;

    // Corrupt a blob: apply must fail closed, remove the partial output and
    // leave the current tree untouched.
    let corrupt = root.join("delta-corrupt");
    copy_tree_limited(&package, &corrupt, 1 << 30, 100_000)?;
    let blob = fs::read_dir(corrupt.join("blobs"))?
        .map(|entry| entry.unwrap().path())
        .find(|path| fs::metadata(path).unwrap().len() > 8)
        .expect("non-empty blob");
    let mut bytes = fs::read(&blob)?;
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&blob, bytes)?;
    let corrupt_out = root.join("corrupt-out");
    let corrupt_error = tree_delta::apply(&base, &corrupt, &corrupt_out).unwrap_err();
    assert!(!corrupt_out.exists());
    let base_after = sha256_tree(&base)?;

    // Pre-swap rollback: staging succeeds, simulated health failure discards it.
    let staged = root.join("staged");
    tree_delta::apply(&base, &package, &staged)?;
    let staged_hash = sha256_tree(&staged)?;
    remove_any(&staged)?;
    let base_after_rollback = sha256_tree(&base)?;

    println!("base_hash_ms={base_hash_ms}");
    println!("base_tree_bytes={base_bytes}");
    println!("target_tree_bytes={}", tree_bytes(&target)?);
    println!("full_archive_bytes={full_archive_bytes}");
    println!("delta_archive_bytes={delta_archive_bytes}");
    println!(
        "archive_ratio={:.4}",
        delta_archive_bytes as f64 / full_archive_bytes as f64
    );
    println!("full_build_ms={full_ms}");
    println!("delta_build_ms={build_ms}");
    println!("full_apply_ms={full_apply_ms}");
    println!("delta_apply_ms={delta_ms}");
    println!("fallback_full_apply_ms={fallback_ms}");
    println!("base_hash={base_hash}");
    println!("target_hash={target_hash}");
    println!("delta_applied_hash={delta_applied_hash}");
    println!("chain_gap_code={gap_code}");
    println!("chain_gap_message={gap_message}");
    println!("fallback_ok=true");
    println!("corrupt_code={}", corrupt_error.code.as_str());
    println!(
        "corrupt_leaves_current_unchanged={}",
        base_after == base_hash
    );
    println!("staged_hash={staged_hash}");
    println!(
        "rollback_leaves_current_unchanged={}",
        base_after_rollback == base_hash
    );
    Ok(())
}

fn make_tree(base: &Path, target: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(base.join("files"))?;
    for index in 0..UNCHANGED_FILES + MODIFIED_FILES + DELETED_FILES {
        let bytes = pattern(index as u64 + 1, FILE_BYTES);
        fs::write(base.join(format!("files/f{index:03}.bin")), bytes)?;
    }
    fs::write(base.join("large.bin"), pattern(999, 4 * 1024 * 1024))?;
    copy_tree_limited(base, target, 1 << 30, 100_000)?;

    for index in UNCHANGED_FILES..UNCHANGED_FILES + MODIFIED_FILES {
        let path = target.join(format!("files/f{index:03}.bin"));
        let mut bytes = fs::read(&path)?;
        bytes[1024..3072].fill(0x5a);
        fs::write(path, bytes)?;
    }
    for index in 0..DELETED_FILES {
        fs::remove_file(target.join(format!(
            "files/f{:03}.bin",
            UNCHANGED_FILES + MODIFIED_FILES + index
        )))?;
    }
    for index in 0..ADDED_FILES {
        let path = target.join(format!("added/new{index:03}.bin"));
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, pattern(10_000 + index as u64, FILE_BYTES))?;
    }

    let mut large = fs::read(target.join("large.bin"))?;
    large[1_000_000..1_002_000].fill(0x33);
    fs::write(target.join("large.bin"), large)?;

    fs::create_dir_all(target.join("empty-dir"))?;
    let script = target.join("run.sh");
    fs::write(&script, b"#!/bin/sh\necho relayup\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn tree_bytes(root: &Path) -> Result<u64, Box<dyn std::error::Error>> {
    fn walk(dir: &Path, total: &mut u64) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                walk(&entry.path(), total)?;
            } else {
                *total += meta.len();
            }
        }
        Ok(())
    }
    let mut total = 0;
    walk(root, &mut total)?;
    Ok(total)
}

fn tar_gz(src: &Path, dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let encoder = GzEncoder::new(File::create(dest)?, Compression::default());
    let mut builder = tar::Builder::new(encoder);
    builder.append_dir_all(".", src)?;
    builder.into_inner()?.finish()?;
    Ok(())
}

fn unpack_tar_gz(archive: &Path, dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(dest)?;
    let decoder = GzDecoder::new(File::open(archive)?);
    let mut archive = tar::Archive::new(decoder);
    archive.unpack(dest)?;
    Ok(())
}

fn timed<T, E>(operation: impl FnOnce() -> Result<T, E>) -> Result<u128, E> {
    let started = Instant::now();
    operation()?;
    Ok(started.elapsed().as_millis())
}
