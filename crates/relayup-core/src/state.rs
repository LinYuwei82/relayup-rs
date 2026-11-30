use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{read_limited, write_atomic};
use crate::hash::sha256_bytes;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const STATE_FILE: &str = "update-state.json";
const MAX_STATE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateState {
    #[serde(default)]
    pub highest_build: u64,
    #[serde(default)]
    pub device_id: String,
}

pub fn state_path(work_root: &Path) -> PathBuf {
    work_root.join(STATE_FILE)
}

pub fn load_or_init(work_root: &Path, device_id: Option<String>) -> Result<UpdateState> {
    let path = state_path(work_root);
    let mut state: UpdateState = fs_read(&path)?.unwrap_or_default();
    if let Some(device_id) = device_id.filter(|value| !value.trim().is_empty()) {
        state.device_id = device_id;
    }
    if state.device_id.trim().is_empty() {
        state.device_id = random_id();
    }
    Ok(state)
}

pub fn save(work_root: &Path, state: &UpdateState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| Error::new(ErrorCode::InvalidState, "state", error.to_string()))?;
    write_atomic(&state_path(work_root), &bytes)
}

fn fs_read(path: &Path) -> Result<Option<UpdateState>> {
    match read_limited(path, MAX_STATE_BYTES) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| {
            Error::new(
                ErrorCode::InvalidState,
                "state",
                format!("update state is corrupt: {error}"),
            )
        }),
        Err(error) if error.code == ErrorCode::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn random_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Stable rollout bucketing shared with the C++ relayup mainline: hash
/// `device_id|version|build` with SHA-256, take the first 8 lowercase hex
/// characters, parse them as a `u32`, then take the value modulo 100.
///
/// The 8-hex prefix covers 2^32 values and `2^32 % 100 == 96`, so the bucket
/// bias is about 2.3e-8. A single byte is not equivalent: 256 is not divisible
/// by 100, and the old mapping overshot low rollout percentages by 17.19%.
pub fn rollout_hit(device_id: &str, version: &str, build: u64, rollout: u16) -> bool {
    if rollout >= 100 {
        return true;
    }
    if rollout == 0 {
        return false;
    }
    rollout_bucket(device_id, version, build) < rollout
}

fn rollout_bucket(device_id: &str, version: &str, build: u64) -> u16 {
    let digest = sha256_bytes(format!("{device_id}|{version}|{build}").as_bytes());
    let prefix = u32::from_str_radix(&digest[..8], 16).unwrap_or(0);
    (prefix % 100) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip_and_device_id() {
        let root = tempfile::tempdir().unwrap();
        let state = load_or_init(root.path(), None).unwrap();
        assert_eq!(state.device_id.len(), 32);
        save(root.path(), &state).unwrap();
        let loaded = load_or_init(root.path(), None).unwrap();
        assert_eq!(loaded.device_id, state.device_id);
    }

    #[test]
    fn corrupt_state_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(state_path(root.path()), b"{not json").unwrap();
        assert_eq!(
            load_or_init(root.path(), None).unwrap_err().code,
            ErrorCode::InvalidState
        );
    }

    #[test]
    fn rollout_boundaries() {
        assert!(rollout_hit("device", "1.0.0", 1, 100));
        assert!(!rollout_hit("device", "1.0.0", 1, 0));
        let hits = (0..1000)
            .filter(|index| rollout_hit(&format!("device-{index}"), "1.0.0", 1, 50))
            .count();
        assert!(
            hits > 350 && hits < 650,
            "unexpected bucket distribution: {hits}"
        );
    }

    #[test]
    fn rollout_bucket_matches_shared_vectors() {
        let raw = include_str!("../tests/vectors/rollout_buckets.json");
        let document: serde_json::Value = serde_json::from_str(raw).unwrap();
        let vectors = document["vectors"].as_array().expect("vectors array");
        assert!(vectors.len() >= 20, "expected a meaningful vector set");
        assert!(vectors
            .iter()
            .any(|vector| vector["bucket"].as_u64() == Some(0)));
        assert!(vectors
            .iter()
            .any(|vector| vector["bucket"].as_u64() == Some(99)));
        for vector in vectors {
            let device = vector["device_id"].as_str().unwrap();
            let version = vector["version"].as_str().unwrap();
            let build = vector["build"].as_u64().unwrap();
            let expected = vector["bucket"].as_u64().unwrap() as u16;
            assert_eq!(
                rollout_bucket(device, version, build),
                expected,
                "device={device} version={version} build={build}"
            );
            assert!(!rollout_hit(device, version, build, expected));
            assert!(rollout_hit(device, version, build, expected + 1));
        }
    }
}
