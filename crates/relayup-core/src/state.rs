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

/// Stable rollout bucketing: `sha256(device_id|version|build)` modulo 100.
pub fn rollout_hit(device_id: &str, version: &str, build: u64, rollout: u16) -> bool {
    if rollout >= 100 {
        return true;
    }
    if rollout == 0 {
        return false;
    }
    let digest = sha256_bytes(format!("{device_id}|{version}|{build}").as_bytes());
    let bucket = (u8::from_str_radix(&digest[..2], 16).unwrap_or(0) as u16) % 100;
    bucket < rollout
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
}
