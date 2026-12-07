use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::{read_limited, write_atomic};
use crate::hash::sha256_bytes;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const STATE_FILE: &str = "update-state.json";
/// 最近一次**成功提交**安装的 build，与 `update-state.json`（见过的最高 build）
/// 分离：后者可能包含只检查到但未安装的版本，不能用来做更新器侧防降级。
pub const APPLIED_BUILD_FILE: &str = "applied-build.json";
const MAX_STATE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AppliedBuildState {
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub build: u64,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub update_id: String,
}

pub fn applied_build_path(work_root: &Path) -> PathBuf {
    work_root.join(APPLIED_BUILD_FILE)
}

/// 读取已提交 build 状态。文件不存在返回全零（首次安装）；文件存在但损坏、
/// 缺少 product/build 时 fail closed，避免被篡改的状态绕过防降级。
pub fn read_applied_build(path: &Path) -> Result<AppliedBuildState> {
    if path.as_os_str().is_empty() {
        return Ok(AppliedBuildState::default());
    }
    let bytes = match read_limited(path, MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.code == ErrorCode::NotFound => return Ok(AppliedBuildState::default()),
        Err(error) => return Err(error),
    };
    let state: AppliedBuildState = serde_json::from_slice(&bytes).map_err(|error| {
        Error::new(
            ErrorCode::InvalidJournal,
            "apply",
            format!("applied build state is corrupt: {error}"),
        )
    })?;
    if state.build == 0 || state.product.trim().is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidJournal,
            "apply",
            "applied build state is missing product/build",
        ));
    }
    Ok(state)
}

pub fn write_applied_build(path: &Path, state: &AppliedBuildState) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| Error::new(ErrorCode::InvalidJournal, "apply", error.to_string()))?;
    write_atomic(path, &bytes)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProductState {
    /// Legacy name for the highest build ever seen by this product.
    #[serde(default, alias = "highest_seen_build")]
    pub highest_build: u64,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub highest_version: String,
    #[serde(default)]
    pub skipped_build: u64,
    #[serde(default)]
    pub skipped_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateState {
    #[serde(default)]
    pub products: BTreeMap<String, ProductState>,
}

#[derive(Deserialize, Default)]
struct RawState {
    #[serde(default)]
    product: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    highest_build: u64,
    #[serde(default)]
    highest_version: String,
    #[serde(default)]
    skipped_build: u64,
    #[serde(default)]
    skipped_version: String,
    #[serde(default)]
    products: BTreeMap<String, ProductState>,
}

pub fn state_path(work_root: &Path) -> PathBuf {
    work_root.join(STATE_FILE)
}

pub fn load_or_init(
    work_root: &Path,
    product: &str,
    device_id: Option<String>,
) -> Result<UpdateState> {
    load_or_init_at(&state_path(work_root), product, device_id)
}

pub fn load_or_init_at(
    path: &Path,
    product: &str,
    device_id: Option<String>,
) -> Result<UpdateState> {
    if path.as_os_str().is_empty() {
        return Err(Error::new(
            ErrorCode::Internal,
            "state",
            "update-state path is empty; downgrade protection cannot be disabled silently",
        ));
    }
    let raw: RawState = fs_read(path)?.unwrap_or_default();
    let mut state = UpdateState {
        products: raw.products,
    };
    // Migrate the C++/pre-product top-level format. A top-level mirror with a
    // product name is imported only for that product; an unlabelled legacy row
    // belongs to whichever product is checking now.
    let legacy_product = if raw.product.trim().is_empty() {
        product
    } else {
        raw.product.as_str()
    };
    if !raw.device_id.trim().is_empty()
        || raw.highest_build > 0
        || !raw.highest_version.is_empty()
        || raw.skipped_build > 0
    {
        let entry = state
            .products
            .entry(legacy_product.to_string())
            .or_default();
        if raw.highest_build > entry.highest_build {
            entry.highest_build = raw.highest_build;
        }
        if !raw.highest_version.is_empty() {
            entry.highest_version = raw.highest_version;
        }
        if !raw.device_id.trim().is_empty() {
            entry.device_id = raw.device_id;
        }
        if raw.skipped_build > 0 {
            entry.skipped_build = raw.skipped_build;
            entry.skipped_version = raw.skipped_version;
        }
    }
    let entry = state.products.entry(product.to_string()).or_default();
    if let Some(device_id) = device_id.filter(|value| !value.trim().is_empty()) {
        entry.device_id = device_id;
    }
    if entry.device_id.trim().is_empty() {
        entry.device_id = random_id();
    }
    Ok(state)
}

pub fn save(work_root: &Path, state: &UpdateState) -> Result<()> {
    save_at(&state_path(work_root), state)
}

pub fn save_at(path: &Path, state: &UpdateState) -> Result<()> {
    save_product_at(path, state, None)
}

pub fn save_product_at(path: &Path, state: &UpdateState, product: Option<&str>) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(Error::new(
            ErrorCode::Internal,
            "state",
            "update-state path is empty",
        ));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut wire = serde_json::to_value(state)
        .map_err(|error| Error::new(ErrorCode::InvalidState, "state", error.to_string()))?;
    if let Some(product) = product {
        if let Some(entry) = state.products.get(product) {
            let object = wire.as_object_mut().expect("state serializes as object");
            object.insert("product".to_string(), product.into());
            object.insert("device_id".to_string(), entry.device_id.clone().into());
            object.insert("highest_build".to_string(), entry.highest_build.into());
            object.insert(
                "highest_version".to_string(),
                entry.highest_version.clone().into(),
            );
            object.insert("skipped_build".to_string(), entry.skipped_build.into());
            object.insert(
                "skipped_version".to_string(),
                entry.skipped_version.clone().into(),
            );
        }
    }
    let bytes = serde_json::to_vec_pretty(&wire)
        .map_err(|error| Error::new(ErrorCode::InvalidState, "state", error.to_string()))?;
    write_atomic(path, &bytes)
}

fn fs_read(path: &Path) -> Result<Option<RawState>> {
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
        let state = load_or_init(root.path(), "demo", None).unwrap();
        let device_id = state.products["demo"].device_id.clone();
        assert_eq!(device_id.len(), 32);
        save(root.path(), &state).unwrap();
        let loaded = load_or_init(root.path(), "demo", None).unwrap();
        assert_eq!(loaded.products["demo"].device_id, device_id);
    }

    #[test]
    fn products_have_independent_device_ids_and_builds() {
        let root = tempfile::tempdir().unwrap();
        let mut demo = load_or_init(root.path(), "demo", None).unwrap();
        demo.products.get_mut("demo").unwrap().highest_build = 7;
        save(root.path(), &demo).unwrap();

        let mut other = load_or_init(root.path(), "other", None).unwrap();
        assert_ne!(
            other.products["other"].device_id,
            demo.products["demo"].device_id
        );
        assert_eq!(other.products["other"].highest_build, 0);
        other.products.get_mut("other").unwrap().highest_build = 9;
        save(root.path(), &other).unwrap();

        let loaded = load_or_init(root.path(), "demo", None).unwrap();
        assert_eq!(loaded.products["demo"].highest_build, 7);
        assert_eq!(loaded.products["other"].highest_build, 9);
    }

    #[test]
    fn legacy_state_migrates_to_the_current_product() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            state_path(root.path()),
            br#"{"device_id":"legacy-device","highest_build":5}"#,
        )
        .unwrap();
        let state = load_or_init(root.path(), "demo", None).unwrap();
        assert_eq!(state.products["demo"].device_id, "legacy-device");
        assert_eq!(state.products["demo"].highest_build, 5);
        assert!(!state.products.contains_key("other"));
    }

    #[test]
    fn top_level_cpp_state_and_rust_mirror_roundtrip() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            state_path(root.path()),
            br#"{"highest_build":8,"highest_version":"2.0.8","skipped_build":7,"skipped_version":"2.0.7"}"#,
        )
        .unwrap();
        let mut state = load_or_init(root.path(), "demo", None).unwrap();
        let product = state.products.get_mut("demo").unwrap();
        product.device_id = "device".to_string();
        save_product_at(&state_path(root.path()), &state, Some("demo")).unwrap();
        let wire: serde_json::Value =
            serde_json::from_slice(&std::fs::read(state_path(root.path())).unwrap()).unwrap();
        assert_eq!(wire["product"], "demo");
        assert_eq!(wire["highest_build"], 8);
        assert_eq!(wire["highest_version"], "2.0.8");
        assert_eq!(wire["skipped_build"], 7);
        assert_eq!(wire["skipped_version"], "2.0.7");
        assert_eq!(wire["device_id"], "device");

        let reopened = load_or_init(root.path(), "demo", None).unwrap();
        assert_eq!(reopened.products["demo"], state.products["demo"]);
    }

    #[test]
    fn corrupt_state_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(state_path(root.path()), b"{not json").unwrap();
        assert_eq!(
            load_or_init(root.path(), "demo", None).unwrap_err().code,
            ErrorCode::InvalidState
        );
    }

    #[test]
    fn applied_build_state_roundtrip_and_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let path = applied_build_path(root.path());
        // 文件缺失视为首次安装，不做降级判断。
        assert_eq!(read_applied_build(&path).unwrap().build, 0);

        // 大数 build 必须原样保留（与 C++ 64 位改造一致）。
        let state = AppliedBuildState {
            product: "demo".to_string(),
            build: 202612011501,
            version: "2.0.0".to_string(),
            update_id: "u".to_string(),
        };
        write_applied_build(&path, &state).unwrap();
        assert_eq!(read_applied_build(&path).unwrap(), state);

        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(
            read_applied_build(&path).unwrap_err().code,
            ErrorCode::InvalidJournal
        );

        std::fs::write(&path, br#"{"product":"demo"}"#).unwrap();
        assert_eq!(
            read_applied_build(&path).unwrap_err().code,
            ErrorCode::InvalidJournal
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
