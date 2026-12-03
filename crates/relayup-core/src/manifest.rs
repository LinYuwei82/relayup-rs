use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::safe_relative_path;
use crate::hash::is_lower_sha256_hex;
use serde::{Deserialize, Deserializer, Serialize};

pub const MANIFEST_SCHEMA: u32 = 1;
/// 清单在验签前解析，必须限制 JSON 嵌套深度，避免深嵌套输入打爆递归栈。
/// 与 C++ relayup mini_json 的 64 层上限一致。
pub const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum InstallMode {
    #[default]
    Tree,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDelta {
    /// Patch container format. `rldp2` is the bounded native binary patch.
    #[serde(default = "default_delta_format", alias = "algorithm")]
    pub format: String,
    pub url: String,
    pub from_sha256: String,
    pub to_sha256: String,
    #[serde(default)]
    pub size: u64,
}

fn default_delta_format() -> String {
    "rldp2".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub install_mode: InstallMode,
    #[serde(default)]
    pub archive: bool,
    #[serde(default)]
    pub expanded_size: Option<u64>,
    /// Optional binary patches. The transaction always verifies the final
    /// target hash; unavailable, mismatching or unsupported deltas fall back to
    /// the full artifact.
    #[serde(default)]
    pub deltas: Vec<ArtifactDelta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default = "default_schema")]
    pub schema: u32,
    pub product: String,
    pub version: String,
    pub build: u64,
    #[serde(default)]
    pub channel: String,
    #[serde(default = "default_rollout", deserialize_with = "deserialize_rollout")]
    pub rollout: u16,
    /// Marks the release as mandatory for host UI/operations. The transaction
    /// semantics are unchanged; hosts may not skip it in their presentation.
    #[serde(default)]
    pub mandatory: bool,
    #[serde(default, alias = "minimum_system_version")]
    pub minimum_os: Option<String>,
    #[serde(default, alias = "supported_architectures")]
    pub architectures: Vec<String>,
    #[serde(default, alias = "notes")]
    pub release_notes: String,
    #[serde(default)]
    pub release_notes_url: String,
    pub artifact: Artifact,
}

fn default_schema() -> u32 {
    MANIFEST_SCHEMA
}

fn default_rollout() -> u16 {
    100
}

fn deserialize_rollout<'de, D>(deserializer: D) -> std::result::Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error as DeError;
    let value = serde_json::Value::deserialize(deserializer)?;
    let number = match &value {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::Object(map) => map.get("percentage").and_then(serde_json::Value::as_u64),
        _ => None,
    }
    .ok_or_else(|| D::Error::custom("rollout must be 0-100 or {\"percentage\": 0-100}"))?;
    u16::try_from(number).map_err(|_| D::Error::custom("rollout is out of range"))
}

impl Manifest {
    /// Parses the decoded envelope payload (the manifest body itself). v3
    /// carries the signature in the unified envelope, so a manifest that
    /// embeds `signature`, `signature_url` or `key_id` at the root is
    /// rejected outright.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        check_json_depth(raw, MAX_JSON_DEPTH)?;
        let value: serde_json::Value = serde_json::from_slice(raw).map_err(|error| {
            Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                format!("invalid manifest JSON: {error}"),
            )
        })?;
        if let Some(object) = value.as_object() {
            for forbidden in ["signature", "signature_url", "key_id"] {
                if object.contains_key(forbidden) {
                    return Err(Error::new(
                        ErrorCode::InvalidManifest,
                        "manifest",
                        format!(
                            "v3 manifests must not embed the root-level {forbidden} field; the signature lives in the unified envelope"
                        ),
                    ));
                }
            }
        }
        serde_json::from_value(value).map_err(|error| {
            Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                format!("invalid manifest JSON: {error}"),
            )
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                format!(
                    "unsupported manifest schema {} (expected {})",
                    self.schema, MANIFEST_SCHEMA
                ),
            ));
        }
        if self.product.trim().is_empty() || self.product.len() > 128 {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                "product must be 1-128 characters",
            ));
        }
        if self.version.trim().is_empty() || self.version.len() > 64 {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                "version must be 1-64 characters",
            ));
        }
        if self.rollout > 100 {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                "rollout must be between 0 and 100",
            ));
        }
        if self.channel.len() > 64 {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                "channel is too long",
            ));
        }
        if self.architectures.len() > 32 {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                "too many architecture entries",
            ));
        }
        if self.release_notes.len() > 1024 * 1024 {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                "release notes exceed 1 MiB",
            ));
        }
        if !is_lower_sha256_hex(&self.artifact.sha256) {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                "artifact.sha256 must be 64 lowercase hex characters",
            ));
        }
        if self.artifact.url.trim().is_empty() {
            if self.artifact.deltas.is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "manifest",
                    "artifact.url is required when no deltas are provided",
                ));
            }
            return Err(Error::new(
                ErrorCode::Unsupported,
                "manifest",
                "delta-only manifests are not implemented in the skeleton",
            ));
        }
        safe_relative_path(&self.artifact.url).map_err(|_| {
            Error::new(
                ErrorCode::InvalidManifest,
                "manifest",
                format!("unsafe artifact url: {}", self.artifact.url),
            )
        })?;
        for mirror in &self.artifact.mirrors {
            safe_relative_path(mirror).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidManifest,
                    "manifest",
                    format!("unsafe artifact mirror: {mirror}"),
                )
            })?;
        }
        for delta in &self.artifact.deltas {
            safe_relative_path(&delta.url).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidManifest,
                    "manifest",
                    format!("unsafe delta url: {}", delta.url),
                )
            })?;
            if !is_lower_sha256_hex(&delta.from_sha256) || !is_lower_sha256_hex(&delta.to_sha256) {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "manifest",
                    "delta hashes must be 64 lowercase hex characters",
                ));
            }
            if delta.to_sha256 != self.artifact.sha256 {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "manifest",
                    "delta target hash must equal artifact.sha256",
                ));
            }
            if delta.format != "rldp2" {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "manifest",
                    format!("unsupported delta format: {}", delta.format),
                ));
            }
        }
        Ok(())
    }
}

/// 统计 JSON 嵌套层级（忽略字符串内的括号），超过 `max_depth` 立即拒绝。
/// 允许恰好 `max_depth` 层，与 C++ mini_json 的 `depth > 64` 判定一致。
fn check_json_depth(raw: &[u8], max_depth: usize) -> Result<()> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in raw {
        if in_string {
            match byte {
                b'\\' if !escaped => escaped = true,
                b'"' if !escaped => in_string = false,
                _ => escaped = false,
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(Error::new(
                        ErrorCode::InvalidManifest,
                        "manifest",
                        format!("manifest JSON nesting exceeds {max_depth} levels"),
                    ));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "product": "demo",
            "version": "2.0.0",
            "build": 2,
            "artifact": {
                "url": "payload",
                "size": 0,
                "sha256": "a".repeat(64),
                "install_mode": "tree"
            }
        }))
        .unwrap()
    }

    #[test]
    fn parses_and_validates_sample() {
        let manifest = Manifest::parse(&sample()).unwrap();
        manifest.validate().unwrap();
        assert_eq!(manifest.artifact.install_mode, InstallMode::Tree);
        assert_eq!(manifest.rollout, 100);
    }

    #[test]
    fn accepts_object_rollout() {
        let mut value: serde_json::Value = serde_json::from_slice(&sample()).unwrap();
        value["rollout"] = serde_json::json!({ "percentage": 25 });
        let manifest = Manifest::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(manifest.rollout, 25);
    }

    #[test]
    fn accepts_archive_and_rejects_unsafe_url() {
        let mut value: serde_json::Value = serde_json::from_slice(&sample()).unwrap();
        value["artifact"]["archive"] = serde_json::json!(true);
        value["artifact"]["expanded_size"] = serde_json::json!(1024);
        let manifest = Manifest::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        manifest.validate().unwrap();

        let mut value: serde_json::Value = serde_json::from_slice(&sample()).unwrap();
        value["artifact"]["url"] = serde_json::json!("../../etc/passwd");
        let manifest = Manifest::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(
            manifest.validate().unwrap_err().code,
            ErrorCode::InvalidManifest
        );
    }

    #[test]
    fn rejects_embedded_signature_declarations() {
        // v3 carries the signature in the unified envelope; the manifest body
        // must not mention any of the legacy detached-signature fields.
        for forbidden in ["signature", "signature_url", "key_id"] {
            let mut value: serde_json::Value = serde_json::from_slice(&sample()).unwrap();
            value[forbidden] = serde_json::json!("manifest.sig");
            let error =
                Manifest::parse(&serde_json::to_vec(&value).unwrap()).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidManifest, "{forbidden}");
            assert!(error.message.contains(forbidden), "{}", error.message);
        }
    }

    #[test]
    fn keeps_artifact_level_signature_valid() {
        // artifact.signature (per-artifact bytes signature) remains legal; the
        // v3 ban only applies to the manifest root.
        let mut value: serde_json::Value = serde_json::from_slice(&sample()).unwrap();
        value["artifact"]["signature"] = serde_json::json!("c2ln");
        let manifest = Manifest::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        manifest.validate().unwrap();
    }

    #[test]
    fn rejects_deeply_nested_json() {
        let build = |depth: usize| {
            let mut text = String::new();
            for _ in 0..depth {
                text.push('[');
            }
            text.push('0');
            for _ in 0..depth {
                text.push(']');
            }
            text
        };
        // 恰好 64 层通过深度检查，失败原因只是顶层不是对象。
        let at_limit = Manifest::parse(build(MAX_JSON_DEPTH).as_bytes()).unwrap_err();
        assert!(
            !at_limit.message.contains("nesting"),
            "{}",
            at_limit.message
        );
        let over = Manifest::parse(build(MAX_JSON_DEPTH + 1).as_bytes()).unwrap_err();
        assert!(over.message.contains("nesting"), "{}", over.message);
        // 32 层仍在限内。
        let shallow = Manifest::parse(build(32).as_bytes()).unwrap_err();
        assert!(!shallow.message.contains("nesting"), "{}", shallow.message);
    }

    #[test]
    fn depth_scan_ignores_brackets_inside_strings() {
        let mut text = String::from("\"");
        for _ in 0..200 {
            text.push('[');
        }
        text.push('"');
        assert!(check_json_depth(text.as_bytes(), MAX_JSON_DEPTH).is_ok());
    }

    #[test]
    fn preserves_large_build_numbers() {
        let mut value: serde_json::Value = serde_json::from_slice(&sample()).unwrap();
        value["build"] = serde_json::json!(202612011501u64);
        let manifest = Manifest::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(manifest.build, 202612011501);
    }
}
