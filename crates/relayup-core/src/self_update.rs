use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, ErrorCode, Result};
use crate::signature::Keyring;

#[derive(Debug, Clone)]
pub struct UpdaterArtifact {
    pub url: String,
    pub sha256: String,
    pub signature: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct UpdaterRelease {
    pub version: String,
    pub build: i64,
    pub manifest_signature: String,
    pub key_id: Option<String>,
    pub source_dir: PathBuf,
    pub artifact: UpdaterArtifact,
}

pub fn is_safe_updater_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 64 {
        return false;
    }
    let mut chars = version.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '+' | '-'))
}

pub fn is_safe_artifact_url(url: &str) -> bool {
    if url.is_empty() || url.contains('\0') {
        return false;
    }
    let path = Path::new(url);
    !(path.is_absolute()
        || Path::new(url).components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }))
}

pub fn check(
    manifest_path: &Path,
    current_build: i64,
    keyring: &Keyring,
) -> Result<Option<UpdaterRelease>> {
    let metadata = fs::metadata(manifest_path).map_err(|_| {
        Error::new(
            ErrorCode::NotFound,
            "self-update-check",
            format!("updater manifest not found: {}", manifest_path.display()),
        )
    })?;
    if metadata.len() > crate::envelope::MAX_ENVELOPE_BYTES {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "self-update-check",
            "updater manifest exceeds the envelope size limit",
        ));
    }
    let text = fs::read_to_string(manifest_path)?;
    let envelope = crate::envelope::parse_envelope(text.as_bytes())?;
    let payload: serde_json::Value =
        serde_json::from_slice(&envelope.payload).map_err(|error| {
            Error::new(
                ErrorCode::InvalidManifest,
                "self-update-check",
                error.to_string(),
            )
        })?;
    let object = payload.as_object().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidManifest,
            "self-update-check",
            "updater manifest root must be an object",
        )
    })?;
    let version = object
        .get("version")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let build = object
        .get("build")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    if !is_safe_updater_version(&version) || build <= 0 {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "self-update-check",
            "updater manifest has an invalid version/build",
        ));
    }
    let artifact = object
        .get("artifact")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidManifest,
                "self-update-check",
                "updater manifest lacks artifact object",
            )
        })?;
    let url = artifact
        .get("url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let sha256 = artifact
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let signature = artifact
        .get("signature")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let size = artifact
        .get("size")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if !is_safe_artifact_url(&url) || !is_lower_sha256(&sha256) {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "self-update-check",
            "updater artifact has an unsafe URL or invalid SHA-256",
        ));
    }
    keyring.verify_manifest(
        &envelope.payload,
        &envelope.signature_b64,
        Some(envelope.key_id.as_str()),
    )?;
    if build <= current_build {
        return Ok(None);
    }
    Ok(Some(UpdaterRelease {
        version,
        build,
        manifest_signature: envelope.signature_b64,
        key_id: if envelope.key_id.is_empty() {
            None
        } else {
            Some(envelope.key_id)
        },
        source_dir: manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
        artifact: UpdaterArtifact {
            url,
            sha256,
            signature,
            size,
        },
    }))
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[allow(clippy::too_many_arguments)]
pub fn handoff(
    staged_exe: &Path,
    journal_path: &Path,
    work_root: &Path,
    install_root: &Path,
    lock_path: &Path,
    parent_pid: u64,
    ack_timeout: std::time::Duration,
    manifest_public_keys: &[String],
    trusted_policy_args: &[String],
) -> Result<bool> {
    use std::time::{Duration, Instant};

    fs::create_dir_all(work_root)?;
    let unique = format!(
        "{}-{}",
        parent_pid,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let ack = work_root.join(format!("self-update-{unique}.ack"));
    let abort = work_root.join(format!("self-update-{unique}.abort"));
    let _ = fs::remove_file(&ack);
    let _ = fs::remove_file(&abort);

    let mut args = vec![
        "--apply".to_string(),
        journal_path.to_string_lossy().into_owned(),
        "--wait-pid".to_string(),
        parent_pid.to_string(),
        "--work".to_string(),
        work_root.to_string_lossy().into_owned(),
        "--lock".to_string(),
        lock_path.to_string_lossy().into_owned(),
        "--ack".to_string(),
        ack.to_string_lossy().into_owned(),
        "--abort".to_string(),
        abort.to_string_lossy().into_owned(),
        "--no-self-update".to_string(),
    ];
    if !install_root.as_os_str().is_empty() {
        args.push("--install-root".to_string());
        args.push(install_root.to_string_lossy().into_owned());
    }
    for key in manifest_public_keys.iter().filter(|key| !key.is_empty()) {
        args.push("--public-key".to_string());
        args.push(key.clone());
    }
    args.extend(trusted_policy_args.iter().cloned());

    let _child = crate::process::spawn_detached(
        staged_exe,
        &args,
        &crate::process::SpawnOptions {
            working_dir: Some(work_root.to_path_buf()),
            ..Default::default()
        },
    )?;
    let deadline = Instant::now() + ack_timeout;
    while Instant::now() < deadline {
        if ack.exists() {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = fs::write(&abort, b"abort");
    Ok(false)
}

pub fn stage(work_root: &Path, release: &UpdaterRelease, keyring: &Keyring) -> Result<PathBuf> {
    if !is_safe_artifact_url(&release.artifact.url)
        || !is_safe_updater_version(&release.version)
        || release.build <= 0
    {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "self-update-stage",
            "invalid updater release path fields",
        ));
    }
    let source = release.source_dir.join(Path::new(&release.artifact.url));
    if !source.is_file() {
        return Err(Error::new(
            ErrorCode::NotFound,
            "self-update-stage",
            format!("updater artifact not found: {}", source.display()),
        ));
    }
    let directory = work_root.join(format!("relayup-{}", release.build));
    fs::create_dir_all(&directory)?;
    let filename = if cfg!(windows) {
        format!("relayup-{}.exe", release.build)
    } else {
        format!("relayup-{}", release.build)
    };
    let destination = directory.join(filename);
    fs::copy(&source, &destination)?;
    let actual_hash = crate::hash::sha256_file(&destination)?;
    if actual_hash != release.artifact.sha256 {
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "self-update-stage",
            "updater artifact hash mismatch",
        ));
    }
    let actual_size = fs::metadata(&destination)?.len();
    if release.artifact.size != 0 && actual_size != release.artifact.size {
        return Err(Error::new(
            ErrorCode::HashMismatch,
            "self-update-stage",
            "updater artifact size mismatch",
        ));
    }
    if !release.artifact.signature.is_empty() {
        let bytes = fs::read(&destination)?;
        keyring.verify_manifest(
            &bytes,
            &release.artifact.signature,
            release.key_id.as_deref(),
        )?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o755))?;
    }
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::KeyPair;

    fn signed_release(temp: &tempfile::TempDir, keys: &KeyPair, build: i64) -> (PathBuf, String) {
        let artifact_name = if cfg!(windows) {
            "new-updater.exe"
        } else {
            "new-updater"
        };
        let artifact = temp.path().join(artifact_name);
        fs::write(&artifact, b"new updater binary").unwrap();
        let sha256 = crate::hash::sha256_file(&artifact).unwrap();
        let payload = serde_json::json!({
            "version": "2.0.0",
            "build": build,
            "artifact": {
                "url": artifact_name,
                "sha256": sha256,
                "size": 18,
            }
        });
        let payload = serde_json::to_vec(&payload).unwrap();
        let signature = keys.sign_bytes(&payload);
        let manifest =
            crate::envelope::serialize_envelope(&payload, &signature, Some("release")).unwrap();
        let path = temp.path().join("updater-manifest.json");
        fs::write(&path, manifest).unwrap();
        (path, sha256)
    }

    #[test]
    fn version_and_artifact_url_rules_match_reference() {
        assert!(is_safe_updater_version("1.2.3-rc1+build"));
        assert!(!is_safe_updater_version("../evil"));
        assert!(!is_safe_updater_version("-1.0"));
        assert!(is_safe_artifact_url("bin/relayup.exe"));
        assert!(!is_safe_artifact_url("../evil"));
        assert!(!is_safe_artifact_url("/tmp/evil"));
        #[cfg(windows)]
        {
            assert!(!is_safe_artifact_url("\\evil"));
            assert!(!is_safe_artifact_url("C:\\evil"));
            assert!(!is_safe_artifact_url("C:evil"));
        }
    }

    #[test]
    fn signed_release_stages_only_newer_authentic_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let keys = KeyPair::generate();
        let keyring =
            Keyring::from_specs(&[format!("release={}", keys.public_key_base64())]).unwrap();
        let (manifest, _) = signed_release(&temp, &keys, 42);
        assert!(check(&manifest, 42, &keyring).unwrap().is_none());
        let release = check(&manifest, 41, &keyring).unwrap().unwrap();
        assert_eq!(release.build, 42);
        let work = temp.path().join("work");
        let staged = stage(&work, &release, &keyring).unwrap();
        assert_eq!(
            staged.file_name().unwrap(),
            if cfg!(windows) {
                "relayup-42.exe"
            } else {
                "relayup-42"
            }
        );
        assert_eq!(fs::read(staged).unwrap(), b"new updater binary");

        let other = KeyPair::generate();
        let wrong =
            Keyring::from_specs(&[format!("release={}", other.public_key_base64())]).unwrap();
        assert!(check(&manifest, 41, &wrong).is_err());
    }

    #[test]
    fn staged_artifact_tamper_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let keys = KeyPair::generate();
        let keyring =
            Keyring::from_specs(&[format!("release={}", keys.public_key_base64())]).unwrap();
        let (manifest, sha256) = signed_release(&temp, &keys, 42);
        let mut release = check(&manifest, 41, &keyring).unwrap().unwrap();
        release.artifact.sha256 = sha256;
        let artifact_name = if cfg!(windows) {
            "new-updater.exe"
        } else {
            "new-updater"
        };
        fs::write(temp.path().join(artifact_name), b"tampered").unwrap();
        assert!(stage(&temp.path().join("work"), &release, &keyring).is_err());
    }
}
