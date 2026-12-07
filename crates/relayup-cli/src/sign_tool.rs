use std::fs;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use relayup_core::error::{Error, ErrorCode, Result};
use relayup_core::signature::{key_id_for_public, KeyPair};

pub fn keygen(out: &Path, id: Option<&str>) -> Result<()> {
    let pair = KeyPair::generate();
    let fingerprint = pair.key_id();
    let key_id = id.filter(|value| !value.is_empty()).unwrap_or(&fingerprint);
    let public = pair.public_key_base64();
    let secret = pair.secret_key_base64();

    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let secret_path = path_with_suffix(out, ".secret");
    let public_path = path_with_suffix(out, ".public");
    write_secret(&secret_path, format!("{secret}\n").as_bytes())?;
    fs::write(&public_path, format!("{public}\n"))?;

    println!("public_key={public}");
    println!("key_id={key_id}");
    println!("public_key_spec={key_id}={public}");
    println!("public_file={}", public_path.display());
    println!("secret_file={}", secret_path.display());
    Ok(())
}

#[cfg(unix)]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    Ok(())
}

pub fn sign(key: &Path, input: &Path, output: Option<&Path>) -> Result<()> {
    let pair = read_pair(key)?;
    let signature = pair.sign_bytes(&fs::read(input)?);
    match output {
        Some(path) => write_text(path, &format!("{signature}\n")),
        None => {
            println!("{signature}");
            Ok(())
        }
    }
}

pub fn seal(key: &Path, input: &Path, key_id: Option<&str>, output: Option<&Path>) -> Result<()> {
    let pair = read_pair(key)?;
    let payload = fs::read(input)?;
    let signature = pair.sign_bytes(&payload);
    let envelope = relayup_core::envelope::serialize_envelope(&payload, &signature, key_id)?;
    match output {
        Some(path) => write_text(path, &format!("{envelope}\n")),
        None => {
            println!("{envelope}");
            Ok(())
        }
    }
}

pub fn verify(public_key: &str, input: &Path, signature: &Path) -> Result<()> {
    verify_many(&[public_key.to_string()], input, signature)
}

pub fn verify_many(public_keys: &[String], input: &Path, signature: &Path) -> Result<()> {
    let signature = fs::read_to_string(signature)?;
    let keyring = relayup_core::signature::Keyring::from_specs(public_keys)?;
    keyring
        .verify_manifest(&fs::read(input)?, signature.trim(), None)
        .map(|_| ())?;
    println!("signature ok");
    Ok(())
}

pub fn keyid(public_key: Option<&str>, key: Option<&Path>) -> Result<String> {
    match (public_key, key) {
        (Some(public_key), _) => {
            let bytes = BASE64.decode(public_key.trim()).map_err(|error| {
                Error::new(ErrorCode::SignatureInvalid, "keyid", error.to_string())
            })?;
            let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
                Error::new(
                    ErrorCode::SignatureInvalid,
                    "keyid",
                    "invalid public key length",
                )
            })?;
            // Reject non-canonical/weak keys through the same parser used by verify.
            relayup_core::signature::Keyring::from_specs(&[public_key.to_string()])?;
            Ok(key_id_for_public(&bytes))
        }
        (None, Some(key)) => Ok(read_pair(key)?.key_id()),
        (None, None) => Err(Error::new(
            ErrorCode::InvalidState,
            "keyid",
            "--public-key or --key is required",
        )),
    }
}

fn read_pair(key: &Path) -> Result<KeyPair> {
    KeyPair::from_secret_base64(&fs::read_to_string(key)?)
}

fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, text)?;
    Ok(())
}

pub fn path_with_suffix(prefix: &Path, suffix: &str) -> PathBuf {
    let mut value = prefix.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}
