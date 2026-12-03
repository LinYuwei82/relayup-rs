//! Minimal C ABI for embedders that cannot use the Rust API directly.
//!
//! Strings are UTF-8 JSON; every returned pointer is owned by the caller and
//! must be released with [`relayup_rs_free_string`]. The ABI deliberately
//! covers `check` only: apply/handoff stays in `relayup-updater`, which any
//! language can spawn.

use relayup_core::error::{Error, ErrorCode, Result};
use relayup_core::provider::file::FileProvider;
use relayup_core::signature::Keyring;
use relayup_core::UpdateManager;
use std::ffi::{c_char, CStr, CString};

fn into_c_string(value: String) -> *mut c_char {
    CString::new(value.replace('\0', ""))
        .unwrap_or_default()
        .into_raw()
}

fn json_out(value: serde_json::Value) -> *mut c_char {
    into_c_string(value.to_string())
}

unsafe fn text(pointer: *const c_char, name: &str) -> Result<String> {
    if pointer.is_null() {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "ffi",
            format!("{name} must not be null"),
        ));
    }
    // SAFETY: the caller guarantees a valid NUL-terminated string (see # Safety).
    CStr::from_ptr(pointer)
        .to_str()
        .map(str::to_string)
        .map_err(|_| {
            Error::new(
                ErrorCode::InvalidState,
                "ffi",
                format!("{name} is not valid UTF-8"),
            )
        })
}

/// Returns the framework version as an owned C string.
#[no_mangle]
pub extern "C" fn relayup_rs_version() -> *mut c_char {
    into_c_string(env!("CARGO_PKG_VERSION").to_string())
}

/// Frees a string returned by this library. Null pointers are ignored.
///
/// # Safety
/// `pointer` must be a value returned by `relayup_rs_*`, or null.
#[no_mangle]
pub unsafe extern "C" fn relayup_rs_free_string(pointer: *mut c_char) {
    if !pointer.is_null() {
        // SAFETY: the pointer came from CString::into_raw in this library.
        drop(CString::from_raw(pointer));
    }
}

/// Checks a local file feed and returns a JSON result:
/// `{ "ok": true, "available": bool, ... }` or `{ "ok": false, "code", "message" }`.
///
/// # Safety
/// All string pointers must reference valid NUL-terminated UTF-8 strings.
/// `public_keys_json` is a JSON array of keyring specs (`["id=base64", ...]`).
#[no_mangle]
pub unsafe extern "C" fn relayup_rs_check_file_feed(
    feed: *const c_char,
    product: *const c_char,
    channel: *const c_char,
    current_version: *const c_char,
    current_build: u64,
    work_root: *const c_char,
    public_keys_json: *const c_char,
) -> *mut c_char {
    let outcome = (|| -> Result<serde_json::Value> {
        // SAFETY: guaranteed by the caller per the function contract.
        let feed = unsafe { text(feed, "feed")? };
        let product = unsafe { text(product, "product")? };
        let channel = unsafe { text(channel, "channel")? };
        let current_version = unsafe { text(current_version, "current_version")? };
        let work_root = unsafe { text(work_root, "work_root")? };
        let public_keys_json = unsafe { text(public_keys_json, "public_keys_json")? };
        let public_keys: Vec<String> =
            serde_json::from_str(&public_keys_json).map_err(|error| {
                Error::new(
                    ErrorCode::InvalidState,
                    "ffi",
                    format!("public_keys_json is not a JSON string array: {error}"),
                )
            })?;

        let provider = FileProvider::new(feed)?;
        let keyring = Keyring::from_specs(&public_keys)?;
        let manager = UpdateManager::new(
            &product,
            &channel,
            work_root,
            Box::new(provider),
            keyring,
            None,
        )?;
        let result = manager.check(&current_version, current_build)?;
        Ok(match result.checked {
            Some(checked) => {
                let manifest = &checked.bundle.manifest;
                serde_json::json!({
                    "ok": true,
                    "available": true,
                    "product": manifest.product,
                    "version": manifest.version,
                    "build": manifest.build,
                    "channel": manifest.channel,
                    "mandatory": manifest.mandatory,
                    "rollout": manifest.rollout,
                    "release_notes": manifest.release_notes,
                    "update_id": checked.update_id,
                    "key_id": checked.key_id,
                })
            }
            None => serde_json::json!({
                "ok": true,
                "available": false,
                "reason": result.reason.unwrap_or_default(),
            }),
        })
    })();

    match outcome {
        Ok(value) => json_out(value),
        Err(error) => json_out(serde_json::json!({
            "ok": false,
            "code": error.code.as_str(),
            "message": error.message,
            "stage": error.stage,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relayup_core::hash::sha256_tree;
    use relayup_core::signature::KeyPair;
    use std::fs;
    use std::path::Path;

    fn c(value: &str) -> CString {
        CString::new(value).unwrap()
    }

    fn read(pointer: *mut c_char) -> serde_json::Value {
        assert!(!pointer.is_null());
        // SAFETY: pointers come from this library and are freed exactly once.
        let text = unsafe { CStr::from_ptr(pointer) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { relayup_rs_free_string(pointer) };
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn version_is_exported() {
        let pointer = relayup_rs_version();
        assert!(!pointer.is_null());
        // SAFETY: the pointer came from this library and is freed exactly once.
        let version = unsafe { CStr::from_ptr(pointer) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { relayup_rs_free_string(pointer) };
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn missing_feed_returns_error_json() {
        let root = tempfile::tempdir().unwrap();
        let value = read(unsafe {
            relayup_rs_check_file_feed(
                c("/definitely/not/a/feed").as_ptr(),
                c("demo").as_ptr(),
                c("stable").as_ptr(),
                c("1.0.0").as_ptr(),
                1,
                c(root.path().to_str().unwrap()).as_ptr(),
                c("[\"key\"]").as_ptr(),
            )
        });
        assert_eq!(value["ok"], false);
        assert_eq!(value["code"], "NotFound");
    }

    #[test]
    fn file_feed_check_succeeds() {
        let root = tempfile::tempdir().unwrap();
        let feed = root.path().join("feed");
        let payload = feed.join("payload");
        fs::create_dir_all(&payload).unwrap();
        fs::write(payload.join("version.txt"), b"2.0.0\n").unwrap();
        let keys = KeyPair::generate();
        write_sealed_manifest(&feed, &keys, &sha256_tree(&payload).unwrap());

        let work = root.path().join("work");
        let spec = format!("test-key={}", keys.public_key_base64());
        let keys_json = serde_json::to_string(&vec![spec]).unwrap();
        let value = read(unsafe {
            relayup_rs_check_file_feed(
                c(feed.to_str().unwrap()).as_ptr(),
                c("demo").as_ptr(),
                c("stable").as_ptr(),
                c("1.0.0").as_ptr(),
                1,
                c(work.to_str().unwrap()).as_ptr(),
                c(&keys_json).as_ptr(),
            )
        });
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["available"], true, "{value}");
        assert_eq!(value["version"], "2.0.0");
        assert_eq!(value["build"], 2);
        assert!(value["update_id"].as_str().unwrap().len() == 64);
    }

    fn write_sealed_manifest(feed: &Path, keys: &KeyPair, tree_hash: &str) {
        let manifest = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": 1,
            "product": "demo",
            "version": "2.0.0",
            "build": 2,
            "channel": "stable",
            "rollout": 100,
            "artifact": {
                "url": "payload",
                "size": 0,
                "sha256": tree_hash,
                "install_mode": "tree"
            }
        }))
        .unwrap();
        // v3: manifest.json is the unified envelope sealing the payload.
        let envelope = relayup_core::envelope::serialize_envelope(
            &manifest,
            &keys.sign_bytes(&manifest),
            None,
        )
        .unwrap();
        fs::write(feed.join("manifest.json"), format!("{envelope}\n")).unwrap();
    }
}
