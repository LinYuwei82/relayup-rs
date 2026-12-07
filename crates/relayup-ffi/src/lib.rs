//! C ABI for embedders that cannot use the Rust API directly.
//!
//! ABI 5 exposes the manager lifecycle and owned check/error strings. The
//! legacy `relayup_rs_*` JSON helpers remain source and binary compatible.

// The C header defines pointer validity and ownership for every entry point.
#![allow(clippy::missing_safety_doc)]

mod abi5;

pub use abi5::*;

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
    unsafe { CStr::from_ptr(pointer) }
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
        drop(unsafe { CString::from_raw(pointer) });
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
mod tests;
