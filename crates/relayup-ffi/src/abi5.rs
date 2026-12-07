//! Relayup ABI version 5.
//!
//! The layout and exported symbols mirror `include/relayup/ffi.h`. Strings
//! passed to check results and errors are allocated by this library and must
//! be released with the corresponding `relayup_*_free` function.

use relayup_core::error::{Error, ErrorCode, Result};
use relayup_core::health;
use relayup_core::provider::file::FileProvider;
use relayup_core::provider::http::{HttpHeader, HttpProvider, HttpProviderOptions, ProxyMode};
use relayup_core::provider::{ProgressCallback, StageLimits};
use relayup_core::signature::Keyring;
use relayup_core::{CheckResult, StagedUpdate, UpdateManager, UpdateOptions, UpdateState};
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;

pub const RELAYUP_ABI_VERSION: u32 = 5;
const STATIC_EMPTY: &[u8] = b"\0";

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct relayup_error {
    pub code: i32,
    pub message: *mut c_char,
    pub stage: *mut c_char,
    pub retryable: i32,
    pub sys_error: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct relayup_http_header {
    pub name: *const c_char,
    pub value: *const c_char,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct relayup_provider_options {
    pub abi_version: u32,
    pub struct_size: u32,
    pub kind: i32,
    pub root: *const c_char,
    pub manifest_url: *const c_char,
    pub manifest_urls: *const *const c_char,
    pub manifest_urls_len: usize,
    pub cache_root: *const c_char,
    pub require_https: i32,
    pub allow_insecure_localhost: i32,
    pub extra_headers: *const relayup_http_header,
    pub extra_headers_len: usize,
    pub max_attempts: i32,
    pub retry_delay_ms: i32,
    pub connect_timeout_ms: i32,
    pub request_timeout_ms: i32,
    pub spki_pins: *const *const c_char,
    pub spki_pins_len: usize,
    pub proxy_mode: i32,
    pub use_system_proxy: i32,
    pub http_proxy: *const c_char,
    pub https_proxy: *const c_char,
    pub no_proxy: *const c_char,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct relayup_options {
    pub abi_version: u32,
    pub struct_size: u32,
    pub product: *const c_char,
    pub work_root: *const c_char,
    pub state_file: *const c_char,
    pub install_root: *const c_char,
    pub updater_exe: *const c_char,
    pub relaunch_exe: *const c_char,
    pub relaunch_args: *const *const c_char,
    pub relaunch_args_len: usize,
    pub updater_manifest: *const c_char,
    pub updater_version: *const c_char,
    pub updater_build: i64,
    pub channel: *const c_char,
    pub device_id: *const c_char,
    pub require_platform_signature: i32,
    pub require_notarization: i32,
    pub require_signing_identity: i32,
    pub bootstrap_exe: *const c_char,
    pub health_timeout_ms: i32,
    pub keep_backups: i32,
    pub max_payload_bytes: u64,
    pub max_payload_files: u64,
    pub allow_untrusted_platform_signature: i32,
    pub preserved_paths: *const *const c_char,
    pub preserved_len: usize,
}

/// Opaque manager handle. The C header only exposes a forward declaration.
#[repr(C)]
pub struct relayup_manager {
    updater: UpdateManager,
    options: UpdateOptions,
    last_check: Option<CheckResult>,
    last_staged: Option<StagedUpdate>,
    journal_path: CString,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct relayup_check_result {
    pub available: i32,
    pub version: *mut c_char,
    pub build: i64,
    pub channel: *mut c_char,
    pub rollout: i32,
    pub artifact_sha256: *mut c_char,
    pub release_notes: *mut c_char,
    pub release_notes_url: *mut c_char,
    pub unavailable_reason: *mut c_char,
}

#[allow(non_camel_case_types)]
pub type relayup_progress_fn =
    Option<unsafe extern "C" fn(done: u64, total: u64, user_data: *mut c_void)>;

fn invalid_arg(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Internal, "ffi", message)
}

fn invalid_manifest(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidManifest, "ffi", message)
}

fn cstring(value: impl AsRef<str>) -> CString {
    let sanitized = value.as_ref().replace('\0', "");
    CString::new(sanitized).unwrap_or_else(|_| CString::new("ffi string").unwrap())
}

fn dup_cstring(value: impl AsRef<str>) -> *mut c_char {
    cstring(value).into_raw()
}

fn clear_error(error: *mut relayup_error) {
    if !error.is_null() {
        // Match the C++ FFI: the caller owns any previous allocation and must
        // have released it before reusing the error structure.
        unsafe { error.write(std::mem::zeroed()) };
    }
}

fn fill_error(
    error: *mut relayup_error,
    code: ErrorCode,
    message: &str,
    stage: &str,
    retryable: bool,
    sys_error: i32,
) {
    if error.is_null() {
        return;
    }
    let value = relayup_error {
        code: code as i32,
        message: dup_cstring(message),
        stage: dup_cstring(stage),
        retryable: i32::from(retryable),
        sys_error,
    };
    unsafe { error.write(value) };
}

fn fill_core_error(error: *mut relayup_error, source: &Error) -> i32 {
    fill_error(
        error,
        source.code,
        &source.message,
        &source.stage,
        source.retryable,
        source.sys_error,
    );
    source.code as i32
}

fn fill_panic_error(error: *mut relayup_error, context: &str) -> i32 {
    fill_error(
        error,
        ErrorCode::Internal,
        &format!("{context} panicked across the FFI boundary"),
        "ffi",
        false,
        0,
    );
    ErrorCode::Internal as i32
}

fn run_int<F>(error: *mut relayup_error, context: &str, operation: F) -> i32
where
    F: FnOnce() -> Result<()>,
{
    clear_error(error);
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => ErrorCode::None as i32,
        Ok(Err(source)) => fill_core_error(error, &source),
        Err(_) => fill_panic_error(error, context),
    }
}

fn run_manager_create<F>(error: *mut relayup_error, operation: F) -> *mut relayup_manager
where
    F: FnOnce() -> Result<*mut relayup_manager>,
{
    clear_error(error);
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(manager)) => manager,
        Ok(Err(source)) => {
            fill_core_error(error, &source);
            std::ptr::null_mut()
        }
        Err(_) => {
            fill_panic_error(error, "manager_create");
            std::ptr::null_mut()
        }
    }
}

unsafe fn required_text(pointer: *const c_char, name: &str) -> Result<String> {
    if pointer.is_null() {
        return Err(invalid_arg(format!("{name} must not be null")));
    }
    unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| invalid_arg(format!("{name} is not valid UTF-8")))
}

unsafe fn optional_text(pointer: *const c_char, name: &str) -> Result<String> {
    if pointer.is_null() {
        return Ok(String::new());
    }
    required_text(pointer, name)
}

unsafe fn string_array(
    pointer: *const *const c_char,
    len: usize,
    name: &str,
) -> Result<Vec<String>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if pointer.is_null() {
        return Err(invalid_arg(format!(
            "{name} must not be null when length > 0"
        )));
    }
    if len > isize::MAX as usize {
        return Err(invalid_arg(format!("{name} length is too large")));
    }
    let values = unsafe { std::slice::from_raw_parts(pointer, len) };
    values
        .iter()
        .enumerate()
        .map(|(index, value)| optional_text(*value, &format!("{name}[{index}]")))
        .collect()
}

fn nonnegative_build(value: i64, name: &str) -> Result<u64> {
    if value < 0 {
        return Err(invalid_manifest(format!("{name} must be non-negative")));
    }
    Ok(value as u64)
}

fn build_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| {
        Error::new(
            ErrorCode::InvalidManifest,
            "ffi",
            "manifest build exceeds the signed 64-bit ABI range",
        )
    })
}

fn path_from_utf8(value: String) -> PathBuf {
    PathBuf::from(value)
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    let text = path
        .to_str()
        .ok_or_else(|| Error::new(ErrorCode::InvalidState, "ffi", "path is not valid UTF-8"))?;
    CString::new(text).map_err(|_| {
        Error::new(
            ErrorCode::InvalidState,
            "ffi",
            "path contains an interior NUL",
        )
    })
}

fn has_field(struct_size: u32, end_offset: usize) -> bool {
    u64::from(struct_size) >= end_offset as u64
}

fn options_have_allow(options: &relayup_options) -> bool {
    has_field(
        options.struct_size,
        std::mem::offset_of!(relayup_options, allow_untrusted_platform_signature)
            + std::mem::size_of::<i32>(),
    )
}

fn options_have_preserved(options: &relayup_options) -> bool {
    has_field(
        options.struct_size,
        std::mem::offset_of!(relayup_options, preserved_paths)
            + std::mem::size_of::<*const *const c_char>()
            + std::mem::size_of::<usize>(),
    )
}

fn provider_has_spki_array(provider: &relayup_provider_options) -> bool {
    has_field(
        provider.struct_size,
        std::mem::offset_of!(relayup_provider_options, spki_pins)
            + std::mem::size_of::<*const *const c_char>()
            + std::mem::size_of::<usize>(),
    )
}

fn provider_field_end<T>(offset: usize) -> usize {
    offset + std::mem::size_of::<T>()
}

fn proxy_mode(value: i32) -> ProxyMode {
    match value {
        1 => ProxyMode::Explicit,
        2 => ProxyMode::Direct,
        _ => ProxyMode::Auto,
    }
}

unsafe fn build_update_options(
    raw: &relayup_options,
    public_keys: Vec<String>,
) -> Result<UpdateOptions> {
    let mut options = UpdateOptions {
        product: unsafe { optional_text(raw.product, "product")? },
        work_root: path_from_utf8(unsafe { required_text(raw.work_root, "work_root")? }),
        ..UpdateOptions::default()
    };
    if options.work_root.as_os_str().is_empty() {
        return Err(invalid_arg("work_root must not be empty"));
    }

    let state_file = unsafe { optional_text(raw.state_file, "state_file")? };
    if !state_file.is_empty() {
        options.state_file = path_from_utf8(state_file);
    }
    options.install_root =
        path_from_utf8(unsafe { optional_text(raw.install_root, "install_root")? });
    options.updater_exe = path_from_utf8(unsafe { optional_text(raw.updater_exe, "updater_exe")? });
    let bootstrap_exe = unsafe { optional_text(raw.bootstrap_exe, "bootstrap_exe")? };
    if !bootstrap_exe.is_empty() {
        options.bootstrap_exe = path_from_utf8(bootstrap_exe);
    }
    options.relaunch_exe = unsafe { optional_text(raw.relaunch_exe, "relaunch_exe")? };
    options.relaunch_args =
        unsafe { string_array(raw.relaunch_args, raw.relaunch_args_len, "relaunch_args")? };

    let updater_manifest = unsafe { optional_text(raw.updater_manifest, "updater_manifest")? };
    if !updater_manifest.is_empty() {
        options.updater_manifest = path_from_utf8(updater_manifest);
    }
    options.updater_version = unsafe { optional_text(raw.updater_version, "updater_version")? };
    options.updater_build = nonnegative_build(raw.updater_build, "updater_build")?;
    options.channel = unsafe { optional_text(raw.channel, "channel")? };
    options.device_id = unsafe { optional_text(raw.device_id, "device_id")? };
    options.require_platform_signature = raw.require_platform_signature != 0;
    options.require_notarization = raw.require_notarization != 0;
    options.require_signing_identity = raw.require_signing_identity != 0;
    options.health_timeout = std::time::Duration::from_millis(if raw.health_timeout_ms > 0 {
        raw.health_timeout_ms as u64
    } else {
        30_000
    });
    options.keep_backups = raw.keep_backups;
    if raw.max_payload_bytes > 0 {
        options.max_payload_bytes = raw.max_payload_bytes;
    }
    if raw.max_payload_files > 0 {
        options.max_payload_files = raw.max_payload_files;
    }
    if options_have_allow(raw) {
        options.allow_untrusted_platform_signature = raw.allow_untrusted_platform_signature != 0;
    }
    if options_have_preserved(raw) {
        options.preserved_paths =
            unsafe { string_array(raw.preserved_paths, raw.preserved_len, "preserved_paths")? };
    }

    options.manifest_public_keys = public_keys;
    options.manifest_public_key = options
        .manifest_public_keys
        .first()
        .cloned()
        .unwrap_or_default();
    Ok(options)
}

unsafe fn build_http_options(raw: &relayup_provider_options) -> Result<HttpProviderOptions> {
    let mut http = HttpProviderOptions {
        manifest_url: unsafe { optional_text(raw.manifest_url, "manifest_url")? },
        manifest_urls: unsafe {
            string_array(raw.manifest_urls, raw.manifest_urls_len, "manifest_urls")?
        },
        ..HttpProviderOptions::default()
    };
    if http.manifest_url.is_empty() && http.manifest_urls.is_empty() {
        return Err(invalid_manifest(
            "HTTP provider requires at least one manifest URL",
        ));
    }

    let cache_root = unsafe { required_text(raw.cache_root, "cache_root")? };
    if cache_root.is_empty() {
        return Err(invalid_arg("HTTP provider cache_root must not be empty"));
    }
    http.cache_root = Some(path_from_utf8(cache_root));
    http.tls.require_https = raw.require_https != 0;
    http.tls.allow_insecure_localhost = raw.allow_insecure_localhost != 0;

    let headers = if raw.extra_headers_len == 0 {
        Vec::new()
    } else {
        if raw.extra_headers.is_null() {
            return Err(invalid_arg(
                "extra_headers must not be null when extra_headers_len > 0",
            ));
        }
        if raw.extra_headers_len > isize::MAX as usize {
            return Err(invalid_arg("extra_headers_len is too large"));
        }
        unsafe { std::slice::from_raw_parts(raw.extra_headers, raw.extra_headers_len) }
            .iter()
            .enumerate()
            .map(|(index, header)| {
                let name =
                    unsafe { optional_text(header.name, &format!("extra_headers[{index}].name")) }?;
                let value = unsafe {
                    optional_text(header.value, &format!("extra_headers[{index}].value"))
                }?;
                Ok::<_, Error>(HttpHeader { name, value })
            })
            .collect::<Result<Vec<_>>>()?
    };
    http.extra_headers = headers
        .into_iter()
        .filter(|header| !header.name.is_empty())
        .collect();

    http.max_attempts = if raw.max_attempts > 0 {
        raw.max_attempts as u32
    } else {
        4
    };
    http.retry_delay = std::time::Duration::from_millis(if raw.retry_delay_ms > 0 {
        raw.retry_delay_ms as u64
    } else {
        500
    });
    http.connect_timeout = std::time::Duration::from_millis(if raw.connect_timeout_ms > 0 {
        raw.connect_timeout_ms as u64
    } else {
        15_000
    });
    http.request_timeout = std::time::Duration::from_millis(if raw.request_timeout_ms > 0 {
        raw.request_timeout_ms as u64
    } else {
        120_000
    });

    if provider_has_spki_array(raw) {
        http.spki_pins = unsafe { string_array(raw.spki_pins, raw.spki_pins_len, "spki_pins")? }
            .into_iter()
            .filter(|pin| !pin.is_empty())
            .collect();
    }
    if has_field(
        raw.struct_size,
        provider_field_end::<i32>(std::mem::offset_of!(relayup_provider_options, proxy_mode)),
    ) {
        http.proxy.mode = proxy_mode(raw.proxy_mode);
    }
    if has_field(
        raw.struct_size,
        provider_field_end::<i32>(std::mem::offset_of!(
            relayup_provider_options,
            use_system_proxy
        )),
    ) {
        http.proxy.use_system_proxy = raw.use_system_proxy != 0;
    }
    if has_field(
        raw.struct_size,
        provider_field_end::<*const c_char>(std::mem::offset_of!(
            relayup_provider_options,
            http_proxy
        )),
    ) {
        http.proxy.http_proxy = unsafe { optional_text(raw.http_proxy, "http_proxy")? };
    }
    if has_field(
        raw.struct_size,
        provider_field_end::<*const c_char>(std::mem::offset_of!(
            relayup_provider_options,
            https_proxy
        )),
    ) {
        http.proxy.https_proxy = unsafe { optional_text(raw.https_proxy, "https_proxy")? };
    }
    if has_field(
        raw.struct_size,
        provider_field_end::<*const c_char>(std::mem::offset_of!(
            relayup_provider_options,
            no_proxy
        )),
    ) {
        http.proxy.no_proxy = unsafe { optional_text(raw.no_proxy, "no_proxy")? };
    }
    Ok(http)
}

unsafe fn create_manager(
    raw_options: *const relayup_options,
    raw_provider: *const relayup_provider_options,
    public_keys: Vec<String>,
) -> Result<*mut relayup_manager> {
    if raw_options.is_null() || raw_provider.is_null() {
        return Err(invalid_arg("options/provider must not be null"));
    }
    let options_ref = unsafe { &*raw_options };
    let provider_ref = unsafe { &*raw_provider };
    if options_ref.abi_version != RELAYUP_ABI_VERSION {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "ffi",
            "relayup_options ABI version mismatch",
        ));
    }
    if options_ref.struct_size
        < std::mem::offset_of!(relayup_options, allow_untrusted_platform_signature) as u32
    {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "ffi",
            "relayup_options struct_size is too small",
        ));
    }
    if provider_ref.abi_version != RELAYUP_ABI_VERSION {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "ffi",
            "relayup_provider_options ABI version mismatch",
        ));
    }
    if provider_ref.struct_size < std::mem::offset_of!(relayup_provider_options, spki_pins) as u32 {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "ffi",
            "relayup_provider_options struct_size is too small",
        ));
    }
    if public_keys.is_empty() {
        return Err(invalid_manifest(
            "at least one trusted Ed25519 public key is required",
        ));
    }

    let options = unsafe { build_update_options(options_ref, public_keys)? };
    let keyring = Keyring::from_specs(&options.manifest_public_keys)?;

    let provider: Box<dyn relayup_core::provider::UpdateProvider> = match provider_ref.kind {
        0 => {
            let root = unsafe { required_text(provider_ref.root, "root")? };
            if root.is_empty() {
                return Err(invalid_arg("filesystem provider root must not be empty"));
            }
            Box::new(FileProvider::new(root)?)
        }
        1 => Box::new(HttpProvider::with_options(unsafe {
            build_http_options(provider_ref)?
        })?),
        _ => {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "ffi",
                "unknown provider kind",
            ))
        }
    };

    let device_id = if options.device_id.is_empty() {
        None
    } else {
        Some(options.device_id.clone())
    };
    let updater = UpdateManager::new(
        options.product.clone(),
        options.channel.clone(),
        options.work_root.clone(),
        provider,
        keyring,
        device_id,
    )?
    .with_state_file(if options.state_file.as_os_str().is_empty() {
        relayup_core::state::state_path(&options.work_root)
    } else {
        options.state_file.clone()
    });

    let manager = Box::new(relayup_manager {
        updater,
        options,
        last_check: None,
        last_staged: None,
        journal_path: CString::new("").unwrap(),
    });
    Ok(Box::into_raw(manager))
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_create(
    options: *const relayup_options,
    provider: *const relayup_provider_options,
    public_key_base64: *const c_char,
    error: *mut relayup_error,
) -> *mut relayup_manager {
    run_manager_create(error, || unsafe {
        let key = required_text(public_key_base64, "public_key_base64")
            .map_err(|_| invalid_manifest("public_key must not be null and must be valid UTF-8"))?;
        if key.is_empty() {
            return Err(invalid_manifest(
                "public_key must not be empty: a built-in Ed25519 key is required",
            ));
        }
        create_manager(options, provider, vec![key])
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_create_with_keys(
    options: *const relayup_options,
    provider: *const relayup_provider_options,
    public_keys: *const *const c_char,
    public_keys_len: usize,
    error: *mut relayup_error,
) -> *mut relayup_manager {
    run_manager_create(error, || unsafe {
        if public_keys.is_null() || public_keys_len == 0 {
            return Err(invalid_manifest(
                "public_keys must contain at least one trusted Ed25519 key",
            ));
        }
        let keys = string_array(public_keys, public_keys_len, "public_keys")?;
        if keys.iter().all(|key| key.trim().is_empty()) {
            return Err(invalid_manifest(
                "public_keys must contain at least one non-empty key",
            ));
        }
        create_manager(options, provider, keys)
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_destroy(manager: *mut relayup_manager) {
    if manager.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(Box::from_raw(manager));
    }));
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_state(manager: *const relayup_manager) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if manager.is_null() {
            UpdateState::Closed as i32
        } else {
            unsafe { &*manager }.updater.state() as i32
        }
    }))
    .unwrap_or(UpdateState::Closed as i32)
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_cancel(manager: *mut relayup_manager) {
    if manager.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        (&*manager).updater.cancel();
    }));
}

fn clear_check_result(out: *mut relayup_check_result) {
    if !out.is_null() {
        unsafe { out.write(std::mem::zeroed()) };
    }
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_check(
    manager: *mut relayup_manager,
    current_version: *const c_char,
    current_build: i64,
    out: *mut relayup_check_result,
    error: *mut relayup_error,
) -> i32 {
    clear_check_result(out);
    run_int(error, "manager_check", || unsafe {
        if manager.is_null() || out.is_null() {
            return Err(invalid_arg("manager and out must not be null"));
        }
        let current_version = required_text(current_version, "current_version")?;
        let current_build = nonnegative_build(current_build, "current_build")?;
        let manager = &mut *manager;
        let token = manager.updater.current_token();
        let result = manager
            .updater
            .check_with_token(&current_version, current_build, &token)?;

        let candidate = result.candidate.as_ref().or(result.checked.as_ref());
        let manifest = candidate.map(|checked| &checked.bundle.manifest);
        let build = manifest.map(|value| build_i64(value.build)).transpose()?;
        let output = relayup_check_result {
            available: i32::from(result.available),
            version: dup_cstring(manifest.map_or("", |value| &value.version)),
            build: build.unwrap_or(0),
            channel: dup_cstring(manifest.map_or("", |value| &value.channel)),
            rollout: manifest.map_or(0, |value| i32::from(value.rollout)),
            artifact_sha256: dup_cstring(manifest.map_or("", |value| &value.artifact.sha256)),
            release_notes: dup_cstring(manifest.map_or("", |value| &value.release_notes)),
            release_notes_url: dup_cstring(manifest.map_or("", |value| &value.release_notes_url)),
            unavailable_reason: dup_cstring(result.reason.as_deref().unwrap_or("")),
        };

        manager.last_check = Some(result);
        manager.last_staged = None;
        manager.journal_path = CString::new("").unwrap();
        out.write(output);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_download_and_stage(
    manager: *mut relayup_manager,
    progress: relayup_progress_fn,
    user_data: *mut c_void,
    error: *mut relayup_error,
) -> i32 {
    run_int(error, "download_and_stage", || unsafe {
        if manager.is_null() {
            return Err(invalid_arg("manager must not be null"));
        }
        let manager = &mut *manager;
        let available = manager
            .last_check
            .as_ref()
            .map(|result| result.available)
            .unwrap_or(false);
        if manager.last_check.is_none() {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "ffi",
                "check must be called before download_and_stage",
            ));
        }
        if !available {
            return Err(Error::new(
                ErrorCode::InvalidState,
                "ffi",
                "the latest check has no available update",
            ));
        }
        let checked = manager
            .last_check
            .as_ref()
            .and_then(|result| result.checked.as_ref())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidState,
                    "ffi",
                    "available check is missing its verified candidate",
                )
            })?;

        let callback: ProgressCallback = if let Some(progress) = progress {
            let user_data = user_data as usize;
            Arc::new(move |done, total| {
                progress(done, total, user_data as *mut c_void);
            })
        } else {
            Arc::new(|_, _| {})
        };
        let token = manager.updater.current_token();
        let limits: StageLimits = manager.options.stage_limits();
        let staged = manager
            .updater
            .stage_with_context(checked, None, limits, &token, &callback)?;

        let policy = manager.options.apply_policy();
        let (_journal, journal_path) = manager.updater.prepare_handoff(&staged, &policy)?;
        manager.journal_path = path_to_cstring(&journal_path)?;
        manager.last_staged = Some(staged);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_skip(
    manager: *mut relayup_manager,
    build: i64,
    version: *const c_char,
    error: *mut relayup_error,
) -> i32 {
    run_int(error, "manager_skip", || unsafe {
        if manager.is_null() {
            return Err(invalid_arg("manager must not be null"));
        }
        let build = nonnegative_build(build, "build")?;
        let version = optional_text(version, "version")?;
        let manager = &mut *manager;
        manager.updater.skip(build, &version)?;
        manager.last_check = None;
        manager.last_staged = None;
        manager.journal_path = CString::new("").unwrap();
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_apply_and_relaunch(
    manager: *mut relayup_manager,
    updater_pid: *mut u64,
    error: *mut relayup_error,
) -> i32 {
    if !updater_pid.is_null() {
        unsafe { updater_pid.write(0) };
    }
    run_int(error, "apply_and_relaunch", || unsafe {
        if manager.is_null() {
            return Err(invalid_arg("manager must not be null"));
        }
        let manager = &mut *manager;
        let staged = manager.last_staged.as_ref().ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidState,
                "ffi",
                "download_and_stage must complete before apply_and_relaunch",
            )
        })?;
        let policy = manager.options.apply_policy();
        let receipt = manager
            .updater
            .handoff(staged, &manager.options.updater_exe, &policy)?;
        if !updater_pid.is_null() {
            updater_pid.write(u64::from(receipt.updater_pid));
        }
        if let Ok(path) = path_to_cstring(&receipt.journal_path) {
            manager.journal_path = path;
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_shutdown(manager: *mut relayup_manager) {
    if manager.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        (&*manager).updater.shutdown();
    }));
}

#[no_mangle]
pub unsafe extern "C" fn relayup_manager_journal_path(
    manager: *const relayup_manager,
) -> *const c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if manager.is_null() {
            STATIC_EMPTY.as_ptr().cast()
        } else {
            unsafe { &*manager }.journal_path.as_ptr()
        }
    }))
    .unwrap_or(STATIC_EMPTY.as_ptr().cast())
}

#[no_mangle]
pub extern "C" fn relayup_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn relayup_abi_version() -> i32 {
    RELAYUP_ABI_VERSION as i32
}

#[no_mangle]
pub extern "C" fn relayup_build_info() -> *const c_char {
    static INFO: OnceLock<CString> = OnceLock::new();
    INFO.get_or_init(|| {
        CString::new(format!(
            "relayup {} abi={} compiler=rustc rust=rustc platform={} arch={}",
            env!("CARGO_PKG_VERSION"),
            RELAYUP_ABI_VERSION,
            std::env::consts::OS,
            std::env::consts::ARCH,
        ))
        .unwrap_or_else(|_| CString::new("relayup build info").unwrap())
    })
    .as_ptr()
}

fn report_build(build: i64) -> Result<u64> {
    if build < 0 {
        return Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            "build must be non-negative",
        ));
    }
    Ok(build as u64)
}

fn require_ack(reported: bool) -> Result<()> {
    if reported {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::InvalidState,
            "health",
            "no health handoff/acknowledgement is active",
        ))
    }
}

#[no_mangle]
pub unsafe extern "C" fn relayup_report_update_ready(build: i64, error: *mut relayup_error) -> i32 {
    run_int(error, "report_update_ready", || {
        let build = report_build(build)?;
        require_ack(health::report_ready(build)?)
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_report_update_failure(
    build: i64,
    reason: *const c_char,
    error: *mut relayup_error,
) -> i32 {
    run_int(error, "report_update_failure", || unsafe {
        let build = report_build(build)?;
        let reason = optional_text(reason, "reason")?;
        require_ack(health::report_failure(build, &reason)?)
    })
}

#[no_mangle]
pub unsafe extern "C" fn relayup_check_result_free(result: *mut relayup_check_result) {
    if result.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let result = &mut *result;
        let pointers = [
            &mut result.version,
            &mut result.channel,
            &mut result.artifact_sha256,
            &mut result.release_notes,
            &mut result.release_notes_url,
            &mut result.unavailable_reason,
        ];
        for pointer in pointers {
            if !pointer.is_null() {
                drop(CString::from_raw(*pointer));
            }
        }
        std::ptr::write(result, std::mem::zeroed());
    }));
}

#[no_mangle]
pub unsafe extern "C" fn relayup_error_free(error: *mut relayup_error) {
    if error.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let error = &mut *error;
        if !error.message.is_null() {
            drop(CString::from_raw(error.message));
        }
        if !error.stage.is_null() {
            drop(CString::from_raw(error.stage));
        }
        std::ptr::write(error, std::mem::zeroed());
    }));
}
