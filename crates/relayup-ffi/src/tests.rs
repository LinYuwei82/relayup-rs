use super::*;
use std::ffi::c_void;

#[test]
fn abi_version_and_error_codes_match_reference() {
    assert_eq!(RELAYUP_ABI_VERSION, 5);
    assert_eq!(ErrorCode::InvalidPatch as i32, 18);
    assert_eq!(ErrorCode::Security as i32, 19);
    assert_eq!(ErrorCode::PinMismatch as i32, 20);
    assert_eq!(ErrorCode::ProxyAuthRequired as i32, 21);
}

#[test]
fn c_layout_offsets_match_ffi_header_on_target() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<relayup_error>(), 32);
    assert_eq!(offset_of!(relayup_error, message), 8);
    assert_eq!(offset_of!(relayup_error, stage), 16);
    assert_eq!(size_of::<relayup_check_result>(), 72);
    assert_eq!(offset_of!(relayup_check_result, build), 16);
    assert_eq!(offset_of!(relayup_check_result, artifact_sha256), 40);
    assert_eq!(offset_of!(relayup_options, updater_build), 88);
    assert_eq!(offset_of!(relayup_options, bootstrap_exe), 128);
    assert_eq!(offset_of!(relayup_options, max_payload_bytes), 144);
    assert_eq!(
        offset_of!(relayup_options, allow_untrusted_platform_signature),
        160
    );
    assert_eq!(offset_of!(relayup_options, preserved_len), 176);
    assert_eq!(size_of::<relayup_options>(), 184);
    assert_eq!(offset_of!(relayup_provider_options, spki_pins), 96);
    assert_eq!(offset_of!(relayup_provider_options, proxy_mode), 112);
    assert_eq!(offset_of!(relayup_provider_options, no_proxy), 136);
    assert_eq!(size_of::<relayup_provider_options>(), 144);
}

struct CStringArg(*mut c_char);

impl CStringArg {
    fn new(value: impl AsRef<std::ffi::OsStr>) -> Self {
        #[cfg(unix)]
        let bytes = {
            use std::os::unix::ffi::OsStrExt;
            value.as_ref().as_bytes().to_vec()
        };
        #[cfg(windows)]
        let bytes = {
            use std::os::windows::ffi::OsStrExt;
            let wide: Vec<u16> = value.as_ref().encode_wide().collect();
            let text = String::from_utf16_lossy(&wide);
            text.into_bytes()
        };
        Self(CString::new(bytes).unwrap().into_raw())
    }

    fn as_ptr(&self) -> *const c_char {
        self.0
    }
}

impl Drop for CStringArg {
    fn drop(&mut self) {
        unsafe { drop(CString::from_raw(self.0)) };
    }
}

#[test]
fn file_feed_check_stage_journal_and_skip_work_through_abi() {
    let temp = tempfile::tempdir().unwrap();
    let feed = temp.path().join("feed");
    let payload = feed.join("payload");
    let work = temp.path().join("work");
    let install = temp.path().join("install");
    std::fs::create_dir_all(&payload).unwrap();
    std::fs::create_dir_all(&install).unwrap();
    std::fs::write(payload.join("app.txt"), b"v2\n").unwrap();
    std::fs::write(install.join("app.txt"), b"v1\n").unwrap();

    let keys = relayup_core::signature::KeyPair::generate();
    let tree = relayup_core::hash::sha256_tree(&payload).unwrap();
    let manifest = serde_json::json!({
        "product": "c-abi-smoke",
        "version": "1.1.0",
        "build": 2,
        "artifact": {"url": "payload", "sha256": tree, "size": 0},
    });
    let payload_bytes = serde_json::to_vec(&manifest).unwrap();
    let signature = keys.sign_bytes(&payload_bytes);
    let envelope =
        relayup_core::envelope::serialize_envelope(&payload_bytes, &signature, Some("release"))
            .unwrap();
    std::fs::write(feed.join("manifest.json"), envelope).unwrap();
    let public_key = CStringArg::new(format!("release={}", keys.public_key_base64()));

    let product = CStringArg::new("c-abi-smoke");
    let work = CStringArg::new(&work);
    let install = CStringArg::new(&install);
    let relaunch = CStringArg::new("app.txt");
    let current = CStringArg::new("1.0.0");
    let mut options: relayup_options = unsafe { std::mem::zeroed() };
    options.abi_version = 5;
    options.struct_size = std::mem::size_of::<relayup_options>() as u32;
    options.product = product.as_ptr();
    options.work_root = work.as_ptr();
    options.install_root = install.as_ptr();
    options.relaunch_exe = relaunch.as_ptr();
    let root = CStringArg::new(&feed);
    let mut provider: relayup_provider_options = unsafe { std::mem::zeroed() };
    provider.abi_version = 5;
    provider.struct_size = std::mem::size_of::<relayup_provider_options>() as u32;
    provider.kind = 0;
    provider.root = root.as_ptr();

    unsafe {
        let mut error: relayup_error = std::mem::zeroed();
        let manager = relayup_manager_create(&options, &provider, public_key.as_ptr(), &mut error);
        assert!(
            !manager.is_null(),
            "{}",
            CStr::from_ptr(error.message).to_string_lossy()
        );
        relayup_error_free(&mut error);

        let mut checked: relayup_check_result = std::mem::zeroed();
        assert_eq!(
            relayup_manager_check(manager, current.as_ptr(), 1, &mut checked, &mut error),
            0
        );
        assert_eq!(checked.available, 1);
        assert_eq!(checked.build, 2);
        assert_eq!(CStr::from_ptr(checked.version).to_str().unwrap(), "1.1.0");
        relayup_check_result_free(&mut checked);

        assert_eq!(
            relayup_manager_skip(manager, 999, current.as_ptr(), &mut error),
            0
        );
        assert_eq!(*relayup_manager_journal_path(manager), 0);
        assert_eq!(
            relayup_manager_check(manager, current.as_ptr(), 1, &mut checked, &mut error),
            0
        );
        assert_eq!(checked.available, 1);
        relayup_check_result_free(&mut checked);

        let mut calls = 0u32;
        extern "C" fn progress(_done: u64, _total: u64, data: *mut c_void) {
            unsafe { *(data.cast::<u32>()) += 1 };
        }
        assert_eq!(
            relayup_manager_download_and_stage(
                manager,
                Some(progress),
                (&mut calls as *mut u32).cast(),
                &mut error,
            ),
            0,
            "{}",
            CStr::from_ptr(error.message).to_string_lossy()
        );
        assert!(calls > 0);
        assert_ne!(*relayup_manager_journal_path(manager), 0);
        assert_eq!(relayup_manager_state(manager), 6);
        relayup_manager_destroy(manager);
        relayup_error_free(&mut error);
    }
}

#[test]
fn old_options_struct_size_does_not_read_tail_fields() {
    let temp = tempfile::tempdir().unwrap();
    let work = CStringArg::new(temp.path());
    let product = CStringArg::new("legacy");
    let mut options: relayup_options = unsafe { std::mem::zeroed() };
    options.abi_version = 5;
    options.struct_size =
        std::mem::offset_of!(relayup_options, allow_untrusted_platform_signature) as u32;
    options.product = product.as_ptr();
    options.work_root = work.as_ptr();
    let root = CStringArg::new(temp.path());
    let mut provider: relayup_provider_options = unsafe { std::mem::zeroed() };
    provider.abi_version = 5;
    provider.struct_size = std::mem::offset_of!(relayup_provider_options, spki_pins) as u32;
    provider.kind = 0;
    provider.root = root.as_ptr();
    unsafe {
        let mut error: relayup_error = std::mem::zeroed();
        // provider is rejected first; the truncated options must pass ABI gating.
        let manager = relayup_manager_create(
            &options,
            &provider,
            CString::new("key").unwrap().as_ptr(),
            &mut error,
        );
        assert!(manager.is_null());
        // Both ABI gates pass; the invalid public key is reported by key parsing.
        assert_eq!(
            error.code,
            ErrorCode::SignatureInvalid as i32,
            "{}",
            CStr::from_ptr(error.message).to_string_lossy()
        );
        relayup_error_free(&mut error);
    }
}

#[test]
fn null_arguments_and_error_ownership_are_safe() {
    unsafe {
        let mut error: relayup_error = std::mem::zeroed();
        assert_eq!(
            relayup_manager_create(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                &mut error,
            ),
            std::ptr::null_mut()
        );
        assert_eq!(error.code, ErrorCode::InvalidManifest as i32);
        assert!(!error.message.is_null());
        relayup_error_free(&mut error);
        assert!(error.message.is_null());
        relayup_error_free(&mut error);
        relayup_check_result_free(std::ptr::null_mut());
        assert_eq!(relayup_manager_state(std::ptr::null()), 11);
        assert_eq!((*relayup_manager_journal_path(std::ptr::null())), 0);
    }
}
