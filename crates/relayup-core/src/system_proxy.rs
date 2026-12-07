/// Returns the proxy/PAC configuration for the current Windows user. This is
/// a read-only WinHTTP/IE query; it does not change system settings.
pub struct IeProxyConfig {
    pub proxy: String,
    pub bypass: String,
    pub auto_config_url: String,
    pub auto_detect: bool,
}

#[cfg(windows)]
pub fn current_user_ie_proxy() -> Option<IeProxyConfig> {
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpGetIEProxyConfigForCurrentUser, WINHTTP_CURRENT_USER_IE_PROXY_CONFIG,
    };

    unsafe {
        let mut config: WINHTTP_CURRENT_USER_IE_PROXY_CONFIG = std::mem::zeroed();
        if WinHttpGetIEProxyConfigForCurrentUser(&mut config) == 0 {
            return None;
        }
        Some(IeProxyConfig {
            proxy: take_pwstr(config.lpszProxy),
            bypass: take_pwstr(config.lpszProxyBypass),
            auto_config_url: take_pwstr(config.lpszAutoConfigUrl),
            auto_detect: config.fAutoDetect != 0,
        })
    }
}

#[cfg(windows)]
pub fn current_user_static_proxy() -> Option<(String, String)> {
    let config = current_user_ie_proxy()?;
    if config.proxy.is_empty() {
        None
    } else {
        Some((config.proxy, config.bypass))
    }
}

/// Resolves a target through the current user's PAC/WPAD configuration. The
/// returned proxy list is normally `host:port`, while `DIRECT` means no proxy.
/// This performs the same system script evaluation as WinHTTP; it does not
/// install a certificate or change proxy settings.
#[cfg(windows)]
pub fn resolve_auto_proxy(target_url: &str, config: &IeProxyConfig) -> Option<String> {
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpGetProxyForUrl, WinHttpOpen, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL, WINHTTP_AUTOPROXY_OPTIONS,
        WINHTTP_AUTO_DETECT_TYPE_DHCP, WINHTTP_AUTO_DETECT_TYPE_DNS_A, WINHTTP_PROXY_INFO,
    };

    if config.auto_config_url.is_empty() && !config.auto_detect {
        return None;
    }
    let agent: Vec<u16> = "relayup/1.0\0".encode_utf16().collect();
    let session = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return None;
    }
    let url: Vec<u16> = target_url
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let pac_url: Vec<u16> = config
        .auto_config_url
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut options: WINHTTP_AUTOPROXY_OPTIONS = unsafe { std::mem::zeroed() };
    if !config.auto_config_url.is_empty() {
        options.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
        options.lpszAutoConfigUrl = pac_url.as_ptr();
    } else {
        options.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
        options.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
    }
    // C++ passes the client token only for explicit proxy credentials; do not
    // silently perform integrated authentication while merely discovering a
    // PAC route.
    options.fAutoLogonIfChallenged = 0;
    let mut proxy: WINHTTP_PROXY_INFO = unsafe { std::mem::zeroed() };
    let resolved =
        unsafe { WinHttpGetProxyForUrl(session, url.as_ptr(), &mut options, &mut proxy) != 0 };
    let result = if resolved {
        // SAFETY: WinHttpGetProxyForUrl returned successfully and allocated
        // lpszProxy with GlobalAlloc; it remains valid until GlobalFree below.
        Some(unsafe { read_pwstr(proxy.lpszProxy) })
    } else {
        None
    };
    unsafe {
        if !proxy.lpszProxy.is_null() {
            windows_sys::Win32::Foundation::GlobalFree(proxy.lpszProxy.cast());
        }
        if !proxy.lpszProxyBypass.is_null() {
            windows_sys::Win32::Foundation::GlobalFree(proxy.lpszProxyBypass.cast());
        }
        WinHttpCloseHandle(session);
    }
    result.filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("DIRECT"))
}

#[cfg(windows)]
unsafe fn take_pwstr(value: *mut u16) -> String {
    use windows_sys::Win32::Foundation::GlobalFree;

    if value.is_null() {
        return String::new();
    }
    let text = read_pwstr(value);
    GlobalFree(value.cast());
    text
}

#[cfg(windows)]
unsafe fn read_pwstr(value: *mut u16) -> String {
    if value.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    while *value.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(value, length))
}

#[cfg(not(windows))]
pub fn current_user_ie_proxy() -> Option<IeProxyConfig> {
    None
}

#[cfg(not(windows))]
pub fn resolve_auto_proxy(_target_url: &str, _config: &IeProxyConfig) -> Option<String> {
    None
}

/// IE/WinHTTP may return either a single host:port or a per-scheme list such
/// as `http=...;https=...`. Select the entry for the target scheme.
pub fn select_proxy(value: &str, https: bool) -> String {
    let mut fallback = String::new();
    for item in value.split(';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some((scheme, proxy)) = item.split_once('=') {
            let scheme = scheme.trim();
            if scheme.eq_ignore_ascii_case(if https { "https" } else { "http" }) {
                return normalize_proxy(proxy.trim());
            }
        } else if fallback.is_empty() {
            fallback = item.to_string();
        }
    }
    normalize_proxy(&fallback)
}

fn normalize_proxy(value: &str) -> String {
    if value.contains("://") {
        value.to_string()
    } else {
        format!("http://{value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_per_scheme_windows_proxy() {
        assert_eq!(
            select_proxy("http=proxy-http:8080;https=proxy-https:8443", true),
            "http://proxy-https:8443"
        );
        assert_eq!(
            select_proxy("http=proxy-http:8080;https=proxy-https:8443", false),
            "http://proxy-http:8080"
        );
        assert_eq!(select_proxy("proxy:3128", true), "http://proxy:3128");
        assert_eq!(
            select_proxy("socks5://proxy:1080", true),
            "socks5://proxy:1080"
        );
    }
}
