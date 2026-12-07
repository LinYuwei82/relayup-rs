use crate::envelope::MAX_ENVELOPE_BYTES;
use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::safe_relative_path;
use crate::hash::sha256_file;
use crate::manifest::{Artifact, InstallMode, Manifest};
use crate::provider::{CancelToken, ManifestBundle, ProgressCallback, StageLimits, UpdateProvider};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ResumeMeta {
    #[serde(default)]
    url: String,
    #[serde(default)]
    etag: String,
    #[serde(default)]
    last_modified: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    total: u64,
}

struct DownloadPaths {
    part: PathBuf,
    meta: PathBuf,
    chunk: PathBuf,
}

/// HTTPS/HTTP feed. The manifest URL serves the v3 unified envelope.
/// Relative `artifact.url` and `artifact.mirrors` values are resolved against
/// the manifest URL, matching the file provider's "safe relative path" rule.
/// Absolute `https://` URLs are used as-is; absolute `http://` URLs are only
/// accepted for localhost.
/// Binary deltas use the same RLDP2 patch format as the file provider and are
/// applied streaming; unavailable or mismatching patches fall back to the full
/// artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyMode {
    Auto,
    Explicit,
    Direct,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub mode: ProxyMode,
    pub http_proxy: String,
    pub https_proxy: String,
    pub no_proxy: String,
    pub use_system_proxy: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            mode: ProxyMode::Auto,
            http_proxy: String::new(),
            https_proxy: String::new(),
            no_proxy: String::new(),
            use_system_proxy: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TlsPolicy {
    pub require_https: bool,
    pub allow_insecure_localhost: bool,
}

#[derive(Debug, Clone)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct HttpProviderOptions {
    pub manifest_url: String,
    pub manifest_urls: Vec<String>,
    pub cache_root: Option<PathBuf>,
    pub tls: TlsPolicy,
    pub extra_headers: Vec<HttpHeader>,
    pub max_attempts: u32,
    pub retry_delay: Duration,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_manifest_bytes: u64,
    pub proxy: ProxyConfig,
    pub spki_pins: Vec<String>,
}

impl Default for HttpProviderOptions {
    fn default() -> Self {
        Self {
            manifest_url: String::new(),
            manifest_urls: Vec::new(),
            cache_root: None,
            tls: TlsPolicy {
                require_https: true,
                allow_insecure_localhost: false,
            },
            extra_headers: Vec::new(),
            max_attempts: 4,
            retry_delay: Duration::from_millis(500),
            connect_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(120),
            max_manifest_bytes: MAX_ENVELOPE_BYTES,
            proxy: ProxyConfig::default(),
            spki_pins: Vec::new(),
        }
    }
}

pub struct HttpProvider {
    manifest_url: String,
    manifest_base_url: std::sync::RwLock<String>,
    options: HttpProviderOptions,
    direct_agent: ureq::Agent,
    proxy_agents: std::sync::Mutex<std::collections::HashMap<String, ureq::Agent>>,
}

impl HttpProvider {
    pub fn new(manifest_url: impl Into<String>) -> Result<Self> {
        Self::with_timeouts(
            manifest_url,
            Duration::from_secs(10),
            Duration::from_secs(60),
        )
    }

    /// Builds a provider with explicit connect/read timeouts. Tests use short
    /// timeouts to exercise the timeout fallback path without waiting a minute.
    pub fn with_timeouts(
        manifest_url: impl Into<String>,
        connect_timeout: Duration,
        read_timeout: Duration,
    ) -> Result<Self> {
        let manifest_url = manifest_url.into();
        let mut options = HttpProviderOptions {
            manifest_url: manifest_url.clone(),
            connect_timeout,
            request_timeout: read_timeout,
            ..HttpProviderOptions::default()
        };
        // `new`/`with_timeouts` are the explicit local-development convenience
        // entry point; structured production options must opt in separately.
        options.tls.allow_insecure_localhost = is_localhost_http(&manifest_url);
        Self::with_options(options)
    }

    pub fn with_options(options: HttpProviderOptions) -> Result<Self> {
        if options.manifest_url.trim().is_empty() && options.manifest_urls.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "provider",
                "no manifest URL configured",
            ));
        }
        crate::http_security::normalize_spki_pins(&options.spki_pins)?;
        let direct_agent = Self::build_agent(&options, None)?;
        let manifest_url = options.manifest_url.clone();
        Ok(Self {
            manifest_url: manifest_url.clone(),
            manifest_base_url: std::sync::RwLock::new(manifest_url),
            options,
            direct_agent,
            proxy_agents: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn build_agent(options: &HttpProviderOptions, proxy: Option<&str>) -> Result<ureq::Agent> {
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(options.connect_timeout)
            .timeout_read(options.request_timeout)
            .timeout(options.request_timeout)
            .redirects(5)
            .try_proxy_from_env(false);
        if let Some(proxy) = proxy.filter(|value| !value.trim().is_empty()) {
            let proxy = ureq::Proxy::new(proxy).map_err(|error| {
                Error::new(
                    ErrorCode::Unsupported,
                    "proxy",
                    format!("invalid proxy URL: {error}"),
                )
            })?;
            builder = builder.proxy(proxy);
        }
        if let Some(tls) = crate::http_security::tls_config_for_pins(&options.spki_pins)? {
            builder = builder.tls_config(tls);
        }
        Ok(builder.build())
    }

    fn proxy_for_url(&self, url: &str) -> Result<Option<String>> {
        let target = crate::http_security::parse_http_target(url)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, "http", "cannot parse target URL"))?;
        let config = &self.options.proxy;
        if config.mode == ProxyMode::Direct {
            return Ok(None);
        }
        let env_no_proxy = || {
            std::env::var("no_proxy")
                .or_else(|_| std::env::var("NO_PROXY"))
                .unwrap_or_default()
        };
        let system = if config.mode == ProxyMode::Auto && config.use_system_proxy {
            crate::system_proxy::current_user_ie_proxy()
        } else {
            None
        };
        let no_proxy = if !config.no_proxy.is_empty() || config.mode == ProxyMode::Explicit {
            // Explicit mode is authoritative: unlike Auto it does not merge
            // process environment or Windows bypass settings.
            config.no_proxy.clone()
        } else {
            let environment = env_no_proxy();
            if environment.is_empty() {
                system
                    .as_ref()
                    .map(|settings| settings.bypass.clone())
                    .unwrap_or_default()
            } else {
                environment
            }
        };
        if crate::http_security::no_proxy_matches(&no_proxy, &target.host, target.port) {
            return Ok(None);
        }
        let value = if config.mode == ProxyMode::Explicit {
            if target.scheme == "https" {
                &config.https_proxy
            } else {
                &config.http_proxy
            }
            .clone()
        } else if target.scheme == "https" {
            if !config.https_proxy.is_empty() {
                config.https_proxy.clone()
            } else {
                let environment =
                    env_first(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]);
                if environment.is_empty() {
                    system
                        .as_ref()
                        .map(|settings| crate::system_proxy::select_proxy(&settings.proxy, true))
                        .filter(|proxy| !proxy.is_empty())
                        .or_else(|| {
                            system.as_ref().and_then(|settings| {
                                crate::system_proxy::resolve_auto_proxy(url, settings)
                                    .map(|proxy| crate::system_proxy::select_proxy(&proxy, true))
                            })
                        })
                        .unwrap_or_default()
                } else {
                    environment
                }
            }
        } else if !config.http_proxy.is_empty() {
            config.http_proxy.clone()
        } else {
            let environment = env_first(&["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]);
            if environment.is_empty() {
                system
                    .as_ref()
                    .map(|settings| crate::system_proxy::select_proxy(&settings.proxy, false))
                    .filter(|proxy| !proxy.is_empty())
                    .or_else(|| {
                        system.as_ref().and_then(|settings| {
                            crate::system_proxy::resolve_auto_proxy(url, settings)
                                .map(|proxy| crate::system_proxy::select_proxy(&proxy, false))
                        })
                    })
                    .unwrap_or_default()
            } else {
                environment
            }
        };
        if value.is_empty() {
            // Auto uses explicit fields, environment variables and (on Windows)
            // current-user IE/WinHTTP static or PAC/WPAD settings. On other
            // platforms there is no equivalent per-user system proxy query.
            Ok(None)
        } else {
            Ok(Some(value))
        }
    }

    fn agent_for_url(&self, url: &str) -> Result<ureq::Agent> {
        let Some(proxy) = self.proxy_for_url(url)? else {
            return Ok(self.direct_agent.clone());
        };
        if let Some(agent) = self
            .proxy_agents
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&proxy)
        {
            return Ok(agent.clone());
        }
        let agent = Self::build_agent(&self.options, Some(&proxy))?;
        self.proxy_agents
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(proxy, agent.clone());
        Ok(agent)
    }

    pub fn manifest_url(&self) -> &str {
        &self.manifest_url
    }

    fn resolve(&self, relative: &str) -> Result<String> {
        if let Some(url) = absolute_url(relative)? {
            return Ok(url);
        }
        safe_relative_path(relative)?;
        let base = self
            .manifest_base_url
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let base = base
            .rsplit_once('/')
            .map(|(base, _)| base)
            .unwrap_or(base.as_str());
        Ok(format!("{base}/{}", relative.trim_start_matches('/')))
    }

    fn fetch_once(
        &self,
        url: &str,
        range: Option<u64>,
        if_range: Option<&str>,
    ) -> Result<ureq::Response> {
        validate_http_url(url, &self.options.tls, "http")?;
        let agent = self.agent_for_url(url)?;
        let mut request = agent.get(url);
        for header in &self.options.extra_headers {
            if !header.name.trim().is_empty() {
                request = request.set(&header.name, &header.value);
            }
        }
        if let Some(offset) = range {
            request = request.set("Range", &format!("bytes={offset}-"));
        }
        if let Some(value) = if_range.filter(|value| !value.is_empty()) {
            request = request.set("If-Range", value);
        }
        match request.call() {
            Ok(response) => Ok(response),
            Err(ureq::Error::Status(416, response)) => Ok(response),
            Err(error) => Err(http_error(url, error)),
        }
    }

    /// 小响应体（manifest / 签名）走与 C++ 相同的重试预算：
    /// 请求失败与响应体读取失败共用 MAX_ATTEMPTS。
    fn fetch_body(&self, url: &str, max_bytes: u64, token: &CancelToken) -> Result<Vec<u8>> {
        let max_attempts = self.options.max_attempts.max(1);
        let mut attempt = 0;
        loop {
            token.check("check")?;
            attempt += 1;
            let result = self
                .fetch_once(url, None, None)
                .and_then(|response| self.read_capped(response, max_bytes, token));
            match result {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    if error.code == ErrorCode::Cancelled || terminal_error(&error) {
                        return Err(error);
                    }
                    if error.retryable && attempt < max_attempts {
                        sleep_cancellable(self.retry_delay(attempt), token)?;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }

    fn retry_delay(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(4);
        self.options
            .retry_delay
            .saturating_mul(1u32 << shift)
            .min(Duration::from_secs(8))
    }

    fn read_capped(
        &self,
        response: ureq::Response,
        max_bytes: u64,
        token: &CancelToken,
    ) -> Result<Vec<u8>> {
        if let Some(length) = response
            .header("content-length")
            .and_then(|value| value.parse::<u64>().ok())
        {
            if length > max_bytes {
                return Err(Error::new(
                    ErrorCode::InvalidManifest,
                    "http",
                    format!("response is {length} bytes, limit is {max_bytes}"),
                ));
            }
        }
        let mut reader = response.into_reader().take(max_bytes + 1);
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 16 * 1024];
        loop {
            token.check("check")?;
            let read = reader.read(&mut buffer).map_err(|error| {
                Error::new(
                    ErrorCode::Network,
                    "http",
                    format!("failed to read response body: {error}"),
                )
                .retryable()
            })?;
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
        if bytes.len() as u64 > max_bytes {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "http",
                format!("response exceeds {max_bytes} bytes"),
            ));
        }
        Ok(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn download(
        &self,
        url: &str,
        destination: &Path,
        expected_size: u64,
        expected_sha256: Option<&str>,
        max_bytes: u64,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<()> {
        token.check("download")?;
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        let paths = self.download_paths(url, destination, expected_sha256);
        let part = paths.part;
        let meta_path = paths.meta;
        let chunk = paths.chunk;
        let mut meta = self.load_resume_meta(&meta_path, url, expected_sha256);
        let mut offset = fs::metadata(&part).map(|value| value.len()).unwrap_or(0);
        if offset > 0
            && (meta.url.is_empty()
                || (expected_size > 0 && offset > expected_size)
                || (meta.total > 0 && offset > meta.total))
        {
            let _ = fs::remove_file(&part);
            let _ = fs::remove_file(&meta_path);
            offset = 0;
        }
        if offset == 0 {
            let _ = fs::remove_file(&part);
            let _ = fs::remove_file(&meta_path);
            offset = 0;
            meta = ResumeMeta::default();
        }
        let limit = if expected_size == 0 {
            max_bytes
        } else {
            expected_size.min(max_bytes)
        };

        let max_attempts = self.options.max_attempts.max(1);
        let mut failures = 0u32;
        loop {
            token.check("download")?;
            let previous = offset;
            progress(offset, meta.total.max(expected_size));
            let if_range = if !meta.etag.is_empty() {
                Some(meta.etag.as_str())
            } else if !meta.last_modified.is_empty() {
                Some(meta.last_modified.as_str())
            } else {
                None
            };
            let response = match self.fetch_once(url, (offset > 0).then_some(offset), if_range) {
                Ok(response) => response,
                Err(error) => {
                    if error.code == ErrorCode::Cancelled || terminal_error(&error) {
                        return Err(error);
                    }
                    if failures + 1 < max_attempts && error.retryable {
                        failures += 1;
                        sleep_cancellable(self.retry_delay(failures), token)?;
                        continue;
                    }
                    return Err(error);
                }
            };
            let status = response.status();
            if status == 407 {
                return Err(proxy_auth_error(url));
            }
            if status == 416 {
                discard_partial(&part, &meta_path, &chunk);
                offset = 0;
                meta = ResumeMeta::default();
                if failures + 1 >= max_attempts {
                    return Err(Error::new(
                        ErrorCode::HttpStatus,
                        "download",
                        "server rejected the resume range with HTTP 416",
                    ));
                }
                failures += 1;
                sleep_cancellable(self.retry_delay(failures), token)?;
                continue;
            }
            if status != 200 && status != 206 {
                let error = http_error(url, ureq::Error::Status(status, response));
                if error.code == ErrorCode::Cancelled || terminal_error(&error) {
                    return Err(error);
                }
                if failures + 1 < max_attempts && error.retryable {
                    failures += 1;
                    sleep_cancellable(self.retry_delay(failures), token)?;
                    continue;
                }
                return Err(error);
            }
            let declared_length = response
                .header("content-length")
                .and_then(|value| value.trim().parse::<u64>().ok());
            let etag = response.header("etag").unwrap_or("").trim().to_string();
            let last_modified = response
                .header("last-modified")
                .unwrap_or("")
                .trim()
                .to_string();
            let content_range = response.header("content-range").unwrap_or("").to_string();
            let mut file = fs::File::create(&chunk)?;
            let mut received = 0u64;
            let total = if status == 206 {
                parse_content_range(&content_range)
                    .and_then(|range| range.total)
                    .unwrap_or(meta.total)
            } else {
                declared_length.unwrap_or(0)
            };
            let copy_result = copy_body(
                &mut response.into_reader(),
                &mut file,
                &mut received,
                if status == 206 {
                    limit.saturating_sub(offset)
                } else {
                    limit
                },
                token,
                &|done| {
                    progress(
                        if status == 206 { offset + done } else { done },
                        total.max(expected_size),
                    )
                },
            );
            let _ = file.sync_all();
            drop(file);
            if let Err(error) = copy_result {
                if error.code == ErrorCode::Cancelled {
                    let _ = fs::remove_file(&chunk);
                    return Err(error);
                }
                // A truncated response still contains valid prefix bytes.
                // Preserve them and the response validators so the next attempt
                // can resume instead of silently restarting from zero.
                if received > 0 && error.retryable {
                    if status == 206 {
                        let range = parse_content_range(&content_range);
                        if range.as_ref().map(|value| value.start) == Some(offset) {
                            append_file(&chunk, &part)?;
                        } else {
                            discard_partial(&part, &meta_path, &chunk);
                            meta = ResumeMeta::default();
                        }
                    } else {
                        let _ = fs::remove_file(&part);
                        fs::rename(&chunk, &part)?;
                        meta.total = declared_length.unwrap_or(0);
                    }
                    let _ = fs::remove_file(&chunk);
                    offset = fs::metadata(&part).map(|value| value.len()).unwrap_or(0);
                    meta.url = url.to_string();
                    meta.sha256 = expected_sha256.unwrap_or("").to_string();
                    if !etag.is_empty() {
                        meta.etag = etag;
                    }
                    if !last_modified.is_empty() {
                        meta.last_modified = last_modified;
                    }
                    if let Some(total) =
                        parse_content_range(&content_range).and_then(|range| range.total)
                    {
                        meta.total = total;
                    }
                    write_resume_meta(&meta_path, &meta)?;
                } else {
                    let _ = fs::remove_file(&chunk);
                }
                if failures + 1 < max_attempts && error.retryable {
                    failures += 1;
                    sleep_cancellable(self.retry_delay(failures), token)?;
                    continue;
                }
                return Err(error);
            }

            if status == 206 {
                let range = parse_content_range(&content_range);
                if range.as_ref().map(|value| value.start) != Some(offset) {
                    discard_partial(&part, &meta_path, &chunk);
                    offset = 0;
                    meta = ResumeMeta::default();
                    if failures + 1 >= max_attempts {
                        return Err(Error::new(
                            ErrorCode::HttpStatus,
                            "download",
                            format!(
                                "Content-Range does not match requested offset {offset}: {content_range}"
                            ),
                        ));
                    }
                    failures += 1;
                    if failures + 1 >= max_attempts {
                        return Err(Error::new(
                            ErrorCode::HttpStatus,
                            "download",
                            "server repeatedly returned an invalid Content-Range",
                        ));
                    }
                    sleep_cancellable(self.retry_delay(failures), token)?;
                    continue;
                }
                append_file(&chunk, &part)?;
                if let Some(total) = range.and_then(|value| value.total) {
                    meta.total = total;
                }
            } else {
                let _ = fs::remove_file(&part);
                fs::rename(&chunk, &part)?;
                meta.total = declared_length.unwrap_or(0);
                meta.etag.clear();
                meta.last_modified.clear();
            }
            let _ = fs::remove_file(&chunk);
            offset = fs::metadata(&part)?.len();
            meta.url = url.to_string();
            meta.sha256 = expected_sha256.unwrap_or("").to_string();
            if !etag.is_empty() {
                meta.etag = etag;
            }
            if !last_modified.is_empty() {
                meta.last_modified = last_modified;
            }
            if meta.total == 0 && expected_size > 0 {
                meta.total = expected_size;
            }
            write_resume_meta(&meta_path, &meta)?;
            progress(offset, meta.total.max(expected_size));

            if expected_size > 0 && offset > expected_size {
                discard_partial(&part, &meta_path, &chunk);
                return Err(Error::new(
                    ErrorCode::HashMismatch,
                    "download",
                    "downloaded artifact exceeds the manifest size",
                ));
            }
            if meta.total > 0 && offset > meta.total {
                discard_partial(&part, &meta_path, &chunk);
                return Err(Error::new(
                    ErrorCode::HashMismatch,
                    "download",
                    "downloaded artifact exceeds the server size",
                ));
            }
            let short_response = declared_length.is_some_and(|length| received < length);
            if meta.total == 0 {
                // No total length: completion is established by a clean EOF and
                // the manifest size/hash checks below.
            } else if offset < meta.total {
                if received == 0 || short_response || offset == previous {
                    if failures + 1 >= max_attempts {
                        return Err(Error::new(
                            ErrorCode::Network,
                            "download",
                            if short_response {
                                "response was shorter than Content-Length"
                            } else {
                                "download made no progress"
                            },
                        )
                        .retryable());
                    }
                    failures += 1;
                    sleep_cancellable(self.retry_delay(failures), token)?;
                    continue;
                }
                failures = 0;
                continue;
            }

            token.check("verify")?;
            let actual_size = fs::metadata(&part)?.len();
            if expected_size != 0 && actual_size != expected_size {
                discard_partial(&part, &meta_path, &chunk);
                return Err(Error::new(
                    ErrorCode::HashMismatch,
                    "http",
                    format!(
                        "downloaded {actual_size} bytes, expected {expected_size}: {}",
                        redact_url_for_log(url)
                    ),
                ));
            }
            if let Some(expected) = expected_sha256 {
                token.check("verify")?;
                let actual = sha256_file(&part)?;
                if actual != expected {
                    discard_partial(&part, &meta_path, &chunk);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "http",
                        format!(
                            "downloaded hash {actual}, expected {expected}: {}",
                            redact_url_for_log(url)
                        ),
                    ));
                }
            }
            let _ = fs::remove_file(&meta_path);
            fs::rename(&part, destination)?;
            return Ok(());
        }
    }

    fn download_paths(&self, url: &str, destination: &Path, sha256: Option<&str>) -> DownloadPaths {
        if let Some(root) = &self.options.cache_root {
            let filename = url
                .split(['/', '?'])
                .nth_back(0)
                .filter(|name| !name.is_empty())
                .unwrap_or("artifact.bin");
            let stem = format!(
                "{}-{}",
                sha256
                    .unwrap_or("unknown")
                    .chars()
                    .take(16)
                    .collect::<String>(),
                filename
            );
            return DownloadPaths {
                part: root.join(format!("{stem}.part")),
                meta: root.join(format!("{stem}.meta.json")),
                chunk: root.join(format!("{stem}.chunk")),
            };
        }
        let part = part_path(destination);
        let mut meta = part.clone().into_os_string();
        meta.push(".meta.json");
        let mut chunk = part.clone().into_os_string();
        chunk.push(".chunk");
        DownloadPaths {
            part,
            meta: PathBuf::from(meta),
            chunk: PathBuf::from(chunk),
        }
    }

    fn load_resume_meta(&self, path: &Path, url: &str, sha256: Option<&str>) -> ResumeMeta {
        let Ok(bytes) = fs::read(path) else {
            return ResumeMeta::default();
        };
        let Ok(meta) = serde_json::from_slice::<ResumeMeta>(&bytes) else {
            return ResumeMeta::default();
        };
        if meta.url != url || meta.sha256 != sha256.unwrap_or("") {
            ResumeMeta::default()
        } else {
            meta
        }
    }

    fn fetch_archive(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<PathBuf> {
        let archive_name = Path::new(&artifact.url)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("payload.tar");
        let archive_path = staging_root.join(format!("archive-{archive_name}"));
        let destination = staging_root.join("payload");
        let mut last_error = None;
        for url in self.artifact_urls(artifact)? {
            token.check("download")?;
            match self.download(
                &url,
                &archive_path,
                artifact.size,
                None,
                limits.max_bytes,
                token,
                progress,
            ) {
                Ok(()) => {
                    token.check("stage")?;
                    crate::fsutil::remove_any(&destination)?;
                    crate::archive::unpack(
                        &archive_path,
                        &destination,
                        limits.max_bytes,
                        limits.max_files,
                        artifact.expanded_size,
                    )?;
                    token.check("verify")?;
                    let actual = crate::hash::sha256_tree(&destination)?;
                    if actual != artifact.sha256 {
                        let _ = crate::fsutil::remove_any(&destination);
                        last_error = Some(Error::new(
                            ErrorCode::HashMismatch,
                            "stage",
                            format!(
                                "expanded tree hash mismatch: expected {}, got {}",
                                artifact.sha256, actual
                            ),
                        ));
                        continue;
                    }
                    return Ok(destination);
                }
                Err(error) => {
                    if error.code == ErrorCode::Cancelled || terminal_error(&error) {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "stage",
                "no HTTP artifact URL available",
            )
        }))
    }

    fn stage_from_http(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<PathBuf> {
        token.check("download")?;
        fs::create_dir_all(staging_root)?;
        if artifact.archive {
            return self.fetch_archive(artifact, staging_root, limits, token, progress);
        }
        if artifact.install_mode != InstallMode::File {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "stage",
                "HTTP tree payloads must be published as an archive",
            ));
        }
        let destination = staging_root.join("payload");
        let mut last_error = None;
        for url in self.artifact_urls(artifact)? {
            token.check("download")?;
            match self.download(
                &url,
                &destination,
                artifact.size,
                Some(&artifact.sha256),
                limits.max_bytes,
                token,
                progress,
            ) {
                Ok(()) => {
                    token.check("verify")?;
                    // HTTP does not carry Unix modes; a file payload is the
                    // executable that will be relaunched, so make it runnable.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let permissions = fs::metadata(&destination)?.permissions();
                        fs::set_permissions(
                            &destination,
                            fs::Permissions::from_mode(permissions.mode() | 0o111),
                        )?;
                    }
                    return Ok(destination);
                }
                Err(error) => {
                    if error.code == ErrorCode::Cancelled || terminal_error(&error) {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "stage",
                "no HTTP artifact URL available",
            )
        }))
    }

    fn artifact_urls(&self, artifact: &Artifact) -> Result<Vec<String>> {
        let mut urls = Vec::new();
        let mut push = |relative: &str| -> Result<()> {
            if relative.trim().is_empty() {
                return Ok(());
            }
            let url = self.resolve(relative)?;
            if !urls.contains(&url) {
                urls.push(url);
            }
            Ok(())
        };
        push(&artifact.url)?;
        for mirror in &artifact.mirrors {
            push(mirror)?;
        }
        if urls.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "stage",
                "artifact has no URL or mirror",
            ));
        }
        Ok(urls)
    }

    fn stage_delta_from_http(
        &self,
        artifact: &Artifact,
        base: &Path,
        staging_root: &Path,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<Option<PathBuf>> {
        if artifact.install_mode != InstallMode::File
            || artifact.deltas.is_empty()
            || !base.is_file()
        {
            return Ok(None);
        }
        let base_hash = match sha256_file(base) {
            Ok(hash) => hash,
            Err(_) => return Ok(None),
        };
        for (index, delta) in artifact.deltas.iter().enumerate() {
            if !delta.format.is_empty() && delta.format != "rldp2" {
                continue;
            }
            if delta.from_sha256 != base_hash || delta.to_sha256 != artifact.sha256 {
                continue;
            }
            let url = match self.resolve(&delta.url) {
                Ok(url) => url,
                Err(_) => continue,
            };
            let patch_path = staging_root.join(format!("delta-{index}.rldp2"));
            if let Err(error) = self.download(
                &url,
                &patch_path,
                delta.size,
                None,
                limits.max_bytes,
                token,
                progress,
            ) {
                if error.code == ErrorCode::Cancelled {
                    return Err(error);
                }
                let _ = fs::remove_file(&patch_path);
                continue;
            }
            token.check("verify")?;
            let destination = staging_root.join("payload");
            let _ = crate::fsutil::remove_any(&destination);
            match crate::delta::apply_file(base, &patch_path, &destination, limits.max_bytes) {
                Ok(()) => {
                    let actual = sha256_file(&destination)?;
                    if actual != artifact.sha256 {
                        let _ = crate::fsutil::remove_any(&destination);
                        let _ = fs::remove_file(&patch_path);
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let permissions = fs::metadata(&destination)?.permissions();
                        fs::set_permissions(
                            &destination,
                            fs::Permissions::from_mode(permissions.mode() | 0o111),
                        )?;
                    }
                    let _ = fs::remove_file(&patch_path);
                    return Ok(Some(destination));
                }
                Err(_) => {
                    let _ = crate::fsutil::remove_any(&destination);
                    let _ = fs::remove_file(&patch_path);
                }
            }
        }
        Ok(None)
    }
}

impl UpdateProvider for HttpProvider {
    fn fetch_manifest(&self) -> Result<ManifestBundle> {
        self.fetch_manifest_with_context(&CancelToken::new())
    }

    fn fetch_manifest_with_context(&self, token: &CancelToken) -> Result<ManifestBundle> {
        let mut candidates = Vec::new();
        for url in
            std::iter::once(&self.options.manifest_url).chain(self.options.manifest_urls.iter())
        {
            if !url.trim().is_empty() && !candidates.contains(url) {
                candidates.push(url.clone());
            }
        }
        if candidates.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "check",
                "no manifest URL configured",
            ));
        }
        let mut last_error = Error::new(
            ErrorCode::InvalidManifest,
            "check",
            "no usable manifest URL",
        );
        for url in candidates {
            token.check("check")?;
            if let Err(error) = validate_http_url(&url, &self.options.tls, "check") {
                last_error = error;
                continue;
            }
            let result = self
                .fetch_body(&url, self.options.max_manifest_bytes, token)
                .and_then(|envelope_text| {
                    let envelope = crate::envelope::parse_envelope(&envelope_text)?;
                    let manifest = Manifest::parse(&envelope.payload)?;
                    manifest.validate()?;
                    Ok(ManifestBundle {
                        raw: envelope.payload,
                        manifest,
                        signature: envelope.signature_b64,
                        key_id: envelope.key_id,
                    })
                });
            match result {
                Ok(bundle) => {
                    *self
                        .manifest_base_url
                        .write()
                        .unwrap_or_else(|error| error.into_inner()) = url;
                    return Ok(bundle);
                }
                Err(error) => {
                    if error.code == ErrorCode::Cancelled || terminal_error(&error) {
                        return Err(error);
                    }
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }

    fn stage_delta(
        &self,
        artifact: &Artifact,
        base: &Path,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<Option<PathBuf>> {
        self.stage_delta_with_context(
            artifact,
            base,
            staging_root,
            limits,
            &CancelToken::new(),
            &crate::provider::noop_progress(),
        )
    }

    fn stage_delta_with_context(
        &self,
        artifact: &Artifact,
        base: &Path,
        staging_root: &Path,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<Option<PathBuf>> {
        token.check("download")?;
        fs::create_dir_all(staging_root)?;
        self.stage_delta_from_http(artifact, base, staging_root, limits, token, progress)
    }

    fn stage_artifact(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
    ) -> Result<PathBuf> {
        self.stage_artifact_with_context(
            artifact,
            staging_root,
            limits,
            &CancelToken::new(),
            &crate::provider::noop_progress(),
        )
    }

    fn stage_artifact_with_context(
        &self,
        artifact: &Artifact,
        staging_root: &Path,
        limits: StageLimits,
        token: &CancelToken,
        progress: &ProgressCallback,
    ) -> Result<PathBuf> {
        self.stage_from_http(artifact, staging_root, limits, token, progress)
    }
}

fn absolute_url(value: &str) -> Result<Option<String>> {
    let lower = value.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Ok(None);
    }
    let parsed = url::Url::parse(value).map_err(|error| {
        Error::new(
            ErrorCode::InvalidManifest,
            "provider",
            format!("invalid absolute URL {value}: {error}"),
        )
    })?;
    match parsed.scheme() {
        "https" => Ok(Some(value.to_string())),
        "http" => match parsed.host_str() {
            Some("localhost") | Some("127.0.0.1") => Ok(Some(value.to_string())),
            Some(host) => Err(Error::new(
                ErrorCode::InvalidManifest,
                "provider",
                format!(
                    "http URL is only allowed for localhost or 127.0.0.1, got host {host}: {value}"
                ),
            )),
            None => Err(Error::new(
                ErrorCode::InvalidManifest,
                "provider",
                format!("http URL has no host: {value}"),
            )),
        },
        scheme => Err(Error::new(
            ErrorCode::InvalidManifest,
            "provider",
            format!("unsupported URL scheme {scheme}: {value}"),
        )),
    }
}

fn part_path(destination: &Path) -> PathBuf {
    let mut value = destination.as_os_str().to_os_string();
    value.push(".part");
    PathBuf::from(value)
}

fn append_file(chunk: &Path, part: &Path) -> Result<()> {
    let mut input = fs::File::open(chunk)?;
    let mut output = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(part)?;
    std::io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    Ok(())
}

fn discard_partial(part: &Path, meta: &Path, chunk: &Path) {
    let _ = fs::remove_file(chunk);
    let _ = fs::remove_file(part);
    let _ = fs::remove_file(meta);
}

fn write_resume_meta(path: &Path, meta: &ResumeMeta) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(meta)
        .map_err(|error| Error::new(ErrorCode::Internal, "http", error.to_string()))?;
    crate::fsutil::write_atomic(path, &bytes)
}

#[derive(Debug)]
struct ContentRange {
    start: u64,
    total: Option<u64>,
}

fn parse_content_range(value: &str) -> Option<ContentRange> {
    let text = value.trim();
    let rest = text
        .strip_prefix("bytes ")
        .or_else(|| text.strip_prefix("Bytes "))?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = end.parse::<u64>().ok()?;
    if end < start {
        return None;
    }
    let total = if total == "*" {
        None
    } else {
        Some(total.parse::<u64>().ok()?)
    };
    Some(ContentRange { start, total })
}

fn env_first(names: &[&str]) -> String {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            if !value.trim().is_empty() {
                return value;
            }
        }
    }
    String::new()
}

fn terminal_error(error: &Error) -> bool {
    matches!(
        error.code,
        ErrorCode::PinMismatch | ErrorCode::ProxyAuthRequired
    )
}

fn proxy_auth_error(url: &str) -> Error {
    Error::new(
        ErrorCode::ProxyAuthRequired,
        "http",
        format!(
            "proxy authentication required (HTTP 407) for {}",
            redact_url_for_log(url)
        ),
    )
}

fn is_localhost_http(url: &str) -> bool {
    crate::http_security::parse_http_target(url).is_some_and(|target| {
        target.scheme == "http" && matches!(target.host.as_str(), "localhost" | "127.0.0.1" | "::1")
    })
}

fn validate_http_url(url: &str, policy: &TlsPolicy, stage: &str) -> Result<()> {
    let target = crate::http_security::parse_http_target(url).ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidManifest,
            stage,
            format!(
                "only absolute http/https URLs are supported: {}",
                redact_url_for_log(url)
            ),
        )
    })?;
    if target.scheme == "https" || !policy.require_https {
        return Ok(());
    }
    if policy.allow_insecure_localhost
        && matches!(target.host.as_str(), "localhost" | "127.0.0.1" | "::1")
    {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::Network,
        stage,
        format!(
            "HTTPS is required; only localhost may use HTTP: {}",
            redact_url_for_log(url)
        ),
    ))
}

fn copy_body(
    reader: &mut dyn Read,
    file: &mut fs::File,
    written: &mut u64,
    limit: u64,
    token: &CancelToken,
    progress: &dyn Fn(u64),
) -> Result<()> {
    let mut buffer = [0u8; 64 * 1024];
    loop {
        token.check("download")?;
        let read = reader.read(&mut buffer).map_err(|error| {
            Error::new(
                ErrorCode::Network,
                "http",
                format!("download interrupted: {error}"),
            )
            .retryable()
        })?;
        if read == 0 {
            return Ok(());
        }
        *written = written.saturating_add(read as u64);
        if *written > limit {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "http",
                format!("download exceeds {limit} bytes"),
            ));
        }
        file.write_all(&buffer[..read]).map_err(|error| {
            let code = if error.raw_os_error() == Some(28) {
                ErrorCode::DiskFull
            } else {
                ErrorCode::Internal
            };
            Error::new(code, "http", format!("failed to write download: {error}"))
        })?;
        progress(*written);
    }
}

fn sleep_cancellable(duration: Duration, token: &CancelToken) -> Result<()> {
    let deadline = std::time::Instant::now() + duration;
    loop {
        token.check("http")?;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429 | 500..=599)
}

fn certificate_error_detail(error: &ureq::Error) -> Option<String> {
    let ureq::Error::Transport(transport) = error else {
        return None;
    };
    let mut detail = transport.to_string();
    let mut source = std::error::Error::source(transport);
    while let Some(cause) = source {
        if !detail.is_empty() {
            detail.push_str(": ");
        }
        detail.push_str(&cause.to_string());
        source = cause.source();
    }
    let lower = detail.to_ascii_lowercase();
    const MARKERS: [&str; 5] = [
        "certificate",
        "unknownissuer",
        "invalid peer",
        "self-signed",
        "self signed",
    ];
    if MARKERS.iter().any(|marker| lower.contains(marker)) {
        Some(detail)
    } else {
        None
    }
}

fn redact_url_for_log(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return "<invalid-url>".to_string();
    };
    let authority_start = scheme_end + 3;
    let authority_end = url[authority_start..]
        .find(['/', '?', '#'])
        .map(|index| authority_start + index)
        .unwrap_or(url.len());
    let authority = &url[authority_start..authority_end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let path = &url[authority_end..];
    let path = path.split(['?', '#']).next().unwrap_or(path);
    format!("{}://{host}{path}", &url[..scheme_end])
}

fn pin_mismatch_error(url: &str, detail: &str) -> Option<Error> {
    detail
        .contains(crate::http_security::PIN_ERROR_MARKER)
        .then(|| {
            Error::new(
                ErrorCode::PinMismatch,
                "http",
                format!("SPKI pin mismatch for {}", redact_url_for_log(url)),
            )
        })
}

fn http_error(url: &str, error: ureq::Error) -> Error {
    if let Some(error) = pin_mismatch_error(url, &error.to_string()) {
        return error;
    }
    if let Some(detail) = certificate_error_detail(&error) {
        return Error::new(
            ErrorCode::Security,
            "http",
            format!(
                "TLS certificate verification failed: {detail} ({})",
                redact_url_for_log(url)
            ),
        );
    }
    match error {
        ureq::Error::Status(status, _) => {
            if status == 407 {
                return proxy_auth_error(url);
            }
            let mut error = Error::new(
                ErrorCode::HttpStatus,
                "http",
                format!("HTTP {status} for {}", redact_url_for_log(url)),
            );
            error.retryable = is_retryable_status(status);
            error
        }
        ureq::Error::Transport(transport) => Error::new(
            ErrorCode::Network,
            "http",
            format!("request to {} failed: {transport}", redact_url_for_log(url)),
        )
        .retryable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> HttpProvider {
        HttpProvider::with_options(HttpProviderOptions {
            manifest_url: "https://dl.example.com/feed/manifest.json".into(),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn absolute_https_url_is_used_as_is() {
        assert_eq!(
            provider()
                .resolve("https://cdn.example.com/app.bin")
                .unwrap(),
            "https://cdn.example.com/app.bin"
        );
    }

    #[test]
    fn url_logging_removes_userinfo_query_and_fragment_secrets() {
        assert_eq!(
            redact_url_for_log(
                "https://user:secret@dl.example.com/feed/manifest.json?token=abc#fragment"
            ),
            "https://dl.example.com/feed/manifest.json"
        );
        assert_eq!(
            redact_url_for_log("http://127.0.0.1:8080/payload.bin?signature=secret"),
            "http://127.0.0.1:8080/payload.bin"
        );
    }

    #[test]
    fn pin_mismatch_maps_to_terminal_pin_error_before_tls_classification() {
        let mapped = pin_mismatch_error(
            "https://dl.example.com/manifest.json",
            &format!(
                "certificate failed: {}",
                crate::http_security::PIN_ERROR_MARKER
            ),
        )
        .unwrap();
        assert_eq!(mapped.code, ErrorCode::PinMismatch);
        assert!(!mapped.retryable);
        assert!(terminal_error(&mapped));
        assert!(pin_mismatch_error("https://dl.example.com", "unknown issuer").is_none());
    }

    #[test]
    fn retryable_status_matches_cpp_set() {
        for status in [408, 425, 429, 500, 502, 599] {
            assert!(is_retryable_status(status), "{status}");
        }
        for status in [400, 404, 416, 499, 600] {
            assert!(!is_retryable_status(status), "{status}");
        }
    }

    #[test]
    fn structured_tls_options_fail_closed_for_localhost_http_by_default() {
        let provider = HttpProvider::with_options(HttpProviderOptions {
            manifest_url: "http://127.0.0.1:8080/feed/manifest.json".into(),
            ..Default::default()
        })
        .unwrap();
        let error = provider.fetch_manifest().unwrap_err();
        assert_eq!(error.code, ErrorCode::Network);
        assert!(error.message.contains("HTTPS is required"));
        let convenience = HttpProvider::new("http://127.0.0.1:8080/feed/manifest.json").unwrap();
        assert!(convenience.options.tls.allow_insecure_localhost);
    }

    #[test]
    fn absolute_localhost_http_url_is_allowed() {
        assert_eq!(
            provider().resolve("http://127.0.0.1:8080/app.bin").unwrap(),
            "http://127.0.0.1:8080/app.bin"
        );
        assert_eq!(
            provider().resolve("http://localhost/app.bin").unwrap(),
            "http://localhost/app.bin"
        );
    }

    #[test]
    fn absolute_non_localhost_http_url_is_rejected() {
        for url in [
            "http://example.com/app.bin",
            "http://localhost.evil.com/app.bin",
        ] {
            let error = provider().resolve(url).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidManifest);
            assert!(
                error.message.contains("localhost or 127.0.0.1"),
                "unexpected message: {}",
                error.message
            );
        }
    }

    #[test]
    fn relative_url_is_resolved_against_the_feed() {
        assert_eq!(
            provider().resolve("app.bin").unwrap(),
            "https://dl.example.com/feed/app.bin"
        );
        assert_eq!(
            provider().resolve("sub/app.bin").unwrap(),
            "https://dl.example.com/feed/sub/app.bin"
        );
    }
}
