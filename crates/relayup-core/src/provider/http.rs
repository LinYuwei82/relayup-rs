use crate::envelope::MAX_ENVELOPE_BYTES;
use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::safe_relative_path;
use crate::hash::sha256_file;
use crate::manifest::{Artifact, InstallMode, Manifest};
use crate::provider::{CancelToken, ManifestBundle, ProgressCallback, StageLimits, UpdateProvider};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_ATTEMPTS: u32 = 4;
const RETRY_BASE_DELAY_MS: u64 = 500;
const RETRY_MAX_DELAY_MS: u64 = 8_000;

fn retry_delay(attempt: u32) -> Duration {
    // C++: retry_delay * 2^min(attempt, 4)，其中 attempt 从 0 开始。
    // 这里 attempt 是刚失败的 1 基次数，所以 shift = attempt - 1。
    let shift = attempt.saturating_sub(1).min(4);
    Duration::from_millis((RETRY_BASE_DELAY_MS << shift).min(RETRY_MAX_DELAY_MS))
}

/// HTTPS/HTTP feed. The manifest URL serves the v3 unified envelope.
/// Relative `artifact.url` and `artifact.mirrors` values are resolved against
/// the manifest URL, matching the file provider's "safe relative path" rule.
/// Absolute `https://` URLs are used as-is; absolute `http://` URLs are only
/// accepted for localhost.
/// Binary deltas use the same RLDP2 patch format as the file provider and are
/// applied streaming; unavailable or mismatching patches fall back to the full
/// artifact.
pub struct HttpProvider {
    manifest_url: String,
    agent: ureq::Agent,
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
        if !manifest_url.starts_with("http://") && !manifest_url.starts_with("https://") {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "provider",
                format!("unsupported feed URL: {manifest_url}"),
            ));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(connect_timeout)
            .timeout_read(read_timeout)
            .build();
        Ok(Self {
            manifest_url,
            agent,
        })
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
            .manifest_url
            .rsplit_once('/')
            .map(|(base, _)| base)
            .unwrap_or(self.manifest_url.as_str());
        Ok(format!("{base}/{}", relative.trim_start_matches('/')))
    }

    fn fetch_once(&self, url: &str, range: Option<u64>) -> Result<ureq::Response> {
        let mut request = self.agent.get(url);
        if let Some(offset) = range {
            request = request.set("Range", &format!("bytes={offset}-"));
        }
        request.call().map_err(|error| http_error(url, error))
    }

    /// 小响应体（manifest / 签名）走与 C++ 相同的重试预算：
    /// 请求失败与响应体读取失败共用 MAX_ATTEMPTS。
    fn fetch_body(&self, url: &str, max_bytes: u64, token: &CancelToken) -> Result<Vec<u8>> {
        let mut attempt = 0;
        loop {
            token.check("check")?;
            attempt += 1;
            let result = self
                .fetch_once(url, None)
                .and_then(|response| self.read_capped(response, max_bytes, token));
            match result {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    if error.code == ErrorCode::Cancelled {
                        return Err(error);
                    }
                    if error.retryable && attempt < MAX_ATTEMPTS {
                        sleep_cancellable(retry_delay(attempt), token)?;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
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
        let part = part_path(destination);
        let _ = fs::remove_file(&part);
        let limit = if expected_size == 0 {
            max_bytes
        } else {
            expected_size.min(max_bytes)
        };

        let mut attempt = 0;
        loop {
            token.check("download")?;
            attempt += 1;
            let offset = fs::metadata(&part).map(|meta| meta.len()).unwrap_or(0);
            progress(offset, expected_size);
            let response = match self.fetch_once(url, (offset > 0).then_some(offset)) {
                Ok(response) => response,
                Err(error) => {
                    if error.code == ErrorCode::Cancelled {
                        return Err(error);
                    }
                    if error.retryable && attempt < MAX_ATTEMPTS {
                        sleep_cancellable(retry_delay(attempt), token)?;
                        continue;
                    }
                    return Err(error);
                }
            };
            let status = response.status();
            let total = expected_size.max(
                response
                    .header("content-length")
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(|length| {
                        if status == 206 {
                            offset + length
                        } else {
                            length
                        }
                    })
                    .unwrap_or(0),
            );
            let append = status == 206 && offset > 0;
            let mut options = fs::OpenOptions::new();
            options.create(true);
            if append {
                options.append(true);
            } else {
                options.write(true).truncate(true);
            }
            let mut file = options.open(&part)?;
            let mut written = if append { offset } else { 0 };
            let copy_result = copy_body(
                &mut response.into_reader(),
                &mut file,
                &mut written,
                limit,
                token,
                &|done| progress(done, total),
            );
            let _ = file.sync_all();
            drop(file);
            if let Err(error) = copy_result {
                if error.code == ErrorCode::Cancelled {
                    return Err(error);
                }
                if error.retryable && attempt < MAX_ATTEMPTS {
                    sleep_cancellable(retry_delay(attempt), token)?;
                    continue;
                }
                return Err(error);
            }

            token.check("verify")?;
            let actual_size = fs::metadata(&part)?.len();
            if expected_size != 0 && actual_size != expected_size {
                let _ = fs::remove_file(&part);
                return Err(Error::new(
                    ErrorCode::HashMismatch,
                    "http",
                    format!("downloaded {actual_size} bytes, expected {expected_size}: {url}"),
                ));
            }
            if let Some(expected) = expected_sha256 {
                token.check("verify")?;
                let actual = sha256_file(&part)?;
                if actual != expected {
                    let _ = fs::remove_file(&part);
                    return Err(Error::new(
                        ErrorCode::HashMismatch,
                        "http",
                        format!("downloaded hash {actual}, expected {expected}: {url}"),
                    ));
                }
            }
            fs::rename(&part, destination)?;
            return Ok(());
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
                    if error.code == ErrorCode::Cancelled {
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
                    if error.code == ErrorCode::Cancelled {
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
        // The manifest URL serves the v3 unified envelope; the envelope text
        // is capped by MAX_ENVELOPE_BYTES and the decoded payload by the
        // manifest cap inside the parser.
        let envelope_text = self.fetch_body(&self.manifest_url, MAX_ENVELOPE_BYTES, token)?;
        let envelope = crate::envelope::parse_envelope(&envelope_text)?;
        let manifest = Manifest::parse(&envelope.payload)?;
        manifest.validate()?;
        Ok(ManifestBundle {
            raw: envelope.payload,
            manifest,
            signature: envelope.signature_b64,
            key_id: envelope.key_id,
        })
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

fn http_error(url: &str, error: ureq::Error) -> Error {
    if let Some(detail) = certificate_error_detail(&error) {
        return Error::new(
            ErrorCode::Security,
            "http",
            format!("TLS certificate verification failed: {detail} ({url})"),
        );
    }
    match error {
        ureq::Error::Status(status, _) => {
            let mut error = Error::new(
                ErrorCode::HttpStatus,
                "http",
                format!("HTTP {status} for {url}"),
            );
            error.retryable = is_retryable_status(status);
            error
        }
        ureq::Error::Transport(transport) => Error::new(
            ErrorCode::Network,
            "http",
            format!("request to {url} failed: {transport}"),
        )
        .retryable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> HttpProvider {
        HttpProvider::new("https://dl.example.com/feed/manifest.json").unwrap()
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
    fn retryable_status_matches_cpp_set() {
        for status in [408, 425, 429, 500, 502, 599] {
            assert!(is_retryable_status(status), "{status}");
        }
        for status in [400, 404, 416, 499, 600] {
            assert!(!is_retryable_status(status), "{status}");
        }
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
