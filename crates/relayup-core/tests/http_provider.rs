use relayup_core::delta;
use relayup_core::error::ErrorCode;
use relayup_core::hash::sha256_bytes;
use relayup_core::provider::http::{
    HttpProvider, HttpProviderOptions, ProxyConfig, ProxyMode, TlsPolicy,
};
use relayup_core::provider::UpdateProvider;
use relayup_core::provider::{CancelToken, StageLimits};
use relayup_core::signature::{KeyPair, Keyring};
use relayup_core::UpdateManager;
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct Response {
    status: u16,
    declared_len: Option<usize>,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

type Handler = Arc<dyn Fn(usize, &str, Option<u64>) -> Response + Send + Sync>;
type RequestLog = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

// 自签名测试证书（CN=localhost，10 年有效），仅用于制造真实的 TLS 校验失败。
const TEST_TLS_CERT_DER_B64: &str = "MIIBWzCCAQKgAwIBAgIUI9WC9CXYoOg1V+OrM6iis99AXNMwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwMTIzMTkyMVoXDTM2MTEyODIzMTkyMVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEy1K8ST9pF12kKWLCbbHbb3+kkFu/Usi45kWvU9vI9/LF0gkEIcAsEa+C8Z7a+6mzFJolE0cW7CqSWReTV0BLnaMyMDAwHQYDVR0OBBYEFOA6gZZPShNyGvnWRtbNkZ5BWb+NMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgF/JojIhAB4JEJE3N6ExYIUQRWHXMuQr9YwyHr0eIEYsCIEfscElwlGbLY1UP7PYLLRLxvce3/tfafiggUD4nPyWT";
const TEST_TLS_KEY_DER_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg5FZ1+i3QVORCXcL2drvAFs8r1NLfAy30fhtr5gNvMV+hRANCAATLUrxJP2kXXaQpYsJtsdtvf6SQW79SyLjmRa9T28j38sXSCQQhwCwRr4Lxntr7qbMUmiUTRxbsKpJZF5NXQEud";

fn start_self_signed_tls(attempts: Arc<AtomicUsize>) -> u16 {
    use base64::Engine as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    let cert = CertificateDer::from(
        base64::engine::general_purpose::STANDARD
            .decode(TEST_TLS_CERT_DER_B64)
            .expect("test certificate"),
    );
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        base64::engine::general_purpose::STANDARD
            .decode(TEST_TLS_KEY_DER_B64)
            .expect("test key"),
    ));
    let config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("test tls config"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls listener");
    let port = listener.local_addr().expect("tls addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(stream) => stream,
                Err(_) => continue,
            };
            attempts.fetch_add(1, Ordering::SeqCst);
            let connection = match ServerConnection::new(Arc::clone(&config)) {
                Ok(connection) => connection,
                Err(_) => continue,
            };
            let mut tls = StreamOwned::new(connection, stream);
            let mut buffer = [0u8; 1024];
            let _ = std::io::Read::read(&mut tls, &mut buffer);
        }
    });
    port
}

struct TestServer {
    base: String,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start(handler: Handler) -> Self {
        Self::start_with_log(handler, None)
    }

    fn start_with_log(handler: Handler, request_log: Option<RequestLog>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let handle = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let index = counter.fetch_add(1, Ordering::SeqCst);
                        serve(stream, &handler, index, request_log.as_ref());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve(mut stream: TcpStream, handler: &Handler, index: usize, request_log: Option<&RequestLog>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    let mut range = None;
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("range: bytes=") {
            range = value.trim().trim_end_matches('-').parse::<u64>().ok();
        }
    }
    if let Some(log) = request_log {
        log.lock()
            .unwrap()
            .push((request_line.trim().to_string(), headers));
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap()
        .to_string();
    let response = handler(index, &path, range);
    let declared = response.declared_len.unwrap_or(response.body.len());
    let mut header = format!(
        "HTTP/1.1 {} Status\r\nContent-Length: {declared}\r\nConnection: close\r\n",
        response.status
    );
    for (name, value) in &response.headers {
        header.push_str(&format!("{name}: {value}\r\n"));
    }
    header.push_str("\r\n");
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&response.body);
    let _ = stream.flush();
}

struct Feed {
    _root: tempfile::TempDir,
    keys: KeyPair,
    /// Decoded manifest payload (the bytes sealed inside the envelope).
    body: Vec<u8>,
    /// manifest.json as served: the v3 unified envelope text.
    manifest: Vec<u8>,
    spec: String,
    payload: Vec<u8>,
}

fn sealed_envelope(keys: &KeyPair, body: &[u8]) -> Vec<u8> {
    relayup_core::envelope::serialize_envelope(body, &keys.sign_bytes(body), None)
        .unwrap()
        .into_bytes()
}

/// Envelope text with hand-written b64 spellings (for negative tests that
/// bypass the canonical serializer).
fn raw_envelope(payload_b64: &str, signature_b64: &str, key_id: Option<&str>) -> Vec<u8> {
    let mut value = json!({
        "relayup": 1,
        "payload_b64": payload_b64,
        "signature_b64": signature_b64,
    });
    if let Some(key_id) = key_id {
        value["key_id"] = json!(key_id);
    }
    value.to_string().into_bytes()
}

fn build_feed(payload: &[u8], extra_artifact: serde_json::Value) -> Feed {
    build_feed_with(payload, extra_artifact, json!({}))
}

fn build_feed_with(
    payload: &[u8],
    extra_artifact: serde_json::Value,
    extra_manifest: serde_json::Value,
) -> Feed {
    let root = tempfile::tempdir().unwrap();
    let keys = KeyPair::generate();
    let mut artifact = json!({
        "url": "payload.bin",
        "size": payload.len(),
        "sha256": sha256_bytes(payload),
        "install_mode": "file"
    });
    if let Some(extra) = extra_artifact.as_object() {
        for (key, value) in extra {
            artifact[key] = value.clone();
        }
    }
    let mut manifest_value = json!({
        "schema": 1,
        "product": "demo",
        "version": "2.0.0",
        "build": 2,
        "channel": "stable",
        "rollout": 100,
        "artifact": artifact
    });
    if let Some(extra) = extra_manifest.as_object() {
        for (key, value) in extra {
            manifest_value[key] = value.clone();
        }
    }
    let body = serde_json::to_vec_pretty(&manifest_value).unwrap();
    let manifest = sealed_envelope(&keys, &body);
    let spec = format!("test-key={}", keys.public_key_base64());
    Feed {
        _root: root,
        keys,
        body,
        manifest,
        spec,
        payload: payload.to_vec(),
    }
}

fn manager(server: &TestServer, feed: &Feed) -> (UpdateManager, tempfile::TempDir) {
    let provider = HttpProvider::with_options(HttpProviderOptions {
        manifest_url: format!("{}/feed/manifest.json", server.base),
        proxy: ProxyConfig {
            mode: ProxyMode::Direct,
            ..ProxyConfig::default()
        },
        tls: TlsPolicy {
            require_https: true,
            allow_insecure_localhost: true,
        },
        ..HttpProviderOptions::default()
    })
    .unwrap();
    manager_with(provider, feed)
}

fn manager_with(provider: HttpProvider, feed: &Feed) -> (UpdateManager, tempfile::TempDir) {
    let work = tempfile::tempdir().unwrap();
    let keyring = Keyring::from_specs(std::slice::from_ref(&feed.spec)).unwrap();
    let manager = UpdateManager::new(
        "demo",
        "stable",
        work.path(),
        Box::new(provider),
        keyring,
        None,
    )
    .unwrap();
    (manager, work)
}

fn has_file_named(root: &std::path::Path, name: &str) -> bool {
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|value| value.to_str()) == Some(name) {
                return true;
            }
        }
    }
    false
}

fn delta_base_and_target() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let base: Vec<u8> = (0..8192u32).flat_map(|value| value.to_le_bytes()).collect();
    let mut target = base.clone();
    target[512..516].copy_from_slice(b"rust");
    target.extend_from_slice(b"http delta tail");
    let patch = delta::create(&base, &target).unwrap();
    (base, target, patch)
}

fn delta_feed(target: &[u8], base: &[u8], patch_size: usize, mirrors: serde_json::Value) -> Feed {
    build_feed(
        target,
        json!({
            "mirrors": mirrors,
            "deltas": [{
                "format": "rldp2",
                "url": "patch.bin",
                "from_sha256": sha256_bytes(base),
                "to_sha256": sha256_bytes(target),
                "size": patch_size
            }]
        }),
    )
}

fn write_base(base: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("installed.bin");
    std::fs::write(&path, base).unwrap();
    (dir, path)
}

fn route_feed(feed: Arc<Feed>) -> Handler {
    Arc::new(move |_index, path, _range| match path {
        "/feed/manifest.json" => Response {
            headers: Vec::new(),
            status: 200,
            declared_len: None,
            body: feed.manifest.clone(),
        },
        "/feed/payload.bin" | "/feed/mirror.bin" => Response {
            headers: Vec::new(),
            status: 200,
            declared_len: None,
            body: feed.payload.clone(),
        },
        _ => Response {
            headers: Vec::new(),
            status: 404,
            declared_len: None,
            body: b"not found".to_vec(),
        },
    })
}

#[test]
fn http_feed_checks_and_stages_a_file() {
    let payload = b"http payload v2".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let progress_done = Arc::new(AtomicU64::new(0));
    let progress_total = Arc::new(AtomicU64::new(0));
    let done = Arc::clone(&progress_done);
    let total = Arc::clone(&progress_total);
    let callback: relayup_core::ProgressCallback = Arc::new(move |current, expected| {
        done.store(current, Ordering::SeqCst);
        total.store(expected, Ordering::SeqCst);
    });
    let staged = manager
        .stage_with_context(
            &checked,
            None,
            StageLimits::default(),
            &CancelToken::new(),
            &callback,
        )
        .unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), payload);
    assert_eq!(progress_done.load(Ordering::SeqCst), payload.len() as u64);
    assert_eq!(progress_total.load(Ordering::SeqCst), payload.len() as u64);
}

#[test]
fn http_cancelled_download_stops_and_later_check_gets_a_fresh_token() {
    let payload = vec![7u8; 4 * 1024 * 1024];
    let feed = Arc::new(build_feed(&payload, json!({})));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let manifest = feed.manifest.clone();
    let first_chunk = Arc::new(AtomicBool::new(false));
    let server_first_chunk = Arc::clone(&first_chunk);
    let server = std::thread::spawn(move || {
        for stream in listener.incoming().take(3) {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            if request.starts_with("GET /feed/manifest.json") {
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    manifest.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(&manifest).unwrap();
                continue;
            }
            let header = "HTTP/1.1 200 OK\r\nContent-Length: 4194304\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(header.as_bytes());
            let chunk = vec![7u8; 16 * 1024];
            for _ in 0..256 {
                server_first_chunk.store(true, Ordering::SeqCst);
                if stream.write_all(&chunk).is_err() {
                    break;
                }
                if stream.flush().is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    });
    let provider =
        HttpProvider::new(format!("http://127.0.0.1:{port}/feed/manifest.json")).unwrap();
    let (manager, _work) = manager_with(provider, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let token = CancelToken::new();
    token.cancel();
    let error = manager
        .stage_with_context(
            &checked,
            None,
            StageLimits::default(),
            &token,
            &(Arc::new(|_, _| {}) as relayup_core::ProgressCallback),
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Cancelled);

    // Re-check to leave Available, then cancel a real slow download from
    // another thread. The HTTP read loop observes the flag between chunks.
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let cancelled_manager = Arc::new(manager);
    let canceller = {
        let manager = Arc::clone(&cancelled_manager);
        std::thread::spawn(move || {
            while !first_chunk.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
            }
            manager.cancel();
        })
    };
    let started = Instant::now();
    let error = cancelled_manager
        .stage(&checked, StageLimits::default())
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(
        cancelled_manager.state(),
        relayup_core::UpdateState::Cancelled
    );
    canceller.join().unwrap();
    drop(cancelled_manager);
    server.join().unwrap();
}

#[test]
fn repeated_stage_is_rejected_from_staged_state() {
    let payload = b"repeat stage".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    let error = manager.stage(&checked, StageLimits::default()).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidState);
    assert!(staged.payload.is_file());
}

#[test]
fn skip_invalidates_previous_manifest_binding() {
    let payload = b"skip binding".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    manager.skip(2, "2.0.0").unwrap();
    let error = manager.stage(&checked, StageLimits::default()).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidState);
}

#[test]
fn http_extra_headers_and_manifest_failover_use_successful_base() {
    let payload = b"headers and cdn".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let route = route_feed(Arc::clone(&feed));
    // Remap the standard feed paths onto /cdn.
    let handler: Handler = Arc::new(move |index, path, range| {
        let mapped = path.replace("/cdn/", "/feed/");
        if path == "/primary/manifest.json" && index == 0 {
            return Response {
                status: 500,
                declared_len: Some(0),
                body: Vec::new(),
                headers: Vec::new(),
            };
        }
        if mapped != path {
            route(index, &mapped, range)
        } else {
            Response {
                status: 404,
                declared_len: Some(0),
                body: Vec::new(),
                headers: Vec::new(),
            }
        }
    });
    let server = TestServer::start_with_log(handler, Some(Arc::clone(&requests)));
    let mut options = relayup_core::provider::http::HttpProviderOptions {
        manifest_url: format!("{}/primary/manifest.json", server.base),
        manifest_urls: vec![format!("{}/cdn/manifest.json", server.base)],
        max_attempts: 1,
        retry_delay: Duration::from_millis(1),
        extra_headers: vec![
            relayup_core::provider::http::HttpHeader {
                name: "Authorization".into(),
                value: "Bearer secret".into(),
            },
            relayup_core::provider::http::HttpHeader {
                name: "X-Client".into(),
                value: "relayup-test".into(),
            },
        ],
        ..Default::default()
    };
    options.tls.allow_insecure_localhost = true;
    let provider = HttpProvider::with_options(options).unwrap();
    let bundle = provider.fetch_manifest().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let staged = provider
        .stage_artifact(
            &bundle.manifest.artifact,
            staging.path(),
            StageLimits::default(),
        )
        .unwrap();
    assert_eq!(std::fs::read(staged).unwrap(), payload);
    let logged = requests.lock().unwrap();
    assert!(logged
        .iter()
        .any(|(line, _)| line.contains("/cdn/manifest.json")));
    assert!(logged
        .iter()
        .any(|(line, _)| line.contains("/cdn/payload.bin")));
    for (_, headers) in logged.iter() {
        let value = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
                .unwrap_or("")
        };
        assert_eq!(value("Authorization"), "Bearer secret");
        assert_eq!(value("X-Client"), "relayup-test");
    }
}

#[test]
fn explicit_proxy_and_no_proxy_route_without_environment_fallback() {
    let feed = Arc::new(build_feed(b"proxy route", json!({})));
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_counter = Arc::clone(&target_hits);
    let target_handler: Handler = Arc::new(move |_index, path, _range| {
        target_counter.fetch_add(1, Ordering::SeqCst);
        if path.ends_with("manifest.json") {
            Response {
                status: 200,
                declared_len: None,
                body: feed.manifest.clone(),
                headers: vec![("Content-Type".into(), "application/json".into())],
            }
        } else {
            Response {
                status: 200,
                declared_len: None,
                body: feed.payload.clone(),
                headers: Vec::new(),
            }
        }
    });
    // A proxy receives the absolute-form target in the request line. The test
    // server's path parser keeps it intact after splitting at '/'.
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_log: RequestLog = Arc::new(Mutex::new(Vec::new()));
    let proxy_counter = Arc::clone(&proxy_hits);
    let log_for_handler = Arc::clone(&proxy_log);
    let proxy_handler: Handler = Arc::new(move |_index, path, _range| {
        proxy_counter.fetch_add(1, Ordering::SeqCst);
        let logged = log_for_handler.lock().unwrap();
        let request_target = logged
            .last()
            .map(|(line, _)| line.clone())
            .unwrap_or_default();
        drop(logged);
        assert!(request_target.contains("http://"), "{request_target}");
        assert!(path.contains("127.0.0.1"), "{path}");
        Response {
            status: 502,
            declared_len: Some(0),
            body: Vec::new(),
            headers: Vec::new(),
        }
    });
    let target = TestServer::start(target_handler);
    let proxy = TestServer::start_with_log(proxy_handler, Some(proxy_log));
    let mut options = relayup_core::provider::http::HttpProviderOptions {
        manifest_url: format!("{}/feed/manifest.json", target.base),
        max_attempts: 1,
        retry_delay: Duration::from_millis(1),
        ..Default::default()
    };
    options.tls.allow_insecure_localhost = true;
    options.proxy.mode = relayup_core::provider::http::ProxyMode::Explicit;
    options.proxy.http_proxy = proxy.base.clone();
    options.proxy.https_proxy = proxy.base.clone();
    let provider = HttpProvider::with_options(options.clone()).unwrap();
    assert_eq!(
        provider.fetch_manifest().unwrap_err().code,
        ErrorCode::HttpStatus
    );
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);

    // Explicit no_proxy is authoritative even when NO_PROXY is absent.
    options.proxy.no_proxy = "127.0.0.1".into();
    let provider = HttpProvider::with_options(options.clone()).unwrap();
    let manifest = provider.fetch_manifest().unwrap();
    assert_eq!(manifest.manifest.product, "demo");
    assert_eq!(target_hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

    // Auto also uses configured per-scheme proxies, while Direct ignores them.
    // An explicit non-matching bypass takes precedence over ambient NO_PROXY.
    options.proxy.mode = relayup_core::provider::http::ProxyMode::Auto;
    options.proxy.no_proxy = "definitely-not-the-target.invalid".into();
    let provider = HttpProvider::with_options(options.clone()).unwrap();
    assert!(provider.fetch_manifest().is_err());
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 2);
    options.proxy.mode = relayup_core::provider::http::ProxyMode::Direct;
    let provider = HttpProvider::with_options(options).unwrap();
    assert_eq!(provider.fetch_manifest().unwrap().manifest.product, "demo");
    assert_eq!(target_hits.load(Ordering::SeqCst), 2);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 2);
}

#[test]
fn http_407_is_terminal_and_does_not_try_manifest_backup() {
    let feed = Arc::new(build_feed(b"proxy auth", json!({})));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let handler: Handler = Arc::new(move |_index, _path, _range| Response {
        status: 407,
        declared_len: Some(0),
        body: Vec::new(),
        headers: Vec::new(),
    });
    let server = TestServer::start_with_log(handler, Some(Arc::clone(&requests)));
    let mut options = relayup_core::provider::http::HttpProviderOptions {
        manifest_url: format!("{}/primary/manifest.json", server.base),
        manifest_urls: vec![format!("{}/backup/manifest.json", server.base)],
        max_attempts: 4,
        ..Default::default()
    };
    options.tls.allow_insecure_localhost = true;
    let provider = HttpProvider::with_options(options).unwrap();
    let error = provider.fetch_manifest().unwrap_err();
    assert_eq!(error.code, ErrorCode::ProxyAuthRequired);
    assert_eq!(requests.lock().unwrap().len(), 1);
    drop(feed);
}

#[test]
fn http_416_discards_stale_partial_and_restarts() {
    let payload = b"range restart payload".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));
    let handler_hits = Arc::clone(&hits);
    let route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" && range.is_some() {
            handler_hits.fetch_add(1, Ordering::SeqCst);
            return Response {
                status: 416,
                declared_len: Some(0),
                body: Vec::new(),
                headers: Vec::new(),
            };
        }
        route(index, path, range)
    });
    let server = TestServer::start_with_log(handler, Some(Arc::clone(&requests)));
    let (manager, work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let cache = work.path().join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let artifact = &checked.bundle.manifest.artifact;
    let stem = format!("{}-payload.bin", &artifact.sha256[..16]);
    let artifact_url = format!("{}/feed/payload.bin", server.base);
    std::fs::write(cache.join(format!("{stem}.part")), b"stale").unwrap();
    std::fs::write(
        cache.join(format!("{stem}.meta.json")),
        serde_json::to_vec(&json!({
            "url": artifact_url,
            "etag": "\"old\"",
            "last_modified": "",
            "sha256": artifact.sha256,
            "total": artifact.size
        }))
        .unwrap(),
    )
    .unwrap();
    let mut options = relayup_core::provider::http::HttpProviderOptions {
        manifest_url: format!("{}/feed/manifest.json", server.base),
        cache_root: Some(cache.clone()),
        max_attempts: 2,
        retry_delay: Duration::from_millis(1),
        ..Default::default()
    };
    options.tls.allow_insecure_localhost = true;
    let provider = HttpProvider::with_options(options).unwrap();
    let staged = provider
        .stage_artifact(
            &checked.bundle.manifest.artifact,
            work.path().join("stage").as_path(),
            StageLimits::default(),
        )
        .unwrap();
    assert_eq!(std::fs::read(staged).unwrap(), payload);
    assert!(hits.load(Ordering::SeqCst) >= 1);
}

#[test]
fn http_artifact_url_with_chinese_path() {
    let payload = b"chinese url payload".to_vec();
    let feed = Arc::new(build_feed_with(
        &payload,
        json!({ "url": "中文目录/载荷.bin" }),
        json!({}),
    ));
    let route = Arc::clone(&feed);
    let server = TestServer::start(Arc::new(move |_index, path, _range| match path {
        "/feed/manifest.json" => Response {
            headers: Vec::new(),
            status: 200,
            declared_len: None,
            body: route.manifest.clone(),
        },
        "/feed/%E4%B8%AD%E6%96%87%E7%9B%AE%E5%BD%95/%E8%BD%BD%E8%8D%B7.bin" => Response {
            headers: Vec::new(),
            status: 200,
            declared_len: None,
            body: route.payload.clone(),
        },
        _ => Response {
            headers: Vec::new(),
            status: 404,
            declared_len: None,
            body: b"not found".to_vec(),
        },
    }));
    let (manager, _work) = manager(&server, &feed);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), payload);
}

#[cfg(unix)]
#[test]
fn http_file_payload_is_marked_executable() {
    use std::os::unix::fs::PermissionsExt;

    let payload = b"executable payload".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    let mode = std::fs::metadata(&staged.payload)
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(mode & 0o111, 0, "staged file payload must be executable");
}

#[test]
fn http_download_resumes_with_range() {
    let payload: Vec<u8> = (0..8192u32).map(|value| (value % 251) as u8).collect();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let handler_feed = Arc::clone(&feed);
    let payload_hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&payload_hits);
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            let hit = counter.fetch_add(1, Ordering::SeqCst);
            if hit == 0 && range.is_none() {
                let half = handler_feed.payload.len() / 2;
                return Response {
                    headers: vec![("ETag".into(), "\"v1\"".into())],
                    status: 200,
                    declared_len: Some(handler_feed.payload.len()),
                    body: handler_feed.payload[..half].to_vec(),
                };
            }
            let offset = range.unwrap_or(0) as usize;
            return Response {
                headers: Vec::new(),
                status: if range.is_some() { 206 } else { 200 },
                declared_len: None,
                body: handler_feed.payload[offset..].to_vec(),
            };
        }
        feed_route(index, path, range)
    });
    let requests: RequestLog = Arc::new(Mutex::new(Vec::new()));
    let server = TestServer::start_with_log(handler, Some(Arc::clone(&requests)));
    let (manager, _work) = manager(&server, &feed);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), payload);
    assert!(
        payload_hits.load(Ordering::SeqCst) >= 2,
        "expected a range retry"
    );
    let logged = requests.lock().unwrap();
    let payload_requests: Vec<_> = logged
        .iter()
        .filter(|(line, _)| line.contains("/feed/payload.bin"))
        .collect();
    assert!(payload_requests.len() >= 2);
    let resume_headers = payload_requests[1].1.iter();
    let range = resume_headers
        .clone()
        .find(|(name, _)| name.eq_ignore_ascii_case("range"));
    assert_eq!(
        range.map(|(_, value)| value.as_str()),
        Some("bytes=4096-"),
        "payload requests: {payload_requests:#?}"
    );
    let if_range = resume_headers
        .clone()
        .find(|(name, _)| name.eq_ignore_ascii_case("if-range"));
    assert_eq!(if_range.map(|(_, value)| value.as_str()), Some("\"v1\""));
}

#[test]
fn http_5xx_retries_then_fails_with_http_status() {
    let payload = b"retry payload".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let attempts = Arc::new(AtomicUsize::new(0));
    let stamps = Arc::new(Mutex::new(Vec::new()));
    let feed_route = route_feed(Arc::clone(&feed));
    let counter = Arc::clone(&attempts);
    let times = Arc::clone(&stamps);
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            counter.fetch_add(1, Ordering::SeqCst);
            times.lock().unwrap().push(Instant::now());
            return Response {
                headers: Vec::new(),
                status: 500,
                declared_len: None,
                body: b"boom".to_vec(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();

    let error = manager.stage(&checked, StageLimits::default()).unwrap_err();
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        4,
        "stage error: {error:?}; stamps: {stamps:?}"
    );
    assert_eq!(error.code, ErrorCode::HttpStatus);
    assert!(error.message.contains("HTTP 500"), "{}", error.message);

    let times = stamps.lock().unwrap();
    assert_eq!(times.len(), 4);
    let first_gap = times[1].duration_since(times[0]);
    let second_gap = times[2].duration_since(times[1]);
    let third_gap = times[3].duration_since(times[2]);
    eprintln!("5xx gaps: {first_gap:?}, {second_gap:?}, {third_gap:?}");
    assert!(
        first_gap >= Duration::from_millis(490) && first_gap < Duration::from_millis(1500),
        "first gap {first_gap:?}"
    );
    assert!(
        second_gap >= Duration::from_millis(990) && second_gap < Duration::from_millis(2500),
        "second gap {second_gap:?}"
    );
    assert!(
        third_gap >= Duration::from_millis(1990) && third_gap < Duration::from_millis(3500),
        "third gap {third_gap:?}"
    );
}

#[test]
fn http_429_is_retried() {
    let payload = b"rate limited".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let hits = Arc::new(AtomicUsize::new(0));
    let feed_route = route_feed(Arc::clone(&feed));
    let source = Arc::clone(&feed);
    let counter = Arc::clone(&hits);
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            let hit = counter.fetch_add(1, Ordering::SeqCst);
            if hit == 0 {
                return Response {
                    headers: Vec::new(),
                    status: 429,
                    declared_len: None,
                    body: b"slow down".to_vec(),
                };
            }
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: source.payload.clone(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();

    let started = Instant::now();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(std::fs::read(&staged.payload).unwrap(), payload);
    assert!(elapsed >= Duration::from_millis(490), "elapsed {elapsed:?}");
}

#[test]
fn http_recovers_after_transient_5xx() {
    let payload = b"recover payload".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let hits = Arc::new(AtomicUsize::new(0));
    let feed_route = route_feed(Arc::clone(&feed));
    let source = Arc::clone(&feed);
    let counter = Arc::clone(&hits);
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            let hit = counter.fetch_add(1, Ordering::SeqCst);
            if hit < 2 {
                return Response {
                    headers: Vec::new(),
                    status: 503,
                    declared_len: None,
                    body: b"busy".to_vec(),
                };
            }
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: source.payload.clone(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();

    let started = Instant::now();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert_eq!(std::fs::read(&staged.payload).unwrap(), payload);
    eprintln!("recovered after {elapsed:?}");
    assert!(
        elapsed >= Duration::from_millis(1490),
        "elapsed {elapsed:?}"
    );
}

#[test]
fn http_manifest_body_read_failure_is_retried() {
    let payload = b"manifest retry".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let hits = Arc::new(AtomicUsize::new(0));
    let feed_route = route_feed(Arc::clone(&feed));
    let source = Arc::clone(&feed);
    let counter = Arc::clone(&hits);
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/manifest.json" {
            let hit = counter.fetch_add(1, Ordering::SeqCst);
            let full = source.manifest.clone();
            if hit == 0 {
                let half = full.len() / 2;
                return Response {
                    headers: Vec::new(),
                    status: 200,
                    declared_len: Some(full.len()),
                    body: full[..half].to_vec(),
                };
            }
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: full,
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);

    let started = Instant::now();
    let checked = manager.check("1.0.0", 1).unwrap();
    let elapsed = started.elapsed();
    assert!(checked.checked.is_some());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(elapsed >= Duration::from_millis(490), "elapsed {elapsed:?}");
}

#[test]
fn http_bare_manifest_feed_is_rejected_as_not_an_envelope() {
    // v3 fail-closed: a feed still publishing the bare manifest (no envelope)
    // must be rejected with Unsupported, not parsed.
    let payload = b"payload".to_vec();
    let mut feed = build_feed(&payload, json!({}));
    feed.manifest = feed.body.clone();
    let feed = Arc::new(feed);
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert!(error.message.contains("relayup"), "{}", error.message);
}

#[test]
fn http_envelope_with_wrong_version_is_rejected() {
    let payload = b"payload".to_vec();
    let mut feed = build_feed(&payload, json!({}));
    let body_b64 = relayup_core::envelope::canonical_base64_encode(&feed.body);
    let root: serde_json::Value = serde_json::from_slice(&feed.manifest).unwrap();
    let sig_b64 = root["signature_b64"].as_str().unwrap().to_string();
    feed.manifest = json!({
        "relayup": 2,
        "payload_b64": body_b64,
        "signature_b64": sig_b64,
    })
    .to_string()
    .into_bytes();
    let feed = Arc::new(feed);
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::Unsupported);
}

#[test]
fn http_envelope_signed_by_an_unknown_key_is_rejected() {
    let payload = b"foreign signature".to_vec();
    let mut feed = build_feed(&payload, json!({}));
    let foreign = KeyPair::generate();
    feed.manifest = sealed_envelope(&foreign, &feed.body);
    let feed = Arc::new(feed);
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::SignatureInvalid);
}

#[test]
fn http_envelope_declaring_an_unknown_key_id_fails_closed() {
    // Even when the signature matches the trusted key, a declared key_id the
    // keyring does not know must fail closed.
    let payload = b"declared key id".to_vec();
    let mut feed = build_feed(&payload, json!({}));
    feed.manifest = relayup_core::envelope::serialize_envelope(
        &feed.body,
        &feed.keys.sign_bytes(&feed.body),
        Some("unknown-key"),
    )
    .unwrap()
    .into_bytes();
    let feed = Arc::new(feed);
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::SignatureInvalid);
    assert!(error.message.contains("not trusted"), "{}", error.message);
}

#[test]
fn http_envelope_declaring_a_trusted_key_id_is_accepted() {
    let payload = b"pinned key id".to_vec();
    let mut feed = build_feed(&payload, json!({}));
    feed.manifest = relayup_core::envelope::serialize_envelope(
        &feed.body,
        &feed.keys.sign_bytes(&feed.body),
        Some("test-key"),
    )
    .unwrap()
    .into_bytes();
    let feed = Arc::new(feed);
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    assert_eq!(checked.key_id, "test-key");
    assert_eq!(checked.bundle.raw, feed.body);
    assert!(checked.bundle.key_id == "test-key");
}

#[test]
fn http_envelope_with_non_canonical_base64_is_rejected() {
    // Unpadded payload_b64 spelling must fail closed even when the payload
    // itself is intact.
    let payload = b"payload".to_vec();
    let feed = build_feed(&payload, json!({}));
    let padded = relayup_core::envelope::canonical_base64_encode(&feed.body);
    let unpadded = padded.trim_end_matches('=').to_string();
    let mut root: serde_json::Value = serde_json::from_slice(&feed.manifest).unwrap();
    root["payload_b64"] = json!(unpadded);
    let feed = Arc::new(Feed {
        _root: tempfile::tempdir().unwrap(),
        keys: feed.keys,
        body: feed.body,
        manifest: root.to_string().into_bytes(),
        spec: feed.spec,
        payload,
    });
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    // Mirrors the C++ reference: an unpadded spelling fails in base64_decode
    // (SignatureInvalid) before the canonical re-encode comparison runs.
    assert_eq!(error.code, ErrorCode::SignatureInvalid);
}

#[test]
fn http_truncated_body_is_retried_but_never_staged() {
    let payload: Vec<u8> = (0..8192u32).map(|value| (value % 251) as u8).collect();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let hits = Arc::new(AtomicUsize::new(0));
    let feed_route = route_feed(Arc::clone(&feed));
    let source = Arc::clone(&feed);
    let counter = Arc::clone(&hits);
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            counter.fetch_add(1, Ordering::SeqCst);
            let half = source.payload.len() / 2;
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: Some(source.payload.len()),
                body: source.payload[..half].to_vec(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();

    let error = manager.stage(&checked, StageLimits::default()).unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 4, "stage error: {error:?}");
    assert_eq!(error.code, ErrorCode::Network);
    assert!(
        !has_file_named(work.path(), "payload.bin"),
        "a truncated body must never be staged as the final payload"
    );
}

#[test]
fn http_short_body_is_rejected_as_a_hash_mismatch() {
    let payload: Vec<u8> = (0..4096u32).map(|value| value as u8).collect();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let hits = Arc::new(AtomicUsize::new(0));
    let feed_route = route_feed(Arc::clone(&feed));
    let source = Arc::clone(&feed);
    let counter = Arc::clone(&hits);
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            counter.fetch_add(1, Ordering::SeqCst);
            let half = source.payload.len() / 2;
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: Some(half),
                body: source.payload[..half].to_vec(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();

    let error = manager.stage(&checked, StageLimits::default()).unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(error.code, ErrorCode::HashMismatch);
    assert!(!has_file_named(work.path(), "payload.bin"));
    assert!(!has_file_named(work.path(), "payload.bin.part"));
}

#[test]
fn https_certificate_error_is_security_and_not_retried() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let port = start_self_signed_tls(Arc::clone(&attempts));
    let provider =
        HttpProvider::new(format!("https://127.0.0.1:{port}/feed/manifest.json")).unwrap();

    let started = Instant::now();
    let error = provider.fetch_manifest().unwrap_err();
    let elapsed = started.elapsed();
    assert_eq!(error.code, ErrorCode::Security);
    assert!(!error.retryable);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    eprintln!("certificate error: attempts=1 elapsed={elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "elapsed {elapsed:?}");
}

#[test]
fn security_error_still_fails_over_to_a_mirror() {
    let payload = b"mirror after certificate error".to_vec();
    let tls_attempts = Arc::new(AtomicUsize::new(0));
    let tls_port = start_self_signed_tls(Arc::clone(&tls_attempts));
    let feed = Arc::new(build_feed(
        &payload,
        json!({
            "url": format!("https://127.0.0.1:{tls_port}/payload.bin"),
            "mirrors": ["mirror/payload.bin"],
        }),
    ));
    let feed_route = route_feed(Arc::clone(&feed));
    let mirror_payload = payload.clone();
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/mirror/payload.bin" {
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: mirror_payload.clone(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), payload);
    assert_eq!(tls_attempts.load(Ordering::SeqCst), 1);
}

#[test]
fn http_stage_falls_back_to_a_mirror() {
    let payload = b"mirror payload".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({ "mirrors": ["mirror.bin"] })));
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            return Response {
                headers: Vec::new(),
                status: 500,
                declared_len: None,
                body: b"boom".to_vec(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager.stage(&checked, StageLimits::default()).unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), payload);
}

#[test]
fn http_stage_rejects_a_hash_mismatch() {
    let payload = b"expected payload".to_vec();
    let feed = Arc::new(build_feed(&payload, json!({})));
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/payload.bin" {
            Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: b"tampered payload".to_vec(),
            }
        } else {
            feed_route(index, path, range)
        }
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let error = manager.stage(&checked, StageLimits::default()).unwrap_err();
    assert_eq!(error.code, ErrorCode::HashMismatch);
}

#[test]
fn http_delta_stages_from_a_base_file() {
    let base: Vec<u8> = (0..8192u32).flat_map(|value| value.to_le_bytes()).collect();
    let mut target = base.clone();
    target[512..516].copy_from_slice(b"rust");
    target.extend_from_slice(b"http delta tail");
    let patch = delta::create(&base, &target).unwrap();

    let feed = Arc::new(build_feed(
        &target,
        json!({
            "deltas": [{
                "format": "rldp2",
                "url": "patch.bin",
                "from_sha256": sha256_bytes(&base),
                "to_sha256": sha256_bytes(&target),
                "size": patch.len()
            }]
        }),
    ));
    let feed_route = route_feed(Arc::clone(&feed));
    let patch_hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&patch_hits);
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/patch.bin" {
            counter.fetch_add(1, Ordering::SeqCst);
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: patch.clone(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);

    let base_dir = tempfile::tempdir().unwrap();
    let base_path = base_dir.path().join("installed.bin");
    std::fs::write(&base_path, &base).unwrap();

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager
        .stage_with_base(&checked, Some(&base_path), StageLimits::default())
        .unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), target);
    assert!(
        patch_hits.load(Ordering::SeqCst) >= 1,
        "expected the HTTP delta endpoint to be used"
    );
}

#[test]
fn minimum_os_blocks_updates_on_older_systems() {
    let payload = b"payload".to_vec();
    let feed = Arc::new(build_feed_with(
        &payload,
        json!({}),
        json!({ "minimum_os": "999.0" }),
    ));
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);

    let result = manager.check("1.0.0", 1).unwrap();
    assert!(!result.available);
    let reason = result.reason.unwrap();
    assert!(reason.contains("999.0"), "unexpected reason: {reason}");
}

#[test]
fn http_feed_requires_a_trusted_signature() {
    // A signature that is not 64 canonical Ed25519 bytes must fail closed at
    // envelope parse time, before any keyring lookup.
    let payload = b"payload".to_vec();
    let mut feed = build_feed(&payload, json!({}));
    feed.manifest = raw_envelope(
        &relayup_core::envelope::canonical_base64_encode(&feed.body),
        "bm90IGEgc2lnbmF0dXJl",
        None,
    );
    let feed = Arc::new(feed);
    let server = TestServer::start(route_feed(Arc::clone(&feed)));
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::SignatureInvalid);
}

#[test]
fn http_delta_404_falls_back_to_the_full_artifact() {
    let (base, target, patch) = delta_base_and_target();
    let feed = Arc::new(delta_feed(&target, &base, patch.len(), json!([])));
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/patch.bin" {
            return Response {
                headers: Vec::new(),
                status: 404,
                declared_len: None,
                body: b"missing".to_vec(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let (_dir, base_path) = write_base(&base);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager
        .stage_with_base(&checked, Some(&base_path), StageLimits::default())
        .unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), target);
}

#[test]
fn http_delta_corrupt_patch_falls_back_to_the_full_artifact() {
    let (base, target, patch) = delta_base_and_target();
    let mut corrupt = patch.clone();
    corrupt[0] ^= 0xff;
    corrupt[1] ^= 0xff;
    let feed = Arc::new(delta_feed(&target, &base, corrupt.len(), json!([])));
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/patch.bin" {
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: corrupt.clone(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let (_dir, base_path) = write_base(&base);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager
        .stage_with_base(&checked, Some(&base_path), StageLimits::default())
        .unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), target);
}

#[test]
fn http_delta_over_the_limit_falls_back_without_staging() {
    let (base, target, patch) = delta_base_and_target();
    assert!(patch.len() > 64, "patch must exceed the tiny test limit");
    let feed = Arc::new(delta_feed(&target, &base, patch.len(), json!([])));
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/patch.bin" {
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: patch.clone(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let artifact = checked.bundle.manifest.artifact.clone();
    let (_dir, base_path) = write_base(&base);

    let staging = tempfile::tempdir().unwrap();
    let provider = HttpProvider::new(format!("{}/feed/manifest.json", server.base)).unwrap();
    let delta = provider
        .stage_delta(
            &artifact,
            &base_path,
            staging.path(),
            StageLimits {
                max_bytes: 64,
                max_files: 10,
            },
        )
        .unwrap();
    assert!(delta.is_none(), "over-limit patch must fall back");
    assert!(!staging.path().join("payload").exists());
    assert!(!staging.path().join("delta-0.rldp2").exists());
}

#[test]
fn http_delta_timeout_falls_back_to_the_full_artifact() {
    let (base, target, patch) = delta_base_and_target();
    let feed = Arc::new(delta_feed(&target, &base, patch.len(), json!([])));
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| {
        if path == "/feed/patch.bin" {
            std::thread::sleep(Duration::from_millis(400));
            return Response {
                headers: Vec::new(),
                status: 200,
                declared_len: None,
                body: patch.clone(),
            };
        }
        feed_route(index, path, range)
    });
    let server = TestServer::start(handler);
    let provider = HttpProvider::with_timeouts(
        format!("{}/feed/manifest.json", server.base),
        Duration::from_millis(200),
        Duration::from_millis(150),
    )
    .unwrap();
    let (manager, _work) = manager_with(provider, &feed);
    let (_dir, base_path) = write_base(&base);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager
        .stage_with_base(&checked, Some(&base_path), StageLimits::default())
        .unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), target);
}

#[test]
fn http_delta_failure_uses_the_artifact_mirror() {
    let (base, target, patch) = delta_base_and_target();
    let feed = Arc::new(delta_feed(
        &target,
        &base,
        patch.len(),
        json!(["mirror.bin"]),
    ));
    let mirror_hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&mirror_hits);
    let feed_route = route_feed(Arc::clone(&feed));
    let handler: Handler = Arc::new(move |index, path, range| match path {
        "/feed/patch.bin" => Response {
            headers: Vec::new(),
            status: 404,
            declared_len: None,
            body: b"missing patch".to_vec(),
        },
        "/feed/payload.bin" => Response {
            headers: Vec::new(),
            status: 500,
            declared_len: None,
            body: b"primary down".to_vec(),
        },
        "/feed/mirror.bin" => {
            counter.fetch_add(1, Ordering::SeqCst);
            feed_route(index, path, range)
        }
        _ => feed_route(index, path, range),
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let (_dir, base_path) = write_base(&base);

    let checked = manager.check("1.0.0", 1).unwrap().checked.unwrap();
    let staged = manager
        .stage_with_base(&checked, Some(&base_path), StageLimits::default())
        .unwrap();
    assert_eq!(std::fs::read(&staged.payload).unwrap(), target);
    assert!(
        mirror_hits.load(Ordering::SeqCst) >= 1,
        "expected the artifact mirror to be used"
    );
}

#[test]
fn http_manifest_over_the_size_limit_is_rejected_before_parsing() {
    let feed = Arc::new(build_feed(b"payload", json!({})));
    let feed_route = route_feed(Arc::clone(&feed));
    // v3: the manifest URL carries the unified envelope, capped by the
    // envelope limit (C++ kMaxEnvelopeBytes).
    let limit = relayup_core::envelope::MAX_ENVELOPE_BYTES;
    let handler: Handler = Arc::new(move |index, path, range| match path {
        // 声明一个超限长度即可，无需真的传输 16 MiB。
        "/feed/manifest.json" => Response {
            headers: Vec::new(),
            status: 200,
            declared_len: Some((limit as usize) + 1),
            body: Vec::new(),
        },
        _ => feed_route(index, path, range),
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidManifest);
}

#[test]
fn http_manifest_with_deep_json_nesting_is_rejected() {
    let feed = Arc::new(build_feed(b"payload", json!({})));
    let feed_route = route_feed(Arc::clone(&feed));
    let mut deep = String::new();
    for _ in 0..(relayup_core::manifest::MAX_JSON_DEPTH + 8) {
        deep.push('[');
    }
    deep.push('0');
    for _ in 0..(relayup_core::manifest::MAX_JSON_DEPTH + 8) {
        deep.push(']');
    }
    // v3: the deep document rides inside the envelope payload, so the depth
    // guard fires when the manifest body is parsed.
    let signature = relayup_core::envelope::canonical_base64_encode(&[0u8; 64]);
    let served = raw_envelope(
        &relayup_core::envelope::canonical_base64_encode(deep.as_bytes()),
        &signature,
        None,
    );
    let n = served.len();
    let handler: Handler = Arc::new(move |index, path, range| match path {
        "/feed/manifest.json" => Response {
            headers: Vec::new(),
            status: 200,
            declared_len: Some(n),
            body: served.clone(),
        },
        _ => feed_route(index, path, range),
    });
    let server = TestServer::start(handler);
    let (manager, _work) = manager(&server, &feed);
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidManifest);
    assert!(
        error.message.contains("nesting"),
        "unexpected message: {}",
        error.message
    );
}
