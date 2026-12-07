use crate::error::{Error, ErrorCode, Result};
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const PIN_ERROR_MARKER: &str = "RELAYUP_SPKI_PIN_MISMATCH";

/// Normalizes the accepted C++ SPKI spellings: base64, base64url,
/// `sha256//` prefix and 64 hexadecimal digits. The normalized value is
/// standard base64 of a 32-byte SHA-256 digest.
pub fn normalize_spki_pin(raw: &str) -> Result<String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "http",
            "SPKI pin cannot be empty",
        ));
    }
    let text = text
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("sha256//"))
        .map_or(text, |_| &text[8..]);

    let bytes = if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex::decode(text).map_err(|_| invalid_pin("invalid hex SPKI pin"))?
    } else {
        let mut normalized = text.replace('-', "+").replace('_', "/");
        while normalized.len() % 4 != 0 {
            normalized.push('=');
        }
        base64::engine::general_purpose::STANDARD
            .decode(normalized.as_bytes())
            .map_err(|_| invalid_pin("invalid base64 SPKI pin"))?
    };
    if bytes.len() != 32 {
        return Err(invalid_pin(
            "SPKI pin must be a SHA-256 digest (base64 or 64 hex digits)",
        ));
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

pub fn normalize_spki_pins(pins: &[String]) -> Result<Vec<String>> {
    pins.iter().map(|pin| normalize_spki_pin(pin)).collect()
}

fn invalid_pin(message: &str) -> Error {
    Error::new(ErrorCode::Unsupported, "http", message)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

pub fn parse_http_target(url: &str) -> Option<TargetUrl> {
    let scheme_end = url.find("://")?;
    let scheme = url[..scheme_end].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority_begin = scheme_end + 3;
    let authority_end = url[authority_begin..]
        .find(['/', '?', '#'])
        .map(|index| authority_begin + index)
        .unwrap_or(url.len());
    let authority = &url[authority_begin..authority_end];
    let (host, port) = parse_authority(authority, if scheme == "https" { 443 } else { 80 })?;
    Some(TargetUrl { scheme, host, port })
}

fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let suffix = &rest[close + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if authority.contains(':') {
        let (host, port) = authority.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        Some((host.to_ascii_lowercase(), port.parse::<u16>().ok()?))
    } else {
        Some((authority.to_ascii_lowercase(), default_port))
    }
}

pub fn no_proxy_matches(no_proxy: &str, host: &str, port: u16) -> bool {
    if no_proxy.is_empty() {
        return false;
    }
    let target_host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase();
    no_proxy.split(',').any(|raw_entry| {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            return false;
        }
        if entry == "*" {
            return true;
        }
        let (entry_host, entry_port) = split_no_proxy_entry(entry);
        if entry_port.is_some_and(|value| value != port) {
            return false;
        }
        let entry_host = entry_host
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if entry_host.is_empty() {
            return false;
        }
        target_host == entry_host
            || (target_host.len() > entry_host.len()
                && target_host.ends_with(&entry_host)
                && target_host.as_bytes()[target_host.len() - entry_host.len() - 1] == b'.')
    })
}

fn split_no_proxy_entry(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let host = &entry[1..close + 1];
            let suffix = &rest[close + 1..];
            let port = suffix
                .strip_prefix(':')
                .and_then(|value| value.parse::<u16>().ok());
            return (host, port);
        }
    }
    if entry.chars().filter(|character| *character == ':').count() == 1 {
        if let Some((host, port)) = entry.rsplit_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                return (host, Some(port));
            }
        }
    }
    (entry, None)
}

/// Extracts the DER SubjectPublicKeyInfo from a single X.509 certificate.
/// This intentionally parses only the outer/tbs structure; signature chain
/// and hostname verification remain the TLS stack's responsibility.
pub fn extract_spki_der(certificate_der: &[u8]) -> Result<&[u8]> {
    if certificate_der.is_empty() {
        return Err(cert_security_error("certificate is empty"));
    }
    if certificate_der.len() > 4 * 1024 * 1024 {
        return Err(cert_security_error("certificate is too large"));
    }
    let mut cursor = DerCursor::new(certificate_der);
    let certificate = cursor.read_element()?;
    if certificate.tag != 0x30 || !cursor.finished() {
        return Err(cert_security_error("invalid X.509 certificate"));
    }
    let mut tbs = DerCursor::new(certificate.value);
    let tbs_element = tbs.read_element()?;
    if tbs_element.tag != 0x30 {
        return Err(cert_security_error("missing TBSCertificate"));
    }
    let mut fields = DerCursor::new(tbs_element.value);
    let mut element = fields.read_element()?;
    if element.tag == 0xA0 {
        element = fields.read_element()?;
    }
    if element.tag != 0x02 {
        return Err(cert_security_error("missing certificate serial number"));
    }
    for _ in 0..4 {
        element = fields.read_element()?;
        if element.tag != 0x30 {
            return Err(cert_security_error("invalid certificate field"));
        }
    }
    element = fields.read_element()?;
    if element.tag != 0x30 {
        return Err(cert_security_error("missing SubjectPublicKeyInfo"));
    }
    Ok(element.raw)
}

pub fn certificate_spki_pin(certificate_der: &[u8]) -> Result<String> {
    let spki = extract_spki_der(certificate_der)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki)))
}

pub fn verify_spki_pins(certificate_der: &[u8], pins: &[String]) -> Result<()> {
    if pins.is_empty() {
        return Ok(());
    }
    let actual = certificate_spki_pin(certificate_der)?;
    if normalize_spki_pins(pins)?.iter().any(|pin| pin == &actual) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::PinMismatch,
            "http",
            "SPKI pin mismatch",
        ))
    }
}

fn cert_security_error(message: &str) -> Error {
    Error::new(ErrorCode::Security, "http", message)
}

#[derive(Debug)]
pub struct PinnedVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    pins: Vec<String>,
    provider: Arc<CryptoProvider>,
}

impl PinnedVerifier {
    pub fn new(pins: Vec<String>) -> Result<Self> {
        let pins = normalize_spki_pins(&pins)?;
        let mut roots = RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs()
            .map_err(|error| Error::new(ErrorCode::Security, "tls", error.to_string()))?;
        let (valid, invalid) = roots.add_parsable_certificates(loaded);
        if valid == 0 {
            return Err(Error::new(
                ErrorCode::Security,
                "tls",
                format!("no usable native root certificates (invalid: {invalid})"),
            ));
        }
        Self::with_roots(pins, roots)
    }

    fn with_roots(pins: Vec<String>, roots: RootCertStore) -> Result<Self> {
        let pins = normalize_spki_pins(&pins)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|error| Error::new(ErrorCode::Security, "tls", error.to_string()))?;
        Ok(Self {
            webpki,
            pins,
            provider,
        })
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let result = self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if !self.pins.is_empty() {
            let actual = certificate_spki_pin(end_entity.as_ref())
                .map_err(|_| rustls::Error::General("invalid SPKI in leaf certificate".into()))?;
            if !self.pins.contains(&actual) {
                return Err(rustls::Error::General(PIN_ERROR_MARKER.into()));
            }
        }
        Ok(result)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn tls_config_for_pins(pins: &[String]) -> Result<Option<Arc<rustls::ClientConfig>>> {
    if pins.is_empty() {
        return Ok(None);
    }
    let verifier = Arc::new(PinnedVerifier::new(pins.to_vec())?);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .map_err(|error| Error::new(ErrorCode::Security, "tls", error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Some(Arc::new(config)))
}

struct DerCursor<'a> {
    input: &'a [u8],
    position: usize,
}

struct DerElement<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

impl<'a> DerCursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn finished(&self) -> bool {
        self.position == self.input.len()
    }

    fn read_element(&mut self) -> Result<DerElement<'a>> {
        let start = self.position;
        let tag = *self
            .input
            .get(self.position)
            .ok_or_else(|| cert_security_error("truncated DER tag"))?;
        self.position += 1;
        if tag & 0x1F == 0x1F {
            return Err(cert_security_error("high-tag-number DER is unsupported"));
        }
        let length_byte = *self
            .input
            .get(self.position)
            .ok_or_else(|| cert_security_error("truncated DER length"))?;
        self.position += 1;
        let length = if length_byte & 0x80 == 0 {
            length_byte as usize
        } else {
            let count = (length_byte & 0x7F) as usize;
            if count == 0 || count > 4 || self.position + count > self.input.len() {
                return Err(cert_security_error("invalid DER length"));
            }
            let mut length = 0usize;
            for _ in 0..count {
                length = length * 256 + self.input[self.position] as usize;
                self.position += 1;
            }
            length
        };
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.input.len())
            .ok_or_else(|| cert_security_error("truncated DER value"))?;
        let value = &self.input[self.position..end];
        let raw = &self.input[start..end];
        self.position = end;
        Ok(DerElement { tag, value, raw })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_accepts_cpp_spellings_and_rejects_bad_digests() {
        let digest = [0xABu8; 32];
        let standard = base64::engine::general_purpose::STANDARD.encode(digest);
        let hex = hex::encode(digest);
        let url_safe = standard.replace('+', "-").replace('/', "_");
        let expected = standard.clone();
        assert_eq!(normalize_spki_pin(&standard).unwrap(), expected);
        assert_eq!(normalize_spki_pin(&hex).unwrap(), expected);
        assert_eq!(normalize_spki_pin(&url_safe).unwrap(), expected);
        assert_eq!(
            normalize_spki_pin(&format!("sha256//{standard}")).unwrap(),
            expected
        );
        assert_eq!(
            normalize_spki_pin("not-a-pin").unwrap_err().code,
            ErrorCode::Unsupported
        );
        assert_eq!(
            normalize_spki_pin("").unwrap_err().code,
            ErrorCode::Unsupported
        );
        assert_eq!(
            normalize_spki_pin(&base64::engine::general_purpose::STANDARD.encode([1u8; 31]))
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
    }

    fn der_element(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else {
            let length = content.len().to_be_bytes();
            let first = length.iter().position(|byte| *byte != 0).unwrap();
            let count = length.len() - first;
            out.push(0x80 | count as u8);
            out.extend_from_slice(&length[first..]);
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn extracts_spki_from_minimal_x509_shape() {
        let spki = der_element(0x30, b"subject-public-key-info");
        let mut tbs_fields = der_element(0x02, &[1]);
        for _ in 0..4 {
            tbs_fields.extend_from_slice(&der_element(0x30, b"field"));
        }
        tbs_fields.extend_from_slice(&spki);
        let tbs = der_element(0x30, &tbs_fields);
        let certificate = der_element(
            0x30,
            &[tbs, der_element(0x30, b"algorithm"), vec![0x03, 0x01, 0x00]].concat(),
        );
        assert_eq!(extract_spki_der(&certificate).unwrap(), spki);
        let pin = certificate_spki_pin(&certificate).unwrap();
        assert_eq!(
            pin,
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&spki))
        );
        assert!(verify_spki_pins(&certificate, std::slice::from_ref(&pin)).is_ok());
        let old_pin = normalize_spki_pin(&hex::encode([0x11u8; 32])).unwrap();
        let rotated = vec![old_pin, pin];
        assert!(verify_spki_pins(&certificate, &rotated).is_ok());
        let mismatch = normalize_spki_pin(&hex::encode([0x42u8; 32])).unwrap();
        assert_eq!(
            verify_spki_pins(&certificate, &[mismatch])
                .unwrap_err()
                .code,
            ErrorCode::PinMismatch
        );
        assert_eq!(
            extract_spki_der(&[0x30, 0x03, 0x02, 0x01])
                .unwrap_err()
                .code,
            ErrorCode::Security
        );
    }

    #[test]
    fn real_generated_certificate_spki_is_stable() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            rcgen::DnValue::Utf8String("localhost".into()),
        );
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().as_ref();
        let spki = extract_spki_der(der).unwrap();
        assert!(!spki.is_empty());
        let pin = certificate_spki_pin(der).unwrap();
        assert_eq!(
            pin,
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki))
        );
        assert!(verify_spki_pins(der, &[pin]).is_ok());
    }

    #[test]
    fn pinned_verifier_checks_chain_then_leaf_pin() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let cert = params.self_signed(&key).unwrap();
        let der = CertificateDer::from(cert.der().to_vec());
        let pin = certificate_spki_pin(der.as_ref()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let server_name = ServerName::try_from("localhost").unwrap();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_700_000_000));

        let verifier = PinnedVerifier::with_roots(vec![pin], roots.clone()).unwrap();
        verifier
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .unwrap();
        let wrong = normalize_spki_pin(&hex::encode([9u8; 32])).unwrap();
        let verifier = PinnedVerifier::with_roots(vec![wrong], roots).unwrap();
        let error = verifier
            .verify_server_cert(&der, &[], &server_name, &[], now)
            .unwrap_err();
        assert!(error.to_string().contains(PIN_ERROR_MARKER));
    }

    #[test]
    fn no_proxy_rules_match_reference_matrix() {
        assert!(no_proxy_matches("example.com", "example.com", 443));
        assert!(no_proxy_matches("example.com", "api.example.com", 443));
        assert!(!no_proxy_matches("example.com", "notexample.com", 443));
        assert!(no_proxy_matches(".example.com", "api.example.com", 443));
        assert!(no_proxy_matches("*.example.com", "api.example.com", 443));
        assert!(no_proxy_matches("example.com:8443", "example.com", 8443));
        assert!(!no_proxy_matches("example.com:8443", "example.com", 443));
        assert!(no_proxy_matches("*", "anything.example", 443));
        assert!(no_proxy_matches("127.0.0.1,localhost", "localhost", 80));
        assert!(no_proxy_matches("[::1]:8443", "::1", 8443));
    }
}
