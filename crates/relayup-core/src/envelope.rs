use crate::error::{Error, ErrorCode, Result};
use crate::fsutil::MAX_MANIFEST_BYTES;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::{Map, Value};

/// v3 unified envelope version carried in the `relayup` wire field.
pub const ENVELOPE_VERSION: u64 = 1;
/// Hard cap on the serialized envelope text (C++ `kMaxEnvelopeBytes`).
pub const MAX_ENVELOPE_BYTES: u64 = 16 * 1024 * 1024;
/// Cap on the detached signature base64 text bytes accepted by the parser.
pub const MAX_SIGNATURE_TEXT_BYTES: u64 = 64 * 1024;
/// An Ed25519 signature is exactly 64 bytes.
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// A parsed v3 envelope: the decoded payload bytes, the canonical base64
/// signature text and the (optional) declared key id. The signature domain is
/// the decoded payload bytes, not the base64 text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub payload: Vec<u8>,
    pub signature_b64: String,
    pub key_id: String,
}

fn invalid_envelope(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidManifest, "envelope", message)
}

fn unsupported_envelope(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::Unsupported, "envelope", message)
}

/// ASCII whitespace as stripped by the C++ reference implementation.
fn strip_whitespace(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, ' ' | '\n' | '\r' | '\t'))
        .collect()
}

/// Strict canonical base64: after stripping ASCII whitespace the input must
/// decode and re-encode to exactly the same spelling. This rejects unpadded,
/// url-safe, mis-padded and non-canonical (dirty trailing bits) spellings.
pub fn canonical_base64_decode(text: &str, max_bytes: u64) -> Result<Vec<u8>> {
    let stripped = strip_whitespace(text);
    if stripped.is_empty() || !stripped.len().is_multiple_of(4) {
        return Err(Error::new(
            ErrorCode::SignatureInvalid,
            "base64",
            "not valid base64",
        ));
    }
    let decoded = BASE64.decode(&stripped).map_err(|error| {
        Error::new(
            ErrorCode::SignatureInvalid,
            "base64",
            format!("not valid base64: {error}"),
        )
    })?;
    if decoded.len() as u64 > max_bytes {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "base64",
            "base64 content exceeds the size limit",
        ));
    }
    if BASE64.encode(&decoded) != stripped {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "base64",
            "not canonical base64",
        ));
    }
    Ok(decoded)
}

pub fn canonical_base64_encode(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Parses a v3 unified envelope. Mirrors the C++ reference error taxonomy:
/// a valid JSON object without `relayup` is not an envelope at all
/// (Unsupported), a wrong version is Unsupported, everything structurally
/// broken inside an envelope is InvalidManifest/SignatureInvalid. All paths
/// fail closed.
pub fn parse_envelope(raw: &[u8]) -> Result<Envelope> {
    if (raw.len() as u64) > MAX_ENVELOPE_BYTES {
        return Err(invalid_envelope(format!(
            "envelope is {} bytes, limit is {MAX_ENVELOPE_BYTES} bytes",
            raw.len()
        )));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|error| invalid_envelope(format!("envelope is not UTF-8: {error}")))?;
    let root: Value = serde_json::from_str(text)
        .map_err(|error| invalid_envelope(format!("invalid envelope JSON: {error}")))?;
    let Some(object) = root.as_object() else {
        return Err(invalid_envelope("envelope is not a JSON object"));
    };
    let Some(version) = object.get("relayup") else {
        return Err(unsupported_envelope(
            "not a v3 unified envelope (missing relayup field; feeds must publish a seal-generated envelope, not a bare manifest)",
        ));
    };
    if version.as_u64() != Some(ENVELOPE_VERSION) {
        return Err(unsupported_envelope("envelope version mismatch"));
    }
    let payload_b64 = object
        .get("payload_b64")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_envelope("envelope is missing payload_b64"))?;
    let signature_b64 = object
        .get("signature_b64")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_envelope("envelope is missing signature_b64"))?;
    if let Some(key_id) = object.get("key_id") {
        if !key_id.is_string() {
            return Err(invalid_envelope("envelope key_id must be a string"));
        }
    }
    let payload = canonical_base64_decode(payload_b64, MAX_MANIFEST_BYTES)?;
    let signature = canonical_base64_decode(signature_b64, MAX_SIGNATURE_TEXT_BYTES)?;
    if signature.len() != ED25519_SIGNATURE_BYTES {
        return Err(Error::new(
            ErrorCode::SignatureInvalid,
            "envelope",
            format!(
                "signature is {} bytes, an Ed25519 signature must be exactly {ED25519_SIGNATURE_BYTES} bytes",
                signature.len()
            ),
        ));
    }
    Ok(Envelope {
        payload,
        signature_b64: BASE64.encode(&signature),
        key_id: object
            .get("key_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

/// Serializes a v3 unified envelope. `key_id` is omitted entirely unless a
/// non-empty declaration is given (a bare `--public-key` consumer must keep
/// working, and unsealed key ids must not leak into the wire).
pub fn serialize_envelope(
    payload: &[u8],
    signature_b64: &str,
    key_id: Option<&str>,
) -> Result<String> {
    if (payload.len() as u64) > MAX_MANIFEST_BYTES {
        return Err(invalid_envelope(format!(
            "payload is {} bytes, limit is {MAX_MANIFEST_BYTES} bytes",
            payload.len()
        )));
    }
    let signature = canonical_base64_decode(signature_b64, MAX_SIGNATURE_TEXT_BYTES)?;
    if signature.len() != ED25519_SIGNATURE_BYTES {
        return Err(Error::new(
            ErrorCode::SignatureInvalid,
            "envelope",
            format!(
                "signature is {} bytes, an Ed25519 signature must be exactly {ED25519_SIGNATURE_BYTES} bytes",
                signature.len()
            ),
        ));
    }
    let key_id = key_id.unwrap_or_default().trim();
    if key_id.len() > 128 {
        return Err(invalid_envelope("envelope key_id is too long"));
    }
    let mut object = Map::new();
    object.insert("relayup".to_string(), Value::from(ENVELOPE_VERSION));
    object.insert(
        "payload_b64".to_string(),
        Value::from(BASE64.encode(payload)),
    );
    object.insert(
        "signature_b64".to_string(),
        Value::from(BASE64.encode(&signature)),
    );
    if !key_id.is_empty() {
        object.insert("key_id".to_string(), Value::from(key_id));
    }
    serde_json::to_string_pretty(&Value::Object(object))
        .map_err(|error| invalid_envelope(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::KeyPair;

    fn sealed(payload: &[u8], keys: &KeyPair, key_id: Option<&str>) -> String {
        let signature = keys.sign_bytes(payload);
        serialize_envelope(payload, &signature, key_id).unwrap()
    }

    #[test]
    fn seal_parse_roundtrip_binds_signature_to_decoded_payload() {
        let keys = KeyPair::generate();
        let payload = b"{\"version\":\"1.3.0\"}";
        let text = sealed(payload, &keys, Some("k-2026"));
        let envelope = parse_envelope(text.as_bytes()).unwrap();
        assert_eq!(envelope.payload, payload);
        assert_eq!(envelope.key_id, "k-2026");
        // The signature domain is the raw payload bytes; the declared key id
        // pins verification to the key that sealed it.
        let keyring =
            crate::signature::Keyring::from_specs(&[format!(
                "k-2026={}",
                keys.public_key_base64()
            )])
            .unwrap();
        keyring
            .verify_manifest(&envelope.payload, &envelope.signature_b64, Some("k-2026"))
            .unwrap();
    }

    #[test]
    fn seal_without_key_id_omits_the_field() {
        let keys = KeyPair::generate();
        let text = sealed(b"{}", &keys, None);
        let root: Value = serde_json::from_str(&text).unwrap();
        assert!(root.get("key_id").is_none());
        assert_eq!(root["relayup"], Value::from(ENVELOPE_VERSION));
        assert_eq!(parse_envelope(text.as_bytes()).unwrap().key_id, "");
    }

    #[test]
    fn bare_manifest_is_not_an_envelope() {
        let error = parse_envelope(b"{\"product\":\"demo\",\"artifact\":{}}").unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(
            error.message.contains("relayup") && error.message.contains("bare manifest"),
            "{}",
            error.message
        );
    }

    #[test]
    fn relayup_field_must_be_present_and_equal_1() {
        // Present but wrong version (e.g. a hypothetical relayup:2) fails closed.
        let error = parse_envelope(
            br#"{"relayup":2,"payload_b64":"e30=","signature_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}"#,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(error.message.contains("version"), "{}", error.message);

        // Non-numeric or zero versions are rejected as well.
        let error = parse_envelope(br#"{"relayup":"1","payload_b64":"e30=","signature_b64":"AA=="}"#)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
    }

    #[test]
    fn non_object_json_is_rejected() {
        let error = parse_envelope(b"[1,2]").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
        let error = parse_envelope(b"not json").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
    }

    #[test]
    fn missing_or_empty_b64_fields_are_rejected() {
        let error = parse_envelope(br#"{"relayup":1,"signature_b64":"AA=="}"#).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
        assert!(error.message.contains("payload_b64"));
        let error = parse_envelope(br#"{"relayup":1,"payload_b64":"e30="}"#).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
        assert!(error.message.contains("signature_b64"));
        let error = parse_envelope(br#"{"relayup":1,"payload_b64":"","signature_b64":"AA=="}"#)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
    }

    #[test]
    fn key_id_must_be_a_string() {
        let error = parse_envelope(
            br#"{"relayup":1,"payload_b64":"e30=","signature_b64":"AA==","key_id":7}"#,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
    }

    #[test]
    fn signature_must_be_exactly_64_bytes() {
        // "c2ln" decodes to 3 bytes: structurally a valid canonical base64 but
        // not an Ed25519 signature.
        let error =
            parse_envelope(br#"{"relayup":1,"payload_b64":"e30=","signature_b64":"c2ln"}"#)
                .unwrap_err();
        assert_eq!(error.code, ErrorCode::SignatureInvalid);
    }

    #[test]
    fn non_canonical_base64_variants_are_rejected() {
        let sixtyfour = BASE64.encode(vec![7u8; 64]);
        let cases = [
            // Unpadded spelling of a canonical payload.
            sixtyfour.trim_end_matches('=').to_string(),
            // Dirty trailing bits in the last symbol: not a canonical spelling.
            "ab==".to_string(),
            // url-safe spelling of a string containing url-safe-only chars.
            "ab-c".to_string(),
            // Padding in a wrong position.
            "=abc".to_string(),
            // Not a multiple of 4.
            "abc".to_string(),
        ];
        for case in cases {
            let error = parse_envelope(
                format!(
                    r#"{{"relayup":1,"payload_b64":"e30=","signature_b64":"{case}"}}"#
                )
                .as_bytes(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    error.code,
                    ErrorCode::InvalidManifest | ErrorCode::SignatureInvalid
                ),
                "case {case} accepted"
            );
            assert!(
                error.message.contains("base64") || error.message.contains("signature is"),
                "case {case}: {}",
                error.message
            );
        }
    }

    #[test]
    fn ascii_whitespace_inside_base64_is_tolerated_like_the_reference() {
        // C++ strips ASCII whitespace before the canonical check, so a wrapped
        // but otherwise canonical spelling parses and re-normalizes.
        let sixtyfour = BASE64.encode(vec![7u8; 64]);
        let wrapped = format!("{} {}", &sixtyfour[..10], &sixtyfour[10..]);
        let envelope = parse_envelope(
            format!(
                r#"{{"relayup":1,"payload_b64":"e30=","signature_b64":"{wrapped}"}}"#
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(envelope.signature_b64, sixtyfour);
    }

    #[test]
    fn payload_over_the_manifest_cap_is_rejected() {
        let huge = BASE64.encode(vec![b'a'; (MAX_MANIFEST_BYTES + 1) as usize]);
        let mut signature = vec![0u8; 64];
        signature[0] = 1;
        let text = format!(
            r#"{{"relayup":1,"payload_b64":"{huge}","signature_b64":"{}"}}"#,
            BASE64.encode(&signature)
        );
        let error = parse_envelope(text.as_bytes()).unwrap_err();
        assert!(error.message.contains("size limit"), "{}", error.message);
    }

    #[test]
    fn envelope_text_over_the_envelope_cap_is_rejected() {
        let raw = vec![b' '; (MAX_ENVELOPE_BYTES + 1) as usize];
        let error = parse_envelope(&raw).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidManifest);
    }

    #[test]
    fn swapped_payload_is_reported_as_an_invalid_signature_not_a_parse_error() {
        let keys = KeyPair::generate();
        let text = sealed(b"{\"a\":1}", &keys, None);
        let mut root: Value = serde_json::from_str(&text).unwrap();
        root["payload_b64"] = Value::from(BASE64.encode(b"{\"b\":2}"));
        let tampered = root.to_string();
        let envelope = parse_envelope(tampered.as_bytes()).unwrap();
        let keyring = crate::signature::Keyring::from_specs(&[keys.public_key_base64()]).unwrap();
        let error = keyring
            .verify_manifest(&envelope.payload, &envelope.signature_b64, None)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::SignatureInvalid);
    }
}
