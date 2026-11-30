use crate::error::{Error, ErrorCode, Result};
use crate::hash::sha256_bytes;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;

pub struct KeyPair {
    signing: SigningKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn from_secret_base64(value: &str) -> Result<Self> {
        let bytes = BASE64
            .decode(value.trim())
            .map_err(|error| Error::new(ErrorCode::InvalidManifest, "key", error.to_string()))?;
        let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            Error::new(
                ErrorCode::InvalidManifest,
                "key",
                format!("secret key must be 32 bytes, got {}", bytes.len()),
            )
        })?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.signing.verifying_key().to_bytes())
    }

    pub fn secret_key_base64(&self) -> String {
        BASE64.encode(self.signing.to_bytes())
    }

    pub fn key_id(&self) -> String {
        key_id_for_public(&self.signing.verifying_key().to_bytes())
    }

    pub fn sign_bytes(&self, message: &[u8]) -> String {
        BASE64.encode(self.signing.sign(message).to_bytes())
    }
}

pub fn key_id_for_public(public_key: &[u8]) -> String {
    sha256_bytes(public_key).chars().take(32).collect()
}

#[derive(Clone, Debug)]
struct TrustedKey {
    id: Option<String>,
    revoked: bool,
    key: VerifyingKey,
}

#[derive(Clone, Debug, Default)]
pub struct Keyring {
    keys: Vec<TrustedKey>,
}

impl Keyring {
    /// Accepts `id=base64`, `base64`, and `!id=base64` (revoked) specifications.
    pub fn from_specs(specs: &[String]) -> Result<Self> {
        if specs.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "keyring",
                "at least one trusted public key is required",
            ));
        }
        let mut keys = Vec::new();
        for spec in specs {
            let spec = spec.trim();
            if spec.is_empty() {
                continue;
            }
            let (revoked, spec) = match spec.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, spec),
            };
            // Public keys with padding (`...=`) must not be mistaken for
            // `id=base64` specs. Only split when the whole string is not itself
            // a valid 32-byte public key.
            let whole_is_key = BASE64
                .decode(spec)
                .map(|bytes| bytes.len() == 32)
                .unwrap_or(false);
            let (id, encoded) = if whole_is_key {
                (None, spec)
            } else {
                match spec.split_once('=') {
                    Some((id, encoded)) => {
                        let id = id.trim();
                        if id.is_empty() {
                            return Err(Error::new(
                                ErrorCode::InvalidManifest,
                                "keyring",
                                "empty key id in public key spec",
                            ));
                        }
                        (Some(id.to_string()), encoded.trim())
                    }
                    None => (None, spec),
                }
            };
            let bytes = BASE64.decode(encoded).map_err(|error| {
                Error::new(
                    ErrorCode::SignatureInvalid,
                    "keyring",
                    format!("invalid public key base64: {error}"),
                )
            })?;
            let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                Error::new(
                    ErrorCode::SignatureInvalid,
                    "keyring",
                    format!("public key must be 32 bytes, got {}", bytes.len()),
                )
            })?;
            let key = VerifyingKey::from_bytes(&bytes).map_err(|error| {
                Error::new(
                    ErrorCode::SignatureInvalid,
                    "keyring",
                    format!("invalid Ed25519 public key: {error}"),
                )
            })?;
            if let Some(id) = &id {
                if keys
                    .iter()
                    .any(|existing: &TrustedKey| existing.id.as_deref() == Some(id.as_str()))
                {
                    return Err(Error::new(
                        ErrorCode::InvalidManifest,
                        "keyring",
                        format!("duplicate public key id: {id}"),
                    ));
                }
            }
            keys.push(TrustedKey { id, revoked, key });
        }
        if keys.iter().all(|key| key.revoked) {
            return Err(Error::new(
                ErrorCode::SignatureInvalid,
                "keyring",
                "all trusted public keys are revoked",
            ));
        }
        Ok(Self { keys })
    }

    /// Verifies the detached signature over the raw manifest bytes. Returns the
    /// key id that actually verified the signature (empty when the key had no id).
    pub fn verify_manifest(
        &self,
        raw: &[u8],
        signature_base64: &str,
        declared_key_id: Option<&str>,
    ) -> Result<String> {
        let signature_bytes = BASE64.decode(signature_base64.trim()).map_err(|error| {
            Error::new(
                ErrorCode::SignatureInvalid,
                "signature",
                format!("invalid signature base64: {error}"),
            )
        })?;
        let signature = Signature::from_slice(&signature_bytes).map_err(|error| {
            Error::new(
                ErrorCode::SignatureInvalid,
                "signature",
                format!("invalid Ed25519 signature: {error}"),
            )
        })?;

        let declared_key_id = declared_key_id.filter(|value| !value.is_empty());
        let candidates: Vec<&TrustedKey> = if let Some(declared) = declared_key_id {
            let matching: Vec<&TrustedKey> = self
                .keys
                .iter()
                .filter(|key| key.id.as_deref() == Some(declared))
                .collect();
            if matching.is_empty() {
                return Err(Error::new(
                    ErrorCode::SignatureInvalid,
                    "signature",
                    format!("manifest key id is not trusted: {declared}"),
                ));
            }
            if matching.iter().all(|key| key.revoked) {
                return Err(Error::new(
                    ErrorCode::SignatureInvalid,
                    "signature",
                    format!("manifest key id is revoked: {declared}"),
                ));
            }
            matching.into_iter().filter(|key| !key.revoked).collect()
        } else {
            self.keys.iter().filter(|key| !key.revoked).collect()
        };

        for key in candidates {
            if key.key.verify(raw, &signature).is_ok() {
                return Ok(key.id.clone().unwrap_or_default());
            }
        }
        Err(Error::new(
            ErrorCode::SignatureInvalid,
            "signature",
            "manifest signature does not match any trusted key",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str, keys: &KeyPair) -> String {
        format!("{id}={}", keys.public_key_base64())
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let keys = KeyPair::generate();
        let message = b"{\"hello\":\"world\"}";
        let signature = keys.sign_bytes(message);
        let keyring = Keyring::from_specs(&[spec("release", &keys)]).unwrap();
        let used = keyring
            .verify_manifest(message, &signature, Some("release"))
            .unwrap();
        assert_eq!(used, "release");
    }

    #[test]
    fn rejects_tampered_manifest() {
        let keys = KeyPair::generate();
        let signature = keys.sign_bytes(b"original");
        let keyring = Keyring::from_specs(&[keys.public_key_base64()]).unwrap();
        assert!(keyring
            .verify_manifest(b"tampered", &signature, None)
            .is_err());
    }

    #[test]
    fn rejects_unknown_and_revoked_key_ids() {
        let keys = KeyPair::generate();
        let signature = keys.sign_bytes(b"message");
        let keyring = Keyring::from_specs(&[spec("release", &keys)]).unwrap();
        assert!(keyring
            .verify_manifest(b"message", &signature, Some("other"))
            .is_err());

        let revoked = Keyring::from_specs(&[format!("!{}", spec("release", &keys))]).unwrap_err();
        assert_eq!(revoked.code, ErrorCode::SignatureInvalid);
    }

    #[test]
    fn rejects_duplicate_ids() {
        let keys = KeyPair::generate();
        let duplicate = format!("{0},{0}", spec("release", &keys));
        let specs: Vec<String> = duplicate.split(',').map(str::to_string).collect();
        assert!(Keyring::from_specs(&specs).is_err());
    }
}
