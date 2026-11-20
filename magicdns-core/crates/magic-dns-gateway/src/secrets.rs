//! Secrets encrypted by the Control Plane (docs/12 §1): `v1:` + base64(nonce(12) ‖ ciphertext ‖ tag(16)),
//! AES-256-GCM, AAD = purpose + row id (`dnssec:<id>`, `tsig:<id>`, `tls:<id>`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("MAGICDNS_GATEWAY_SECRETS_KEY must be 32 bytes in base64")]
    BadKey,
    #[error("malformed encrypted value")]
    Malformed,
    #[error("value does not decrypt with this key/purpose")]
    Decrypt,
}

/// The key-encryption key shared with the Control Plane.
pub struct Kek(LessSafeKey);

impl std::fmt::Debug for Kek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Kek(..)")
    }
}

impl Kek {
    /// # Errors
    /// Not base64 or not 32 bytes.
    pub fn from_base64(value: &str) -> Result<Self, SecretError> {
        let bytes = STANDARD
            .decode(value.trim())
            .map_err(|_| SecretError::BadKey)?;
        let key = UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| SecretError::BadKey)?;
        Ok(Self(LessSafeKey::new(key)))
    }

    /// Decrypts a `v1:` value bound to `aad`.
    ///
    /// # Errors
    /// Wrong format, wrong key or a value moved from another row/purpose.
    pub fn decrypt(&self, value: &str, aad: &str) -> Result<Vec<u8>, SecretError> {
        let raw = value
            .strip_prefix("v1:")
            .and_then(|b| STANDARD.decode(b).ok())
            .ok_or(SecretError::Malformed)?;
        if raw.len() < 12 + 16 {
            return Err(SecretError::Malformed);
        }
        let (nonce, sealed) = raw.split_at(12);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| SecretError::Malformed)?;
        let mut sealed = sealed.to_vec();
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut sealed)
            .map_err(|_| SecretError::Decrypt)?;
        Ok(plain.to_vec())
    }

    /// Encrypts like the Control Plane does (tests and tooling).
    #[cfg(test)]
    ///
    /// # Errors
    /// Never in practice (ring sealing of in-memory data).
    pub fn encrypt(&self, plain: &[u8], aad: &str, nonce: [u8; 12]) -> Result<String, SecretError> {
        let mut data = plain.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut data,
            )
            .map_err(|_| SecretError::Decrypt)?;
        Ok(format!(
            "v1:{}",
            STANDARD.encode([&nonce[..], &data].concat())
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_aad_binding() {
        let kek = Kek::from_base64(&STANDARD.encode([7u8; 32])).expect("kek");
        let sealed = kek.encrypt(b"secret", "dnssec:01A", [1; 12]).expect("seal");
        assert_eq!(kek.decrypt(&sealed, "dnssec:01A").expect("open"), b"secret");
        assert!(matches!(
            kek.decrypt(&sealed, "dnssec:01B"),
            Err(SecretError::Decrypt)
        ));
        assert!(Kek::from_base64("short").is_err());
    }
}
