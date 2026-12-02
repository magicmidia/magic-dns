//! DNSSEC keys kept in an HSM (decisão 8-5): keys with `storage = pkcs11` sign through the PKCS#11 module
//! configured in the gateway; the private key never leaves the token.
//!
//! Environment: `MAGICDNS_GATEWAY_PKCS11_MODULE` (path of the `.so`), `MAGICDNS_GATEWAY_PKCS11_TOKEN` (token
//! label), `MAGICDNS_GATEWAY_PKCS11_PIN` (user PIN). The key row's `private_key` holds the object's `CKA_LABEL`.

use std::sync::{Arc, Mutex};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use hickory_proto::dnssec::{Algorithm, DnsSecError, DnsSecResult, PublicKeyBuf, SigningKey, TBS};

use crate::dnssec::KeyStore;

/// Logged-in session on the configured token (PKCS#11 sessions are not thread-safe: one mutex).
#[derive(Clone)]
pub struct Hsm {
    session: Arc<Mutex<Session>>,
}

impl std::fmt::Debug for Hsm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hsm")
    }
}

impl Hsm {
    /// Loads `module`, finds the token labelled `token` and logs in with `pin`.
    ///
    /// # Errors
    /// Module, token or PIN problems.
    pub fn open(module: &str, token: &str, pin: &str) -> anyhow::Result<Self> {
        let ctx = Pkcs11::new(module)?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        let slot = ctx
            .get_slots_with_token()?
            .into_iter()
            .find(|s| {
                ctx.get_token_info(*s)
                    .is_ok_and(|t| t.label().trim_end() == token)
            })
            .ok_or_else(|| anyhow::anyhow!("PKCS#11 token {token} not found"))?;
        let session = ctx.open_ro_session(slot)?;
        session.login(UserType::User, Some(&AuthPin::from(pin.to_owned())))?;
        Ok(Self {
            session: Arc::new(Mutex::new(session)),
        })
    }

    /// From the environment; `None` when no module is configured.
    ///
    /// # Errors
    /// Module configured but unusable.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let Ok(module) = std::env::var("MAGICDNS_GATEWAY_PKCS11_MODULE") else {
            return Ok(None);
        };
        let token = std::env::var("MAGICDNS_GATEWAY_PKCS11_TOKEN")
            .map_err(|_| anyhow::anyhow!("MAGICDNS_GATEWAY_PKCS11_TOKEN is required"))?;
        let pin = std::env::var("MAGICDNS_GATEWAY_PKCS11_PIN")
            .map_err(|_| anyhow::anyhow!("MAGICDNS_GATEWAY_PKCS11_PIN is required"))?;
        Self::open(&module, &token, &pin).map(Some)
    }

    fn find(&self, class: ObjectClass, label: &str) -> anyhow::Result<ObjectHandle> {
        let session = self
            .session
            .lock()
            .map_err(|_| anyhow::anyhow!("PKCS#11 session poisoned"))?;
        session
            .find_objects(&[
                Attribute::Class(class),
                Attribute::Label(label.as_bytes().to_vec()),
            ])?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("PKCS#11 object {label} ({class}) not found"))
    }

    /// DNSKEY public key bytes of the key pair labelled `label` (RFC 6605, RFC 8080, RFC 3110 formats).
    fn public_key(&self, label: &str, algorithm: Algorithm) -> anyhow::Result<Vec<u8>> {
        let handle = self.find(ObjectClass::PUBLIC_KEY, label)?;
        let session = self
            .session
            .lock()
            .map_err(|_| anyhow::anyhow!("PKCS#11 session poisoned"))?;
        if algorithm == Algorithm::RSASHA256 {
            let attrs = session.get_attributes(
                handle,
                &[AttributeType::PublicExponent, AttributeType::Modulus],
            )?;
            let (mut exponent, mut modulus) = (Vec::new(), Vec::new());
            for a in attrs {
                match a {
                    Attribute::PublicExponent(e) => exponent = e,
                    Attribute::Modulus(m) => modulus = m,
                    _ => {}
                }
            }
            return Ok(rsa_dnskey(&exponent, &modulus));
        }
        let point = session
            .get_attributes(handle, &[AttributeType::EcPoint])?
            .into_iter()
            .find_map(|a| match a {
                Attribute::EcPoint(p) => Some(p),
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("{label}: no CKA_EC_POINT"))?;
        Ok(ec_dnskey(&point))
    }
}

/// `CKA_EC_POINT` (DER OCTET STRING, or raw) → DNSKEY bytes: `x || y` (ECDSA) or the 32-byte key (Ed25519).
fn ec_dnskey(point: &[u8]) -> Vec<u8> {
    let inner = match point {
        [0x04, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
        [0x04, 0x81, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
        other => other,
    };
    match inner {
        [0x04, xy @ ..] if xy.len() == 64 || xy.len() == 96 => xy.to_vec(),
        other => other.to_vec(),
    }
}

/// RFC 3110 §2: exponent length, exponent, modulus (leading zero bytes stripped).
fn rsa_dnskey(exponent: &[u8], modulus: &[u8]) -> Vec<u8> {
    let strip = |b: &[u8]| -> Vec<u8> {
        let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
        b[first..].to_vec()
    };
    let (e, m) = (strip(exponent), strip(modulus));
    let mut out = Vec::with_capacity(3 + e.len() + m.len());
    if let Ok(len) = u8::try_from(e.len()) {
        out.push(len);
    } else {
        out.push(0);
        out.extend_from_slice(&u16::try_from(e.len()).unwrap_or(u16::MAX).to_be_bytes());
    }
    out.extend_from_slice(&e);
    out.extend_from_slice(&m);
    out
}

struct HsmKey {
    hsm: Hsm,
    handle: ObjectHandle,
    algorithm: Algorithm,
    public_key: Vec<u8>,
}

impl SigningKey for HsmKey {
    fn sign(&self, tbs: &TBS) -> DnsSecResult<Vec<u8>> {
        let data = tbs.as_ref();
        let err = |e: String| DnsSecError::from(e);
        let session = self
            .hsm
            .session
            .lock()
            .map_err(|_| err("PKCS#11 session poisoned".into()))?;
        let signed = match self.algorithm {
            // CKM_ECDSA signs a digest and returns r || s, the RFC 6605 wire format.
            Algorithm::ECDSAP256SHA256 => session.sign(
                &Mechanism::Ecdsa,
                self.handle,
                ring::digest::digest(&ring::digest::SHA256, data).as_ref(),
            ),
            Algorithm::ECDSAP384SHA384 => session.sign(
                &Mechanism::Ecdsa,
                self.handle,
                ring::digest::digest(&ring::digest::SHA384, data).as_ref(),
            ),
            Algorithm::ED25519 => session.sign(
                &Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
                self.handle,
                data,
            ),
            _ => session.sign(&Mechanism::Sha256RsaPkcs, self.handle, data),
        };
        signed.map_err(|e| err(format!("PKCS#11 sign: {e}")))
    }

    fn to_public_key(&self) -> DnsSecResult<PublicKeyBuf> {
        Ok(PublicKeyBuf::new(self.public_key.clone(), self.algorithm))
    }

    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

impl KeyStore for Hsm {
    fn signer(&self, label: &str, algorithm: Algorithm) -> anyhow::Result<Box<dyn SigningKey>> {
        let handle = self.find(ObjectClass::PRIVATE_KEY, label)?;
        let public_key = self.public_key(label, algorithm)?;
        Ok(Box::new(HsmKey {
            hsm: self.clone(),
            handle,
            algorithm,
            public_key,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::{KeyMaterial, Policy, Private, ZoneKeys, sign_zone};

    #[test]
    fn public_key_encodings() {
        let mut point = vec![0x04, 65, 0x04];
        point.extend([7u8; 64]);
        assert_eq!(ec_dnskey(&point), vec![7u8; 64]);
        assert_eq!(ec_dnskey(&[0x04, 2, 1, 2]), vec![1, 2]);
        assert_eq!(
            rsa_dnskey(&[0, 1, 0, 1], &[0, 0xC1]),
            vec![3, 1, 0, 1, 0xC1]
        );
    }

    /// Contract test (`MAGICDNS_CONTRACT_TESTS=1`, `SoftHSM` in a container): module from
    /// `MAGICDNS_TEST_PKCS11_MODULE` (default Debian path) and `SOFTHSM2_CONF`. Initializes token
    /// `magicdns-test` if needed, creates an ECDSA P-256 ZSK in it and signs a zone.
    #[test]
    #[allow(clippy::too_many_lines)] // token setup + signing, linear
    fn signs_a_zone_with_a_softhsm_key() {
        let module = std::env::var("MAGICDNS_TEST_PKCS11_MODULE")
            .unwrap_or_else(|_| "/usr/lib/softhsm/libsofthsm2.so".to_owned());
        let contract = std::env::var("MAGICDNS_CONTRACT_TESTS").as_deref() == Ok("1");
        if !contract || !std::path::Path::new(&module).exists() {
            eprintln!("skipped: needs MAGICDNS_CONTRACT_TESTS=1 and a PKCS#11 module at {module}");
            return;
        }
        let (token, pin) = ("magicdns-test", "1234");
        let label = {
            let ctx = Pkcs11::new(&module).expect("module");
            ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
                .expect("init");
            let has_token = ctx
                .get_slots_with_token()
                .expect("slots")
                .into_iter()
                .any(|s| {
                    ctx.get_token_info(s)
                        .is_ok_and(|t| t.label().trim_end() == token)
                });
            if !has_token {
                let slot = ctx.get_all_slots().expect("slots")[0];
                let so = AuthPin::from(pin.to_owned());
                ctx.init_token(slot, &so, token).expect("init token");
                let session = ctx.open_rw_session(slot).expect("session");
                session.login(UserType::So, Some(&so)).expect("so login");
                session
                    .init_pin(&AuthPin::from(pin.to_owned()))
                    .expect("pin");
            }
            let slot = ctx
                .get_slots_with_token()
                .expect("slots")
                .into_iter()
                .find(|s| {
                    ctx.get_token_info(*s)
                        .is_ok_and(|t| t.label().trim_end() == token)
                })
                .expect("token");
            let session = ctx.open_rw_session(slot).expect("rw");
            session
                .login(UserType::User, Some(&AuthPin::from(pin.to_owned())))
                .expect("login");
            let name = format!(
                "zsk-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            );
            let label = name.as_bytes().to_vec();
            // P-256 OID 1.2.840.10045.3.1.7
            let params = vec![0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
            session
                .generate_key_pair(
                    &Mechanism::EccKeyPairGen,
                    &[
                        Attribute::Token(true),
                        Attribute::Verify(true),
                        Attribute::EcParams(params),
                        Attribute::Label(label.clone()),
                    ],
                    &[
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Sign(true),
                        Attribute::Label(label),
                    ],
                )
                .expect("keypair");
            // The library stays initialized until C_Finalize; Hsm::open initializes it again.
            drop(session);
            ctx.finalize().expect("finalize");
            name
        };
        let hsm = Hsm::open(&module, token, pin).expect("hsm");
        let public_key = hsm
            .public_key(&label, Algorithm::ECDSAP256SHA256)
            .expect("public key");
        let mut keys = vec![crate::dnssec::tests::key(true)];
        keys.push(KeyMaterial {
            ksk: false,
            algorithm: 13,
            public_key,
            private: Private::Pkcs11(label.clone()),
            active: true,
        });
        let records = crate::dnssec::tests::records();
        let out = sign_zone(
            "corp.test.",
            7,
            &crate::dnssec::tests::soa(),
            &records,
            &ZoneKeys {
                keys: &keys,
                imported: &[],
                hsm: Some(&hsm),
            },
            &Policy::default(),
            1_800_000_000,
        )
        .expect("signed with the HSM key");
        crate::dnssec::tests::verify_all(&records, &out);
    }
}
