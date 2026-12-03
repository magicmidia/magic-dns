//! Certificate for DoT/DoH/DoQ (docs/12 §5): one hot-swappable key shared by every listener, from
//! local files or fetched from the Control Plane (and cached on disk so a restart without the
//! Control Plane keeps serving, ADR-002).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwapOption;
use magic_dns_proto::v1::GetTlsCertificateRequest;
use magic_dns_proto::v1::node_service_client::NodeServiceClient;
use rustls::ServerConfig;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// How often the node asks the Control Plane for its certificate (renewals and replacements).
const POLL: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Default)]
pub struct Certs {
    current: ArcSwapOption<CertifiedKey>,
    pem: ArcSwapOption<String>,
    /// Unix time the certificate expires (0 = none loaded).
    pub not_after: AtomicI64,
    /// Internal CA (`<storage>/tls/ca.pem`, written at registration) for `XoT` mutual TLS.
    client_ca: OnceLock<Arc<rustls::RootCertStore>>,
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.load_full()
    }
}

/// `XoT` secondaries present the node certificate to the primary.
impl ResolvesClientCert for Certs {
    fn resolve(
        &self,
        _hints: &[&[u8]],
        _schemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.current.load_full()
    }

    fn has_certs(&self) -> bool {
        self.current.load().is_some()
    }
}

impl Certs {
    /// Replaces the served certificate (chain + key, PEM).
    ///
    /// # Errors
    /// Unparseable chain or key, unsupported key type.
    pub fn set_pem(&self, cert_pem: &str, key_pem: &str) -> anyhow::Result<()> {
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .context("certificate chain")?;
        let leaf = chain.first().context("empty certificate chain")?;
        let (_, parsed) = x509_parser::parse_x509_certificate(leaf).context("certificate")?;
        let not_after = parsed.validity().not_after.timestamp();
        if let Ok(x509_parser::public_key::PublicKey::RSA(rsa)) = parsed.public_key().parsed() {
            anyhow::ensure!(
                rsa.key_size() >= 2048,
                "RSA key of {} bits (minimum 2048)",
                rsa.key_size()
            );
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("private key")?;
        // Checks the key against the leaf certificate before anything is swapped in.
        let certified =
            CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())
                .context("private key does not match the certificate")?;
        self.current.store(Some(Arc::new(certified)));
        self.pem.store(Some(Arc::new(cert_pem.to_owned())));
        self.not_after.store(not_after, Relaxed);
        Ok(())
    }

    /// `ServerConfig` with these certificates and `alpn` (TLS 1.3 only for QUIC).
    ///
    /// # Errors
    /// Invalid protocol selection (never with the built-in provider).
    pub fn server_config(
        self: &Arc<Self>,
        alpn: &[&[u8]],
        tls13_only: bool,
    ) -> anyhow::Result<ServerConfig> {
        let builder =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()));
        let builder = if tls13_only {
            builder.with_protocol_versions(&[&rustls::version::TLS13])?
        } else {
            builder.with_safe_default_protocol_versions()?
        };
        let mut cfg = builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(cfg)
    }

    /// `DoT`/`DoH` config from the runtime (docs/16 A15): `[tls] min_version`, `session_resumption`
    /// and, for `DoT` with `xot_mutual_tls`, an optional client certificate of the internal CA
    /// (checked again before a transfer, see `server::serve_stream`).
    ///
    /// # Errors
    /// Invalid protocol selection or CA (never with the built-in provider).
    pub fn stream_config(
        self: &Arc<Self>,
        alpn: &[&[u8]],
        tuned: &crate::tuning::Tuned,
    ) -> anyhow::Result<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider));
        let builder = if tuned.tls13_only {
            builder.with_protocol_versions(&[&rustls::version::TLS13])?
        } else {
            builder.with_safe_default_protocol_versions()?
        };
        let builder = match self.client_ca.get() {
            Some(roots) if tuned.xot && tuned.xot_mutual_tls && alpn == [&b"dot"[..]] => builder
                .with_client_cert_verifier(
                    rustls::server::WebPkiClientVerifier::builder_with_provider(
                        Arc::clone(roots),
                        provider,
                    )
                    .allow_unauthenticated()
                    .build()?,
                ),
            _ => builder.with_no_client_auth(),
        };
        let mut cfg = builder.with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        if tuned.session_resumption {
            cfg.ticketer = rustls::crypto::ring::Ticketer::new()?;
        } else {
            cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            cfg.send_tls13_tickets = 0;
        }
        Ok(cfg)
    }

    /// Client config of `XoT` secondaries (RFC 9103: TLS 1.3, ALPN `dot`): public roots plus the
    /// internal CA; presents this node's certificate when it has one (mutual TLS on the primary).
    ///
    /// # Errors
    /// Invalid protocol selection (never with the built-in provider).
    pub fn xot_client_config(self: &Arc<Self>) -> anyhow::Result<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(ca) = self.client_ca.get() {
            roots.roots.extend(ca.roots.iter().cloned());
        }
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesClientCert>);
        cfg.alpn_protocols = vec![b"dot".to_vec()];
        Ok(cfg)
    }

    /// Trusts `ca_pem` for client certificates (`XoT` mTLS); set once at start.
    pub fn set_client_ca(&self, ca_pem: &str) {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()).flatten() {
            let _ = roots.add(cert);
        }
        if !roots.is_empty() {
            let _ = self.client_ca.set(Arc::new(roots));
        }
    }
}

/// Client ID (docs/12 §5): the first label of the SNI. Matches only if a policy lists it.
#[must_use]
pub fn client_id(sni: Option<&str>) -> Option<&str> {
    let (label, rest) = sni?.split_once('.')?;
    (!rest.is_empty() && valid_id(label)).then_some(label)
}

/// `[a-z0-9-]{1,63}` (case-insensitive).
#[must_use]
pub fn valid_id(id: &str) -> bool {
    (1..=63).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn cache_paths(storage: &Path) -> (PathBuf, PathBuf) {
    let dir = storage.join("tls");
    (dir.join("dns-cert.pem"), dir.join("dns-key.pem"))
}

/// No certificate yet, the internal CA (`<storage>/tls/ca.pem`) trusted when present.
#[must_use]
pub fn with_ca(storage: &Path) -> Arc<Certs> {
    let certs = Arc::new(Certs::default());
    if let Ok(ca) = std::fs::read_to_string(storage.join("tls").join("ca.pem")) {
        certs.set_client_ca(&ca);
    }
    certs
}

/// Loads local files, or the copy cached from the Control Plane.
///
/// # Errors
/// Unreadable or invalid local files (a missing cache is not an error).
pub fn load(cfg: &crate::config::TlsConfig, storage: &Path) -> anyhow::Result<Arc<Certs>> {
    let certs = with_ca(storage);
    let (cert, key) = if cfg.uses_control_plane() {
        cache_paths(storage)
    } else {
        (
            cfg.cert_file.clone().context("[tls] cert_file or source")?,
            cfg.key_file.clone().context("[tls] key_file")?,
        )
    };
    match (
        std::fs::read_to_string(&cert),
        std::fs::read_to_string(&key),
    ) {
        (Ok(c), Ok(k)) => {
            if let Err(e) = certs.set_pem(&c, &k) {
                // A cached pair the new checks refuse (or a crash between the two cache writes): wait
                // for the Control Plane, which hands out a fresh pair.
                if !cfg.uses_control_plane() {
                    return Err(e);
                }
                tracing::warn!(error = %e, "cached TLS certificate rejected; waiting for the Control Plane");
            }
        }
        _ if cfg.uses_control_plane() => {
            tracing::warn!("no TLS certificate yet: DoT/DoH/DoQ wait for the Control Plane");
        }
        _ => anyhow::bail!("reading {} / {}", cert.display(), key.display()),
    }
    Ok(certs)
}

/// Fetches the node's certificate from the gateway now and every [`POLL`].
pub async fn control_plane_loop(certs: Arc<Certs>, node: Arc<crate::sync::Node>) {
    loop {
        if let Err(e) = fetch(&certs, &node).await {
            tracing::warn!(error = %e, "TLS certificate fetch failed");
        }
        // Retry sooner while nothing is loaded.
        let wait = if certs.not_after.load(Relaxed) == 0 {
            Duration::from_secs(60)
        } else {
            POLL
        };
        tokio::time::sleep(wait).await;
    }
}

async fn fetch(certs: &Certs, node: &crate::sync::Node) -> anyhow::Result<()> {
    let mut client = NodeServiceClient::new(node.channel().await?);
    let cert = client
        .get_tls_certificate(GetTlsCertificateRequest {})
        .await?
        .into_inner();
    if certs.pem.load().as_deref().map(String::as_str) == Some(cert.cert_pem.as_str()) {
        return Ok(());
    }
    certs.set_pem(&cert.cert_pem, &cert.key_pem)?;
    let (cert_path, key_path) = cache_paths(&node.storage);
    if let Some(dir) = cert_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    crate::identity::write_atomic(&cert_path, &cert.cert_pem, false)?;
    crate::identity::write_atomic(&key_path, &cert.key_pem, true)?;
    tracing::info!(not_after = cert.not_after_unix, "TLS certificate updated");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_is_the_first_sni_label() {
        assert_eq!(client_id(Some("kids.dns.example")), Some("kids"));
        assert_eq!(client_id(Some("localhost")), None);
        assert_eq!(client_id(Some("bad_id.dns.example")), None);
        assert_eq!(client_id(None), None);
    }

    #[test]
    fn loads_a_pem_pair() {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(vec!["dns.example".into()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let certs = Certs::default();
        certs
            .set_pem(&cert.pem(), &key.serialize_pem())
            .expect("pem");
        assert!(certs.not_after.load(Relaxed) > 0);
        assert!(certs.set_pem("garbage", "garbage").is_err());
        // Another key for the same certificate is refused and the served pair stays.
        let served = certs.pem.load_full();
        let other = rcgen::KeyPair::generate().expect("key");
        assert!(certs.set_pem(&cert.pem(), &other.serialize_pem()).is_err());
        assert_eq!(certs.pem.load_full(), served);
    }

    #[test]
    fn refuses_short_rsa_keys() {
        let certs = Certs::default();
        // The size is checked before the key is even read.
        let err = certs
            .set_pem(RSA_1024_CERT, "unused")
            .expect_err("1024-bit RSA");
        assert!(err.to_string().contains("1024"), "{err}");
        assert_eq!(certs.not_after.load(Relaxed), 0);
    }

    /// Self-signed RSA-1024 certificate (`openssl req -x509 -newkey rsa:1024`).
    const RSA_1024_CERT: &str = "-----BEGIN CERTIFICATE-----
MIICCDCCAXGgAwIBAgIUUVKf+zmxyjctezY9opPbeW/w9o0wDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLZG5zLmV4YW1wbGUwHhcNMjYxMTIwMTI1NjA0WhcNMzYx
MTE3MTI1NjA0WjAWMRQwEgYDVQQDDAtkbnMuZXhhbXBsZTCBnzANBgkqhkiG9w0B
AQEFAAOBjQAwgYkCgYEA68J4J8BtXDP8xR3hCPckbFA+ZZqt8M2+ivpIiVTwnJfl
GEMUM5zeEZDmrXShQZcCvTaddrs4yjHW2+sqD4G6GmMPh+qwXSVhMUG8GmuXUS24
RrYMOYNaRVxGkVP/tpV8kryZv/sLWMtfw3SkwJ3v73+ZW+5UA1/0nBswi0DfArcC
AwEAAaNTMFEwHQYDVR0OBBYEFNIGGQw00/fclcBl9F2mqjLAXhHTMB8GA1UdIwQY
MBaAFNIGGQw00/fclcBl9F2mqjLAXhHTMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI
hvcNAQELBQADgYEAm8SwiajTptrINhKQ8HeSeVvICN+Wv3eUAQjXCnW+7AvZXQkP
vVyMM4TnJWpEtDg0vjhZWPiDnHm4eeLj8bNUQPikPDC45ccgkPAPVgSv7IfnUccU
YWRX7Xdb1yanpLddzsIGWpCRsi0znX9/0uxiQ+yIkuwWXbhTvJ5GlzqBsPg=
-----END CERTIFICATE-----
";
}
