//! Node identity (docs/07): one-time registration with a token, mTLS certificate from the internal
//! CA, renewal before expiry. The private key is generated here and never leaves the node.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use magic_dns_proto::v1::node_service_client::NodeServiceClient;
use magic_dns_proto::v1::{RegisterNodeRequest, RenewCertificateRequest};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity as TlsIdentity};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::SyncConfig;

/// Renew when less than this fraction of the validity remains.
const RENEW_REMAINING: f64 = 1.0 / 3.0;

#[derive(Debug, Clone)]
pub struct Identity {
    pub node_id: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
}

fn dir(storage: &Path) -> PathBuf {
    storage.join("tls")
}
pub(crate) fn write_atomic(path: &Path, contents: &str, secret: bool) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents)?;
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = secret;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl Identity {
    /// Loads the identity saved by a previous registration, if any.
    ///
    /// # Errors
    /// Unreadable files.
    pub fn load(storage: &Path) -> anyhow::Result<Option<Self>> {
        let d = dir(storage);
        if !d.join("node_id").exists() {
            return Ok(None);
        }
        Ok(Some(Self {
            node_id: std::fs::read_to_string(d.join("node_id"))?
                .trim()
                .to_owned(),
            cert_pem: std::fs::read_to_string(d.join("node.pem"))?,
            key_pem: std::fs::read_to_string(d.join("node.key"))?,
            ca_pem: std::fs::read_to_string(d.join("ca.pem"))?,
        }))
    }

    /// Atomic per file (write temp + rename), `node_id` last: a crash never leaves a half identity.
    fn save(&self, storage: &Path) -> anyhow::Result<()> {
        let d = dir(storage);
        std::fs::create_dir_all(&d)?;
        write_atomic(&d.join("node.key"), &self.key_pem, true)?;
        write_atomic(&d.join("node.pem"), &self.cert_pem, false)?;
        write_atomic(&d.join("ca.pem"), &self.ca_pem, false)?;
        write_atomic(&d.join("node_id"), &self.node_id, false)?;
        Ok(())
    }
    pub fn tls_identity(&self) -> TlsIdentity {
        TlsIdentity::from_pem(&self.cert_pem, &self.key_pem)
    }

    /// Seconds of validity left and total validity of the current certificate.
    fn validity(&self) -> Option<(i64, i64)> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(self.cert_pem.as_bytes()).ok()?;
        let (_, cert) = X509Certificate::from_der(&pem.contents).ok()?;
        let v = cert.validity();
        let now =
            i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
        Some((
            v.not_after.timestamp() - now,
            v.not_after.timestamp() - v.not_before.timestamp(),
        ))
    }

    #[must_use]
    pub fn needs_renewal(&self) -> bool {
        #[allow(clippy::cast_precision_loss)] // seconds fit easily in f64 precision for this ratio
        self.validity().is_none_or(|(left, total)| {
            total <= 0 || (left as f64) < (total as f64) * RENEW_REMAINING
        })
    }
}

fn csr(node_name: &str) -> anyhow::Result<(String, String)> {
    let key = rcgen::KeyPair::generate().context("key generation")?;
    let mut params =
        rcgen::CertificateParams::new(vec![node_name.to_owned()]).context("csr params")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, node_name);
    let csr = params
        .serialize_request(&key)
        .context("csr")?
        .pem()
        .context("csr pem")?;
    Ok((csr, key.serialize_pem()))
}

/// TLS client config trusting only the internal CA, optionally presenting the node identity.
pub fn client_tls(cfg: &SyncConfig, ca_pem: &str, identity: Option<&Identity>) -> ClientTlsConfig {
    let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca_pem));
    if let Some(name) = &cfg.gateway_tls_name {
        tls = tls.domain_name(name.clone());
    }
    if let Some(id) = identity {
        tls = tls.identity(id.tls_identity());
    }
    tls
}

async fn channel(cfg: &SyncConfig, tls: ClientTlsConfig) -> anyhow::Result<Channel> {
    Ok(Endpoint::from_shared(cfg.gateway.clone())?
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .connect()
        .await?)
}

/// First start: registers with the one-time token and stores the identity.
///
/// # Errors
/// Missing CA file, gateway unreachable or token rejected.
pub async fn register(cfg: &SyncConfig, storage: &Path, token: &str) -> anyhow::Result<Identity> {
    let ca = std::fs::read_to_string(&cfg.ca_file)
        .with_context(|| format!("reading CA certificate {}", cfg.ca_file.display()))?;
    let (csr_pem, key_pem) = csr(&cfg.node_name)?;
    let mut client = NodeServiceClient::new(channel(cfg, client_tls(cfg, &ca, None)).await?);
    let answer = client
        .register_node(RegisterNodeRequest {
            token: token.to_owned(),
            name: cfg.node_name.clone(),
            csr_pem,
            version: env!("CARGO_PKG_VERSION").into(),
        })
        .await
        .context("registration rejected")?
        .into_inner();
    let identity = Identity {
        node_id: answer.node_id,
        cert_pem: answer.certificate_pem,
        key_pem,
        ca_pem: answer.ca_pem,
    };
    identity.save(storage)?;
    Ok(identity)
}

/// Renews the certificate in place when it is close to expiry. Returns the new identity, if renewed.
///
/// # Errors
/// Gateway unreachable or renewal rejected (e.g. isolated node).
pub async fn renew_if_needed(
    cfg: &SyncConfig,
    storage: &Path,
    current: &Identity,
) -> anyhow::Result<Option<Identity>> {
    if !current.needs_renewal() {
        return Ok(None);
    }
    let (csr_pem, key_pem) = csr(&cfg.node_name)?;
    let mut client = NodeServiceClient::new(
        channel(cfg, client_tls(cfg, &current.ca_pem, Some(current))).await?,
    );
    let answer = client
        .renew_certificate(RenewCertificateRequest { csr_pem })
        .await?
        .into_inner();
    let renewed = Identity {
        node_id: current.node_id.clone(),
        cert_pem: answer.certificate_pem,
        key_pem,
        ca_pem: answer.ca_pem,
    };
    renewed.save(storage)?;
    Ok(Some(renewed))
}

/// Opens an mTLS channel to the gateway with the node identity.
///
/// # Errors
/// Gateway unreachable or TLS failure.
pub async fn mtls_channel(cfg: &SyncConfig, identity: &Identity) -> anyhow::Result<Channel> {
    channel(cfg, client_tls(cfg, &identity.ca_pem, Some(identity))).await
}
