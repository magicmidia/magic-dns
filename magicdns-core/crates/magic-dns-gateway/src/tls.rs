//! Gateway identity (certificate from the internal CA) and client-certificate helpers.

use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tonic::transport::{Certificate, Identity, ServerTlsConfig};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::control_plane::ControlPlane;

#[derive(Debug, Serialize)]
struct CertRequest<'a> {
    csr_pem: &'a str,
    hostnames: &'a [String],
}

#[derive(Debug, Deserialize)]
pub struct CertResponse {
    pub certificate_pem: String,
    pub ca_pem: String,
}

/// PEM material of an identity issued by the internal CA.
#[derive(Debug, Clone)]
#[allow(clippy::struct_field_names)] // the _pem suffix is the point: these are PEM strings
pub struct Material {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
}

impl Material {
    /// Writes `cert.pem`, `key.pem` and `ca.pem` into `dir` (the key with owner-only permissions on Unix).
    ///
    /// # Errors
    /// I/O errors.
    pub fn write(&self, dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("cert.pem"), &self.cert_pem)?;
        std::fs::write(dir.join("ca.pem"), &self.ca_pem)?;
        let key = dir.join("key.pem");
        std::fs::write(&key, &self.key_pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Server TLS: our identity, clients optionally present a certificate signed by the CA.
    #[must_use]
    pub fn server_tls(&self) -> ServerTlsConfig {
        ServerTlsConfig::new()
            .identity(Identity::from_pem(&self.cert_pem, &self.key_pem))
            .client_ca_root(Certificate::from_pem(&self.ca_pem))
            // RegisterNode has no client certificate yet; every other RPC checks it (node_id()).
            .client_auth_optional(true)
    }
}

/// Generates a key + CSR locally and asks the Control Plane to sign it.
///
/// # Errors
/// Key generation or Control Plane errors.
pub async fn issue(
    cp: &ControlPlane,
    common_name: &str,
    hostnames: &[String],
) -> anyhow::Result<Material> {
    let key = rcgen::KeyPair::generate().context("key generation")?;
    let mut params = rcgen::CertificateParams::new(hostnames.to_vec()).context("csr params")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let csr = params
        .serialize_request(&key)
        .context("csr")?
        .pem()
        .context("csr pem")?;
    let response: CertResponse = cp
        .post(
            "/internal/v1/certificates/gateway",
            &CertRequest {
                csr_pem: &csr,
                hostnames,
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    Ok(Material {
        cert_pem: response.certificate_pem,
        key_pem: key.serialize_pem(),
        ca_pem: response.ca_pem,
    })
}

/// `node_id` of the caller: the CN of its client certificate (docs/07 §5).
///
/// # Errors
/// `UNAUTHENTICATED` when no valid client certificate was presented.
pub fn node_id<T>(request: &tonic::Request<T>) -> Result<String, tonic::Status> {
    let certs = request
        .peer_certs()
        .ok_or_else(|| tonic::Status::unauthenticated("client certificate required"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| tonic::Status::unauthenticated("client certificate required"))?;
    common_name(leaf.as_ref())
        .ok_or_else(|| tonic::Status::unauthenticated("certificate without CN"))
}

#[must_use]
pub fn common_name(der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()?
        .as_str()
        .ok()?
        .to_owned();
    Some(cn)
}

#[must_use]
pub fn default_dir() -> PathBuf {
    PathBuf::from("./data/magic-dns-gateway/tls")
}
