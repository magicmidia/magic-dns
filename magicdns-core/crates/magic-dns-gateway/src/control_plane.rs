//! HMAC-signed HTTP client for the Laravel internal API (docs/07 §1).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::Sha256;

#[derive(Debug, Clone)]
pub struct ControlPlane {
    http: reqwest::Client,
    base: String,
    secret: Vec<u8>,
}

/// Error from the Control Plane, carrying the HTTP status so callers can map it to gRPC codes.
#[derive(Debug, thiserror::Error)]
pub enum CpError {
    #[error("control plane returned {0}: {1}")]
    Status(u16, String),
    #[error("control plane unreachable: {0}")]
    Transport(anyhow::Error),
}
impl ControlPlane {
    /// # Errors
    /// Invalid secret or HTTP client construction failure.
    pub fn new(base: &str, secret: String) -> anyhow::Result<Self> {
        anyhow::ensure!(
            secret.len() >= 32,
            "MAGICDNS_GATEWAY_INTERNAL_SECRET must have at least 32 bytes"
        );
        // reqwest is built with `rustls-no-provider`: make sure the process-wide provider exists.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("http client")?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            secret: secret.into_bytes(),
        })
    }

    /// POSTs `body` to `path` (e.g. `/internal/v1/nodes/register`) and decodes the JSON answer.
    ///
    /// # Errors
    /// Non-2xx status ([`CpError::Status`]) or transport failure.
    pub async fn post<B: Serialize + Sync, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, CpError> {
        self.send(path, body, None).await
    }

    /// [`Self::post`] with its own deadline (shorter than the client default of 15 s).
    ///
    /// # Errors
    /// Non-2xx status, transport failure or deadline.
    pub async fn post_within<B: Serialize + Sync, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        timeout: Duration,
    ) -> Result<R, CpError> {
        self.send(path, body, Some(timeout)).await
    }

    async fn send<B: Serialize + Sync, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        timeout: Option<Duration>,
    ) -> Result<R, CpError> {
        let raw = serde_json::to_vec(body).map_err(|e| CpError::Transport(e.into()))?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string();
        let signature = self.sign(&timestamp, "POST", path, &raw);
        let mut request = self.http.post(format!("{}{path}", self.base));
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        let response = request
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("X-MagicDNS-Timestamp", &timestamp)
            .header("X-MagicDNS-Signature", signature)
            .body(raw)
            .send()
            .await
            .map_err(|e| CpError::Transport(e.into()))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(CpError::Status(
                status.as_u16(),
                text.chars().take(300).collect(),
            ));
        }
        response
            .json::<R>()
            .await
            .map_err(|e| CpError::Transport(e.into()))
    }

    fn sign(&self, timestamp: &str, method: &str, path: &str, body: &[u8]) -> String {
        #[allow(clippy::expect_used)] // HMAC-SHA256 accepts keys of any length
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.secret)
            .expect("HMAC accepts any key length");
        mac.update(format!("{timestamp}\n{method}\n{path}\n").as_bytes());
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }
}

impl CpError {
    #[must_use]
    pub fn into_status(self) -> tonic::Status {
        match self {
            Self::Status(401 | 403, _) => {
                tonic::Status::unauthenticated("rejected by the Control Plane")
            }
            Self::Status(404, _) => tonic::Status::not_found("unknown node"),
            Self::Status(409, _) => tonic::Status::failed_precondition("node is isolated"),
            Self::Status(422, body) => tonic::Status::invalid_argument(body),
            other => {
                tracing::error!(error = %other, "control plane call failed");
                tonic::Status::unavailable("control plane unavailable")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_the_documented_scheme() {
        let cp = ControlPlane::new("http://x", "k".repeat(32)).expect("cp");
        let sig = cp.sign("1700000000", "POST", "/internal/v1/nodes/register", b"{}");
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice("k".repeat(32).as_bytes()).expect("mac");
        mac.update(b"1700000000\nPOST\n/internal/v1/nodes/register\n{}");
        assert_eq!(sig, hex::encode(mac.finalize().into_bytes()));
    }
}
