//! QUIC listeners (docs/12 §5): DNS over QUIC (RFC 9250) and the shared endpoint setup used by
//! `DoH` over HTTP/3.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::sync::Semaphore;

use crate::server::{Engine, answer};
use crate::telemetry::Protocol;
use crate::tls::Certs;

/// shortcut: fixed per-endpoint caps (each stream may hold a 64 KiB buffer: 256 × 16 × 64 KiB worst
/// case); make them configurable if a deployment needs more concurrent QUIC clients.
const MAX_CONNECTIONS: usize = 256;
const MAX_STREAMS: u32 = 16;
/// RFC 9250 §4.3: `DOQ_PROTOCOL_ERROR`.
const DOQ_PROTOCOL_ERROR: u32 = 2;

/// A QUIC server endpoint with `alpn` and the shared certificates.
///
/// # Errors
/// Bind failure or invalid TLS configuration.
pub fn endpoint(
    addr: SocketAddr,
    certs: &Arc<Certs>,
    alpn: &[u8],
) -> anyhow::Result<quinn::Endpoint> {
    let tls = certs.server_config(&[alpn], true)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_STREAMS.into())
        .max_concurrent_uni_streams(3u8.into()) // HTTP/3 control + QPACK streams
        .max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
    cfg.transport_config(Arc::new(transport));
    // Same SO_REUSEPORT socket as plain UDP, so a restarted daemon can bind next to the old one.
    let socket = crate::udp::bind(addr).with_context(|| format!("quic bind {addr}"))?;
    let runtime = quinn::default_runtime().context("no async runtime for QUIC")?;
    quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(cfg), socket, runtime)
        .with_context(|| format!("quic bind {addr}"))
}

/// Accepts connections, refusing beyond [`MAX_CONNECTIONS`]; `serve` runs each handshaken one.
pub async fn accept_loop<F, Fut>(endpoint: quinn::Endpoint, serve: F)
where
    F: Fn(quinn::Connection) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Some(incoming) = endpoint.accept().await {
        // Spoofed Initials must not fill the slots: under load, ask for a Retry (address proof)
        // before the handshake holds one.
        if !incoming.remote_address_validated()
            && incoming.may_retry()
            && slots.available_permits() < MAX_CONNECTIONS / 2
        {
            let _ = incoming.retry();
            continue;
        }
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let Ok(connecting) = incoming.accept() else {
            continue;
        };
        let serve = serve.clone();
        tokio::spawn(async move {
            if let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(5), connecting).await {
                serve(conn).await;
            }
            drop(permit);
        });
    }
}

/// SNI of a handshaken QUIC connection.
pub fn sni(conn: &quinn::Connection) -> Option<String> {
    conn.handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .server_name
}

/// DNS over QUIC: one query per bidirectional stream, 2-byte length prefix, message ID 0.
pub async fn serve(addr: SocketAddr, engine: Arc<Engine>, certs: Arc<Certs>) -> anyhow::Result<()> {
    let endpoint = endpoint(addr, &certs, b"doq")?;
    tracing::info!(%addr, "doq listening");
    accept_loop(endpoint, move |conn| {
        let engine = Arc::clone(&engine);
        async move {
            let id = sni(&conn);
            let id: Option<Arc<str>> = crate::tls::client_id(id.as_deref()).map(Arc::from);
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let (engine, conn, id) = (Arc::clone(&engine), conn.clone(), id.clone());
                tokio::spawn(async move {
                    let Ok(Ok(msg)) =
                        tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(2 + 65_535))
                            .await
                    else {
                        return;
                    };
                    let Some(query) = framed(&msg) else {
                        conn.close(DOQ_PROTOCOL_ERROR.into(), b"bad message");
                        return;
                    };
                    let peer = conn.remote_address();
                    let mut buf = vec![0u8; usize::from(u16::MAX)];
                    buf[..query.len()].copy_from_slice(query);
                    let Some(n) = answer(
                        &engine,
                        &mut buf,
                        query.len(),
                        peer,
                        Protocol::Doq,
                        id.as_deref(),
                    )
                    .await
                    else {
                        let _ = send.reset(0u8.into());
                        return;
                    };
                    let Ok(prefix) = u16::try_from(n) else { return };
                    if send.write_all(&prefix.to_be_bytes()).await.is_ok()
                        && send.write_all(&buf[..n]).await.is_ok()
                    {
                        let _ = send.finish();
                    }
                });
            }
        }
    })
    .await;
    Ok(())
}

/// The query inside a `DoQ` stream: exactly one length-prefixed message whose ID is 0.
fn framed(msg: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_be_bytes([*msg.first()?, *msg.get(1)?]));
    let query = msg.get(2..)?;
    (query.len() == len && len >= 12 && query[..2] == [0, 0]).then_some(query)
}

#[cfg(test)]
mod tests {
    use super::framed;

    #[test]
    fn doq_framing_requires_id_zero_and_exact_length() {
        let mut msg = vec![0, 12];
        msg.extend_from_slice(&[0; 12]);
        assert!(framed(&msg).is_some());
        msg[2] = 1;
        assert!(framed(&msg).is_none(), "ID must be 0");
        assert!(framed(&[0, 13, 0, 0]).is_none());
    }
}
