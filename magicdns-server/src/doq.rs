//! QUIC listeners (docs/12 §5): DNS over QUIC (RFC 9250) and the shared endpoint setup used by
//! `DoH` over HTTP/3.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::sync::{Semaphore, watch};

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
    early_data: bool,
) -> anyhow::Result<quinn::Endpoint> {
    let mut tls = certs.server_config(&[alpn], true)?;
    if early_data {
        // QUIC accepts only 0 or u32::MAX; whether 0-RTT data is acted upon early is decided per
        // connection by `[tls] doq_zero_rtt` (see `accept_loop`).
        tls.max_early_data_size = u32::MAX;
    }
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
/// With `early_data` and `[tls] doq_zero_rtt`, a resumed connection is served before its handshake
/// completes; `serve` then gets a receiver that turns `true` once the handshake is confirmed.
pub async fn accept_loop<F, Fut>(endpoint: quinn::Endpoint, early_data: bool, serve: F)
where
    F: Fn(quinn::Connection, watch::Receiver<bool>) -> Fut + Clone + Send + 'static,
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
        let zero_rtt = early_data && crate::tuning::get().1.doq_zero_rtt;
        tokio::spawn(async move {
            let (confirmed, handshake) = watch::channel(false);
            let connecting = if zero_rtt {
                match connecting.into_0rtt() {
                    Ok((conn, accepted)) => {
                        tokio::spawn(async move {
                            accepted.await;
                            let _ = confirmed.send(true);
                        });
                        serve(conn, handshake).await;
                        drop(permit);
                        return;
                    }
                    Err(connecting) => connecting,
                }
            } else {
                connecting
            };
            if let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(5), connecting).await {
                let _ = confirmed.send(true);
                serve(conn, handshake).await;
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
    let endpoint = endpoint(addr, &certs, b"doq", true)?;
    tracing::info!(%addr, "doq listening");
    accept_loop(endpoint, true, move |conn, handshake| {
        let engine = Arc::clone(&engine);
        async move {
            let id = sni(&conn);
            let id: Option<Arc<str>> = crate::tls::client_id(id.as_deref()).map(Arc::from);
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let (engine, conn, id) = (Arc::clone(&engine), conn.clone(), id.clone());
                let mut handshake = handshake.clone();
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
                    // 0-RTT data can be replayed (RFC 9250 §4.5): only plain queries go before the
                    // handshake is confirmed; UPDATE, NOTIFY and zone transfers wait for it.
                    if !idempotent(query) && handshake.wait_for(|done| *done).await.is_err() {
                        return;
                    }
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

/// A standard query (opcode 0) that is not a zone transfer: safe to answer from 0-RTT data.
fn idempotent(query: &[u8]) -> bool {
    magic_dns_core::wire::parse_query(query)
        .is_ok_and(|q| q.opcode == 0 && !matches!(q.qtype, 251 | 252))
}

/// The query inside a `DoQ` stream: exactly one length-prefixed message whose ID is 0.
fn framed(msg: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_be_bytes([*msg.first()?, *msg.get(1)?]));
    let query = msg.get(2..)?;
    (query.len() == len && len >= 12 && query[..2] == [0, 0]).then_some(query)
}

#[cfg(test)]
mod tests {
    use super::{framed, idempotent};

    #[test]
    fn only_plain_queries_are_early_data_safe() {
        let mut q =
            b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01".to_vec();
        assert!(idempotent(&q));
        q[16] = 252; // AXFR
        assert!(!idempotent(&q));
        q[16] = 1;
        q[2] = 5 << 3; // UPDATE
        assert!(!idempotent(&q));
    }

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
