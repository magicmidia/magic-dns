//! UDP and TCP listeners. shortcut: one task per socket on the default tokio runtime;
//! `SO_REUSEPORT` shared-nothing workers, `recvmmsg` and `io_uring` arrive in Onda 11 (ADR-006).
//!
//! Fast path (in place, no allocation): authoritative answer or recursive cache hit.
//! Slow path: a cache miss is resolved in its own task (UDP) or awaited inline (TCP).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use magic_dns_core::resolve::{Outcome, Transport, Upstream, answer_with, upstream};
use magic_dns_core::store::Store;
use magic_dns_core::wire;
use magic_dns_resolver::Resolver;

use crate::acl::Cidr;
use crate::stats::STATS;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

const UDP_BUF: usize = 4096;
/// RFC 7766 §6.2.3: idle connections are closed; every read/write is bounded too.
const TCP_IDLE: Duration = Duration::from_secs(10);
const TCP_IO: Duration = Duration::from_secs(5);
/// Each connection holds a 64 KiB buffer: cap them so a flood cannot exhaust memory.
const MAX_TCP_CONNECTIONS: usize = 512;

/// Everything a listener needs to answer a query.
#[derive(Debug)]
pub struct Engine {
    pub store: Arc<Store>,
    pub resolver: Option<Arc<Resolver>>,
    pub allow: Vec<Cidr>,
    pub inflight: Arc<Semaphore>,
}

enum Step {
    /// Response length written in `buf` (`None` = drop).
    Done(Option<usize>),
    Resolve(Upstream, OwnedSemaphorePermit),
}

impl Engine {
    fn handle(&self, buf: &mut [u8], len: usize, transport: Transport, peer: SocketAddr) -> Step {
        let recursion = self.resolver.is_some() && self.allow.iter().any(|c| c.contains(peer.ip()));
        match answer_with(&self.store, buf, len, transport, recursion) {
            Outcome::Respond(n) => Step::Done(Some(n)),
            Outcome::Drop => Step::Done(None),
            Outcome::Upstream(route) => {
                let Some(resolver) = &self.resolver else {
                    return Step::Done(None);
                };
                let store = &self.store;
                if let Some(n) =
                    resolver.answer_from_cache(buf, len, transport, |q| upstream(store, q, route))
                {
                    STATS.cache_hit();
                    return Step::Done(Some(n));
                }
                STATS.cache_miss();
                let Some(upstream) = upstream(store, &buf[..len], route) else {
                    return Step::Done(servfail(buf, len));
                };
                match Arc::clone(&self.inflight).try_acquire_owned() {
                    Ok(permit) => Step::Resolve(upstream, permit),
                    // Overloaded: fail fast instead of queueing unbounded work.
                    Err(_) => Step::Done(servfail(buf, len)),
                }
            }
        }
    }
}

fn servfail(buf: &mut [u8], len: usize) -> Option<usize> {
    let meta = wire::parse_query(&buf[..len]).ok()?.meta();
    Some(wire::error_response(buf, &meta, wire::rcode::SERVFAIL))
}

pub async fn udp(addr: SocketAddr, engine: Arc<Engine>) -> anyhow::Result<()> {
    let socket = Arc::new(
        UdpSocket::bind(addr)
            .await
            .with_context(|| format!("udp bind {addr}"))?,
    );
    tracing::info!(%addr, "udp listening");
    let mut buf = [0u8; UDP_BUF];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "udp recv");
                continue;
            }
        };
        let out = match engine.handle(&mut buf, len, Transport::Udp, peer) {
            Step::Done(out) => out,
            Step::Resolve(upstream, permit) => {
                let (engine, socket, query) = (
                    Arc::clone(&engine),
                    Arc::clone(&socket),
                    buf[..len].to_vec(),
                );
                tokio::spawn(async move {
                    let Some(resolver) = &engine.resolver else {
                        return;
                    };
                    let response = resolver.resolve(&query, Transport::Udp, &upstream).await;
                    drop(permit);
                    STATS.record(&peer, false, response.as_deref());
                    if let Some(response) = response {
                        if let Err(e) = socket.send_to(&response, peer).await {
                            tracing::debug!(%peer, error = %e, "udp send");
                        }
                    }
                });
                continue;
            }
        };
        STATS.record(&peer, false, out.map(|n| &buf[..n]));
        if let Some(out) = out {
            if let Err(e) = socket.send_to(&buf[..out], peer).await {
                tracing::debug!(%peer, error = %e, "udp send");
            }
        }
    }
}

pub async fn tcp(addr: SocketAddr, engine: Arc<Engine>) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("tcp bind {addr}"))?;
    tracing::info!(%addr, "tcp listening");
    let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    loop {
        // Back-pressure: stop accepting while every slot is busy.
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return Ok(());
        };
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                // EMFILE and friends are transient: never take UDP down with TCP.
                tracing::warn!(error = %e, "tcp accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            if let Err(e) = serve_tcp(stream, peer, &engine).await {
                tracing::debug!(%peer, error = %e, "tcp connection closed");
            }
            drop(permit);
        });
    }
}

/// RFC 1035 §4.2.2 / RFC 7766: 2-byte length prefix, several queries per connection.
async fn serve_tcp(mut stream: TcpStream, peer: SocketAddr, engine: &Engine) -> anyhow::Result<()> {
    let mut buf = vec![0u8; usize::from(u16::MAX)];
    loop {
        let Ok(read) = timeout(TCP_IDLE, stream.read_u16()).await else {
            return Ok(());
        };
        let len = usize::from(read?);
        timeout(TCP_IO, stream.read_exact(&mut buf[..len])).await??;
        let out = match engine.handle(&mut buf, len, Transport::Tcp, peer) {
            Step::Done(out) => out,
            Step::Resolve(upstream, _permit) => match &engine.resolver {
                Some(resolver) => resolver
                    .resolve(&buf[..len], Transport::Tcp, &upstream)
                    .await
                    .map(|response| {
                        buf[..response.len()].copy_from_slice(&response);
                        response.len()
                    }),
                None => None,
            },
        };
        STATS.record(&peer, true, out.map(|n| &buf[..n]));
        let Some(out) = out else {
            return Ok(());
        };
        let prefix = u16::try_from(out)?.to_be_bytes();
        timeout(TCP_IO, async {
            stream.write_all(&prefix).await?;
            stream.write_all(&buf[..out]).await
        })
        .await??;
    }
}
