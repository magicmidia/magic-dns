//! UDP and TCP listeners. shortcut: one task per socket on the default tokio runtime;
//! `SO_REUSEPORT` shared-nothing workers, `recvmmsg` and `io_uring` arrive in Onda 11 (ADR-006).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use magic_dns_core::resolve::{Transport, answer};
use magic_dns_core::store::Store;

use crate::stats::STATS;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const UDP_BUF: usize = 4096;
/// RFC 7766 §6.2.3: idle connections are closed; every read/write is bounded too.
const TCP_IDLE: Duration = Duration::from_secs(10);
const TCP_IO: Duration = Duration::from_secs(5);
/// Each connection holds a 64 KiB buffer: cap them so a flood cannot exhaust memory.
const MAX_TCP_CONNECTIONS: usize = 512;

pub async fn udp(addr: SocketAddr, store: Arc<Store>) -> anyhow::Result<()> {
    let socket = UdpSocket::bind(addr)
        .await
        .with_context(|| format!("udp bind {addr}"))?;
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
        let out = answer(&store, &mut buf, len, Transport::Udp);
        STATS.record(&peer, false, out.map(|n| &buf[..n]));
        if let Some(out) = out {
            if let Err(e) = socket.send_to(&buf[..out], peer).await {
                tracing::debug!(%peer, error = %e, "udp send");
            }
        }
    }
}

pub async fn tcp(addr: SocketAddr, store: Arc<Store>) -> anyhow::Result<()> {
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
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            if let Err(e) = serve_tcp(stream, peer, &store).await {
                tracing::debug!(%peer, error = %e, "tcp connection closed");
            }
            drop(permit);
        });
    }
}

/// RFC 1035 §4.2.2 / RFC 7766: 2-byte length prefix, several queries per connection.
async fn serve_tcp(mut stream: TcpStream, peer: SocketAddr, store: &Store) -> anyhow::Result<()> {
    let mut buf = vec![0u8; usize::from(u16::MAX)];
    loop {
        let Ok(read) = timeout(TCP_IDLE, stream.read_u16()).await else {
            return Ok(());
        };
        let len = usize::from(read?);
        timeout(TCP_IO, stream.read_exact(&mut buf[..len])).await??;
        let out = answer(store, &mut buf, len, Transport::Tcp);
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
