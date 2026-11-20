//! UDP and TCP listeners. shortcut: one task per socket on the default tokio runtime;
//! `SO_REUSEPORT` shared-nothing workers, `recvmmsg` and `io_uring` arrive in Onda 11 (ADR-006).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use magic_dns_core::resolve::{Transport, answer};
use magic_dns_core::store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const UDP_BUF: usize = 4096;
const TCP_IDLE: Duration = Duration::from_secs(10);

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
        if let Some(out) = answer(&store, &mut buf, len, Transport::Udp) {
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
    loop {
        let (stream, peer) = listener.accept().await?;
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            if let Err(e) = serve_tcp(stream, &store).await {
                tracing::debug!(%peer, error = %e, "tcp connection closed");
            }
        });
    }
}

/// RFC 1035 §4.2.2 / RFC 7766: 2-byte length prefix, several queries per connection.
async fn serve_tcp(mut stream: TcpStream, store: &Store) -> anyhow::Result<()> {
    let mut buf = vec![0u8; usize::from(u16::MAX)];
    loop {
        let Ok(read) = tokio::time::timeout(TCP_IDLE, stream.read_u16()).await else {
            return Ok(());
        };
        let len = usize::from(read?);
        stream.read_exact(&mut buf[..len]).await?;
        let Some(out) = answer(store, &mut buf, len, Transport::Tcp) else {
            return Ok(());
        };
        let prefix = u16::try_from(out)?.to_be_bytes();
        stream.write_all(&prefix).await?;
        stream.write_all(&buf[..out]).await?;
    }
}
