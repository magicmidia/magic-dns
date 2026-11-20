//! `DNSTap` output (docs/11 §8): one `CLIENT_RESPONSE` message per query over Frame Streams
//! (bidirectional handshake READY → ACCEPT → START). Opt-in: when enabled the response bytes are
//! copied per query into a bounded drop-oldest queue; a collector outage never affects DNS.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_queue::ArrayQueue;
use magic_dns_filter::LogMode;
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const CONTENT_TYPE: &[u8] = b"protobuf:dnstap.Dnstap";
const CONTROL_ACCEPT: u32 = 0x01;
const CONTROL_START: u32 = 0x02;
const CONTROL_READY: u32 = 0x04;
const FIELD_CONTENT_TYPE: u32 = 0x01;
const QUEUE: usize = 8_192;

/// `dnstap.proto` (subset): `Dnstap` envelope.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Dnstap {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub identity: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub version: Option<Vec<u8>>,
    #[prost(message, optional, tag = "14")]
    pub message: Option<Message>,
    /// `MESSAGE` = 1.
    #[prost(int32, optional, tag = "15")]
    pub r#type: Option<i32>,
}

/// `dnstap.proto` (subset): `Message` (field names mirror the schema).
#[derive(Clone, PartialEq, prost::Message)]
#[allow(clippy::struct_field_names)]
pub struct Message {
    /// `CLIENT_RESPONSE` = 6.
    #[prost(int32, optional, tag = "1")]
    pub r#type: Option<i32>,
    /// `INET` = 1, `INET6` = 2.
    #[prost(int32, optional, tag = "2")]
    pub socket_family: Option<i32>,
    /// `UDP` = 1, `TCP` = 2.
    #[prost(int32, optional, tag = "3")]
    pub socket_protocol: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub query_address: Option<Vec<u8>>,
    #[prost(uint32, optional, tag = "6")]
    pub query_port: Option<u32>,
    #[prost(uint64, optional, tag = "8")]
    pub query_time_sec: Option<u64>,
    #[prost(fixed32, optional, tag = "9")]
    pub query_time_nsec: Option<u32>,
    #[prost(uint64, optional, tag = "12")]
    pub response_time_sec: Option<u64>,
    #[prost(fixed32, optional, tag = "13")]
    pub response_time_nsec: Option<u32>,
    #[prost(bytes = "vec", optional, tag = "14")]
    pub response_message: Option<Vec<u8>>,
}

#[derive(Debug)]
struct Frame {
    /// Client address after the policy's `log_mode` (`None` = not recorded).
    client: Option<IpAddr>,
    port: u16,
    protocol: crate::telemetry::Protocol,
    query_at: SystemTime,
    response_at: SystemTime,
    response: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum Target {
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    Tcp(String),
}

#[derive(Debug)]
pub struct Tap {
    queue: ArrayQueue<Frame>,
    identity: Vec<u8>,
}

fn split(t: SystemTime) -> (u64, u32) {
    t.duration_since(UNIX_EPOCH)
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

impl Frame {
    fn encode(&self, identity: &[u8]) -> Vec<u8> {
        let (qs, qn) = split(self.query_at);
        let (rs, rn) = split(self.response_at);
        let (family, address) = match self.client {
            Some(IpAddr::V4(a)) => (Some(1), Some(a.octets().to_vec())),
            Some(IpAddr::V6(a)) => (Some(2), Some(a.octets().to_vec())),
            None => (None, None),
        };
        Dnstap {
            identity: Some(identity.to_vec()),
            version: Some(format!("magic-dnsd {}", env!("CARGO_PKG_VERSION")).into_bytes()),
            message: Some(Message {
                r#type: Some(6),
                socket_family: family,
                socket_protocol: Some(self.protocol.dnstap()),
                // The port only identifies a client together with its address.
                query_port: address.as_ref().map(|_| u32::from(self.port)),
                query_address: address,
                query_time_sec: Some(qs),
                query_time_nsec: Some(qn),
                response_time_sec: Some(rs),
                response_time_nsec: Some(rn),
                response_message: Some(self.response.clone()),
            }),
            r#type: Some(1),
        }
        .encode_to_vec()
    }
}

impl Tap {
    #[must_use]
    pub fn new(identity: &str) -> Arc<Self> {
        Arc::new(Self {
            queue: ArrayQueue::new(QUEUE),
            identity: identity.as_bytes().to_vec(),
        })
    }

    /// Hot path (opt-in): copies the response; drops the oldest frame when the collector lags.
    /// `log`: the policy's IP handling (docs/11 §2) — `DNSTap` exports follow the same anonymization.
    pub fn record(
        &self,
        peer: SocketAddr,
        protocol: crate::telemetry::Protocol,
        query_at: SystemTime,
        response: &[u8],
        log: LogMode,
    ) {
        let _ = self.queue.force_push(Frame {
            client: log.apply(peer.ip()),
            port: peer.port(),
            protocol,
            query_at,
            response_at: SystemTime::now(),
            response: response.to_vec(),
        });
    }

    /// Connects (and reconnects with backoff) to the collector and streams frames forever.
    pub async fn run(self: Arc<Self>, target: Target) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let result = match &target {
                #[cfg(unix)]
                Target::Unix(path) => match tokio::net::UnixStream::connect(path).await {
                    Ok(s) => self.session(s, &mut backoff).await,
                    Err(e) => Err(e.into()),
                },
                Target::Tcp(addr) => match tokio::net::TcpStream::connect(addr).await {
                    Ok(s) => self.session(s, &mut backoff).await,
                    Err(e) => Err(e.into()),
                },
            };
            if let Err(e) = result {
                tracing::debug!(error = %e, "dnstap collector unavailable");
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    async fn session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        backoff: &mut Duration,
    ) -> anyhow::Result<()> {
        write_control(&mut stream, CONTROL_READY).await?;
        let accepted = read_control(&mut stream).await?;
        anyhow::ensure!(
            accepted == CONTROL_ACCEPT,
            "collector did not accept (control {accepted})"
        );
        write_control(&mut stream, CONTROL_START).await?;
        tracing::info!("dnstap collector connected");
        *backoff = Duration::from_secs(1); // a working session resets the reconnect delay
        loop {
            let mut wrote = false;
            while let Some(frame) = self.queue.pop() {
                let data = frame.encode(&self.identity);
                stream.write_u32(u32::try_from(data.len())?).await?;
                stream.write_all(&data).await?;
                wrote = true;
            }
            if wrote {
                stream.flush().await?;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Control frame: escape (0) | length | type | [content-type field].
async fn write_control<S: AsyncWrite + Unpin>(stream: &mut S, kind: u32) -> std::io::Result<()> {
    let ct_len = u32::try_from(CONTENT_TYPE.len()).unwrap_or(0);
    let mut frame = Vec::with_capacity(24 + CONTENT_TYPE.len());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&(12 + ct_len).to_be_bytes());
    frame.extend_from_slice(&kind.to_be_bytes());
    frame.extend_from_slice(&FIELD_CONTENT_TYPE.to_be_bytes());
    frame.extend_from_slice(&ct_len.to_be_bytes());
    frame.extend_from_slice(CONTENT_TYPE);
    stream.write_all(&frame).await?;
    stream.flush().await
}

async fn read_control<S: AsyncRead + Unpin>(stream: &mut S) -> anyhow::Result<u32> {
    anyhow::ensure!(stream.read_u32().await? == 0, "expected a control frame");
    let len = usize::try_from(stream.read_u32().await?)?;
    anyhow::ensure!((4..=512).contains(&len), "control frame of {len} bytes");
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A collector speaking the Frame Streams handshake receives a decodable `CLIENT_RESPONSE`.
    #[tokio::test]
    async fn streams_to_a_frame_streams_collector() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let tap = Tap::new("ns1.test");
        tap.record(
            "192.0.2.9:4444".parse().expect("peer"),
            crate::telemetry::Protocol::Udp,
            SystemTime::now(),
            b"\x12\x34\x81\x80",
            LogMode::Full,
        );
        // `none` policies export neither the address nor the port.
        let hidden = Frame {
            client: LogMode::None.apply("192.0.2.9".parse().expect("ip")),
            port: 4444,
            protocol: crate::telemetry::Protocol::Udp,
            query_at: SystemTime::now(),
            response_at: SystemTime::now(),
            response: Vec::new(),
        };
        let hidden = Dnstap::decode(hidden.encode(b"x").as_slice()).expect("decode");
        let msg = hidden.message.expect("message");
        assert_eq!(
            (msg.query_address, msg.query_port, msg.socket_family),
            (None, None, None)
        );
        tokio::spawn(Arc::clone(&tap).run(Target::Tcp(addr.to_string())));

        let (mut s, _) = listener.accept().await.expect("accept");
        assert_eq!(read_control(&mut s).await.expect("ready"), CONTROL_READY);
        write_control(&mut s, CONTROL_ACCEPT).await.expect("accept");
        assert_eq!(read_control(&mut s).await.expect("start"), CONTROL_START);
        let len = usize::try_from(s.read_u32().await.expect("len")).expect("len");
        let mut data = vec![0u8; len];
        s.read_exact(&mut data).await.expect("frame");
        let tap = Dnstap::decode(data.as_slice()).expect("dnstap");
        let msg = tap.message.expect("message");
        assert_eq!(
            (tap.identity.as_deref(), msg.r#type, msg.query_port),
            (Some(&b"ns1.test"[..]), Some(6), Some(4444))
        );
        assert_eq!(
            msg.response_message.as_deref(),
            Some(&b"\x12\x34\x81\x80"[..])
        );
    }
}
