//! Upstream transports (docs/09 formats): UDP with TCP fallback, TCP, `DoT` (RFC 7858), `DoH` (RFC 8484).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls {
        addr: SocketAddr,
        server_name: String,
    },
    Https(String),
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("invalid upstream {0:?}")]
    Invalid(String),
    #[error("upstream timed out")]
    Timeout,
    #[error("upstream i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("upstream answer does not match the query")]
    Mismatch,
    #[error("upstream http: {0}")]
    Http(String),
}

fn socket(host: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Some(addr);
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, default_port))
}

impl Target {
    /// Parses one destination as defined in docs/09.
    ///
    /// # Errors
    /// [`UpstreamError::Invalid`] for anything outside the documented formats.
    pub fn parse(spec: &str) -> Result<Self, UpstreamError> {
        let invalid = || UpstreamError::Invalid(spec.to_owned());
        let spec = spec.trim();
        if spec.starts_with("https://") {
            return Ok(Self::Https(spec.to_owned()));
        }
        if let Some(rest) = spec.strip_prefix("tls://") {
            let (host, name) = rest.split_once('@').ok_or_else(invalid)?;
            let addr = socket(host, 853).ok_or_else(invalid)?;
            return Ok(Self::Tls {
                addr,
                server_name: name.to_owned(),
            });
        }
        if let Some(rest) = spec.strip_prefix("tcp://") {
            return socket(rest, 53).map(Self::Tcp).ok_or_else(invalid);
        }
        socket(spec, 53).map(Self::Udp).ok_or_else(invalid)
    }
}

/// Response matches query: same ID and same question section (anti-spoofing, RFC 5452 §9.1).
fn matches(query: &[u8], response: &[u8]) -> bool {
    if response.len() < 12
        || query.len() < 12
        || response[..2] != query[..2]
        || response[2] & 0x80 == 0
    {
        return false;
    }
    let end = question_end(query);
    end.is_some_and(|end| {
        response.len() >= end && response[12..end].eq_ignore_ascii_case(&query[12..end])
    })
}

fn question_end(msg: &[u8]) -> Option<usize> {
    let mut pos = 12;
    loop {
        let len = usize::from(*msg.get(pos)?);
        pos += 1 + len;
        if len == 0 {
            return (msg.len() >= pos + 4).then_some(pos + 4);
        }
    }
}

/// Sends `query` and returns the raw response.
///
/// # Errors
/// Transport failure, timeout or a response that does not match the query.
pub async fn exchange(
    target: &Target,
    query: &[u8],
    limit: Duration,
) -> Result<Vec<u8>, UpstreamError> {
    let response = timeout(limit, async {
        match target {
            Target::Udp(addr) => {
                let response = udp(*addr, query).await?;
                // TC=1: retry over TCP (RFC 1035 §4.2.1).
                if response.get(2).is_some_and(|f| f & 0x02 != 0) {
                    tcp(*addr, query).await
                } else {
                    Ok(response)
                }
            }
            Target::Tcp(addr) => tcp(*addr, query).await,
            Target::Tls { addr, server_name } => tls(*addr, server_name, query).await,
            Target::Https(url) => https(url, query).await,
        }
    })
    .await
    .map_err(|_| UpstreamError::Timeout)??;
    if matches(query, &response) {
        Ok(response)
    } else {
        Err(UpstreamError::Mismatch)
    }
}

async fn udp(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    let bind: SocketAddr = if addr.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(addr).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = socket.recv(&mut buf).await?;
        // Ignore unrelated/spoofed datagrams until the matching one (or the timeout) arrives.
        if matches(query, &buf[..n]) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn framed<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    query: &[u8],
) -> Result<Vec<u8>, UpstreamError> {
    let len = u16::try_from(query.len()).map_err(|_| UpstreamError::Mismatch)?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    let size = usize::from(stream.read_u16().await?);
    let mut buf = vec![0u8; size];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn tcp(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    framed(TcpStream::connect(addr).await?, query).await
}

fn tls_connector() -> &'static tokio_rustls::TlsConnector {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(clippy::expect_used)] // ring always supports the safe default protocol versions
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2/1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    })
}
async fn tls(addr: SocketAddr, server_name: &str, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())
        .map_err(|_| UpstreamError::Invalid(server_name.to_owned()))?;
    let stream = tls_connector()
        .connect(name, TcpStream::connect(addr).await?)
        .await?;
    framed(stream, query).await
}

fn http() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        reqwest::Client::builder().build().unwrap_or_default()
    })
}

async fn https(url: &str, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    let response = http()
        .post(url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(|e| UpstreamError::Http(e.to_string()))?;
    if !response.status().is_success() {
        return Err(UpstreamError::Http(response.status().to_string()));
    }
    Ok(response
        .bytes()
        .await
        .map_err(|e| UpstreamError::Http(e.to_string()))?
        .to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_documented_formats() {
        assert_eq!(
            Target::parse("192.0.2.53").expect("v4"),
            Target::Udp("192.0.2.53:53".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("[2001:db8::53]:5353").expect("v6"),
            Target::Udp("[2001:db8::53]:5353".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("2001:db8::53").expect("v6"),
            Target::Udp("[2001:db8::53]:53".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("tcp://192.0.2.53").expect("tcp"),
            Target::Tcp("192.0.2.53:53".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("tls://1.1.1.1@cloudflare-dns.com").expect("tls"),
            Target::Tls {
                addr: "1.1.1.1:853".parse().expect("a"),
                server_name: "cloudflare-dns.com".into()
            }
        );
        assert!(matches!(
            Target::parse("https://dns.example/dns-query"),
            Ok(Target::Https(_))
        ));
        assert!(Target::parse("tls://1.1.1.1").is_err());
        assert!(Target::parse("nope").is_err());
    }

    #[test]
    fn rejects_responses_with_other_ids_or_questions() {
        let q =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01".to_vec();
        let mut r = q.clone();
        r[2] |= 0x80;
        assert!(matches(&q, &r));
        r[0] = 0;
        assert!(!matches(&q, &r));
    }
}
