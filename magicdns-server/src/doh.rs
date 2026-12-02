//! DNS over HTTPS (RFC 8484, docs/12 §5): HTTP/2 and HTTP/1.1 over TLS on TCP, HTTP/3 over QUIC
//! on the same UDP port. `GET ?dns=<base64url>` and `POST application/dns-message`; the client ID
//! is the path segment after `doh_path` (`/dns-query/<client-id>`).

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use bytes::{Buf, Bytes};
use http::{HeaderValue, Method, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};

use crate::server::{Engine, answer, tls_accept_loop};
use crate::telemetry::Protocol;
use crate::tls::{Certs, valid_id};

const MAX_MESSAGE: usize = 65_535;
const MAX_STREAMS: u32 = 16;
const DNS_MESSAGE: &str = "application/dns-message";
/// HTTP/2 connections are long-lived; still bound them so idle clients release their slot.
const CONNECTION_LIFETIME: Duration = Duration::from_secs(300);

/// RFC 8484 §6 says no padding, but some clients send it.
const BASE64URL: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The DNS query of a request plus the client ID, or the HTTP error to send.
fn parse(
    path: &str,
    method: &Method,
    uri: &Uri,
    content_type: Option<&HeaderValue>,
    body: Vec<u8>,
) -> Result<(Vec<u8>, Option<String>), StatusCode> {
    let rest = uri.path().strip_prefix(path).ok_or(StatusCode::NOT_FOUND)?;
    let id = match rest {
        "" | "/" => None,
        r => Some(
            r.strip_prefix('/')
                .filter(|id| valid_id(id))
                .ok_or(StatusCode::NOT_FOUND)?
                .to_ascii_lowercase(),
        ),
    };
    let msg = match *method {
        Method::GET => {
            let dns = uri
                .query()
                .unwrap_or_default()
                .split('&')
                .find_map(|kv| kv.strip_prefix("dns="))
                .ok_or(StatusCode::BAD_REQUEST)?;
            BASE64URL.decode(dns).map_err(|_| StatusCode::BAD_REQUEST)?
        }
        Method::POST => {
            if content_type.is_none_or(|c| c.as_bytes() != DNS_MESSAGE.as_bytes()) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            body
        }
        _ => return Err(StatusCode::METHOD_NOT_ALLOWED),
    };
    if !(12..=MAX_MESSAGE).contains(&msg.len()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((msg, id))
}

/// The client behind a trusted reverse proxy (`[tls] doh_trusted_proxies`): the rightmost
/// `X-Forwarded-For` entry, the one that proxy appended. Anyone else's header is ignored.
fn client_addr(peer: SocketAddr, forwarded: Option<&HeaderValue>) -> SocketAddr {
    let tuned = crate::tuning::get();
    if !tuned.1.doh_trusted_proxies.contains(peer.ip()) {
        return peer;
    }
    forwarded
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|ip| ip.trim().parse::<IpAddr>().ok())
        .map_or(peer, |ip| SocketAddr::new(ip, 0))
}

/// Answers one `DoH` request (any HTTP version).
async fn reply(
    engine: &Engine,
    path: &str,
    peer: SocketAddr,
    method: &Method,
    uri: &Uri,
    content_type: Option<&HeaderValue>,
    body: Vec<u8>,
) -> Response<Vec<u8>> {
    let (status, body) = match parse(path, method, uri, content_type, body) {
        Ok((query, id)) => {
            let mut buf = vec![0u8; MAX_MESSAGE];
            buf[..query.len()].copy_from_slice(&query);
            match answer(
                engine,
                &mut buf,
                query.len(),
                peer,
                Protocol::Doh,
                id.as_deref(),
            )
            .await
            {
                Some(n) => {
                    buf.truncate(n);
                    (StatusCode::OK, buf)
                }
                None => (StatusCode::BAD_REQUEST, Vec::new()),
            }
        }
        Err(status) => (status, Vec::new()),
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    if status == StatusCode::OK {
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
    }
    response
}

/// HTTP/2 + HTTP/1.1 listener; advertises HTTP/3 on the same port (`Alt-Svc`).
pub async fn serve_tcp(
    addr: SocketAddr,
    engine: Arc<Engine>,
    certs: Arc<Certs>,
    path: Arc<str>,
) -> anyhow::Result<()> {
    let alt_svc = HeaderValue::try_from(format!("h3=\":{}\"; ma=86400", addr.port()))?;
    tls_accept_loop(
        addr,
        "doh",
        certs,
        &[b"h2", b"http/1.1"],
        move |tls, peer| {
            let (engine, path, alt_svc) = (Arc::clone(&engine), Arc::clone(&path), alt_svc.clone());
            async move {
                let service = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                    let (engine, path, alt_svc) =
                        (Arc::clone(&engine), Arc::clone(&path), alt_svc.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = match Limited::new(body, MAX_MESSAGE).collect().await {
                            Ok(b) => b.to_bytes().to_vec(),
                            Err(_) => Vec::new(), // too large or broken: the parse step rejects it
                        };
                        let content_type = parts.headers.get(header::CONTENT_TYPE);
                        let peer = client_addr(peer, parts.headers.get("x-forwarded-for"));
                        let mut response = reply(
                            &engine,
                            &path,
                            peer,
                            &parts.method,
                            &parts.uri,
                            content_type,
                            body,
                        )
                        .await
                        .map(|b| Full::new(Bytes::from(b)));
                        // HTTP/3 is advertised only while `[tls] doh_http3` is on.
                        if crate::tuning::get().1.doh_http3 {
                            response.headers_mut().insert(header::ALT_SVC, alt_svc);
                        }
                        Ok::<_, Infallible>(response)
                    }
                });
                let mut builder =
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                // Same per-connection concurrency as QUIC; each in-flight request may hold 64 KiB.
                builder
                    .http2()
                    .max_concurrent_streams(MAX_STREAMS)
                    .max_header_list_size(16 * 1024);
                let conn = builder.serve_connection(TokioIo::new(tls), service);
                match tokio::time::timeout(CONNECTION_LIFETIME, conn).await {
                    Ok(result) => result.map_err(|e| anyhow::anyhow!(e)),
                    Err(_) => Ok(()),
                }
            }
        },
    )
    .await
}

/// HTTP/3 listener (QUIC, UDP).
pub async fn serve_h3(
    addr: SocketAddr,
    engine: Arc<Engine>,
    certs: Arc<Certs>,
    path: Arc<str>,
) -> anyhow::Result<()> {
    let endpoint = crate::doq::endpoint(addr, &certs, b"h3", false)?;
    tracing::info!(%addr, "doh (http/3) listening");
    crate::doq::accept_loop(endpoint, false, move |conn, _| {
        let (engine, path) = (Arc::clone(&engine), Arc::clone(&path));
        async move {
            let peer = conn.remote_address();
            if !crate::tuning::get().1.doh_http3 {
                conn.close(quinn::VarInt::from_u32(0x100), b"http/3 disabled"); // H3_NO_ERROR
                return;
            }
            let Ok(mut h3) =
                h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await
            else {
                return;
            };
            while let Ok(Some(resolver)) = h3.accept().await {
                let (engine, path) = (Arc::clone(&engine), Arc::clone(&path));
                tokio::spawn(async move {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    let mut body = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        if body.len() + chunk.remaining() > MAX_MESSAGE {
                            return;
                        }
                        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                    }
                    let content_type = req.headers().get(header::CONTENT_TYPE);
                    let peer = client_addr(peer, req.headers().get("x-forwarded-for"));
                    let response = reply(
                        &engine,
                        &path,
                        peer,
                        req.method(),
                        req.uri(),
                        content_type,
                        body,
                    )
                    .await;
                    let (parts, data) = response.into_parts();
                    if stream
                        .send_response(Response::from_parts(parts, ()))
                        .await
                        .is_ok()
                        && stream.send_data(Bytes::from(data)).await.is_ok()
                    {
                        let _ = stream.finish().await;
                    }
                });
            }
        }
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_follow_rfc_8484() {
        let query = [0u8; 12];
        let get: Uri = format!("/dns-query/Kids?dns={}", BASE64URL.encode(query))
            .parse()
            .expect("uri");
        let (msg, id) = parse("/dns-query", &Method::GET, &get, None, Vec::new()).expect("get");
        assert_eq!((msg.as_slice(), id.as_deref()), (&query[..], Some("kids")));
        let post: Uri = "/dns-query".parse().expect("uri");
        let ct = HeaderValue::from_static(DNS_MESSAGE);
        assert!(
            parse(
                "/dns-query",
                &Method::POST,
                &post,
                Some(&ct),
                query.to_vec()
            )
            .is_ok()
        );
        assert_eq!(
            parse("/dns-query", &Method::POST, &post, None, query.to_vec()),
            Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        );
        let other: Uri = "/other".parse().expect("uri");
        assert_eq!(
            parse("/dns-query", &Method::GET, &other, None, Vec::new()),
            Err(StatusCode::NOT_FOUND)
        );
        let bad_id: Uri = "/dns-query/a_b?dns=AAAA".parse().expect("uri");
        assert_eq!(
            parse("/dns-query", &Method::GET, &bad_id, None, Vec::new()),
            Err(StatusCode::NOT_FOUND)
        );
    }
}
