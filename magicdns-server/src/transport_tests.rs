//! `DoT`, `DoH` (HTTP/2 and HTTP/3) and `DoQ` end to end against a local engine (docs/12 §5).

use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use bytes::{Buf, Bytes};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::server::Engine;
use crate::tls::Certs;

/// Tests that install a runtime (ACL, IXFR, `XoT`) take turns: the runtime is process-wide.
pub(crate) static RUNTIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Engine without zones, recursion, filters or ACLs.
pub(crate) fn engine(store: &Arc<magic_dns_core::store::Store>) -> Engine {
    Engine {
        store: Arc::clone(store),
        resolver: None,
        inflight: Arc::new(tokio::sync::Semaphore::new(8)),
        filters: crate::filter::Filters::load(store, &std::env::temp_dir()),
        telemetry: None,
        dnstap: None,
        transfers: crate::xfr::Transfers::load(Arc::clone(store)),
        rrl: None,
        views: crate::views::Views::load(Arc::clone(store)),
        alias_inflight: Arc::new(tokio::sync::Semaphore::new(4)),
    }
}

/// `[acl] deny` also covers AXFR/IXFR (it used to reach `serve_axfr`, guarded by `transfer_allow` only).
#[tokio::test]
async fn acl_deny_refuses_zone_transfers() {
    use magic_dns_core::store::{SoaData, TransferData, ZoneData};
    let _rt = RUNTIME.lock().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = Arc::new(magic_dns_core::store::Store::open(dir.path(), 16 << 20).expect("store"));
    store
        .replace_zone(&ZoneData {
            zone_id: "Z".into(),
            name: "corp.test.".into(),
            serial: 1,
            soa: SoaData {
                primary_ns: "ns1.corp.test.".into(),
                admin_email: "h@corp.test".into(),
                ..SoaData::default()
            },
            transfer: TransferData {
                allow: vec!["192.0.2.0/24".into()],
                ..TransferData::default()
            },
            ..ZoneData::default()
        })
        .expect("zone");
    // A documentation prefix: the runtime ACL below must not touch the other (loopback) tests.
    let peer = SocketAddr::from(([192, 0, 2, 1], 5353));
    let mut q = Message::new(9, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(
        Name::from_ascii("corp.test.").expect("name"),
        RecordType::AXFR,
    ));
    let q = q.to_vec().expect("encode");
    for (deny, expected) in [
        (false, ResponseCode::NoError),
        (true, ResponseCode::Refused),
    ] {
        let engine = engine(&store);
        let mut rt = crate::runtime::Runtime::clone(&crate::runtime::current());
        rt.acl.deny = if deny {
            vec!["192.0.2.0/24".into()]
        } else {
            Vec::new()
        };
        crate::runtime::install(rt);
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(async move {
            crate::server::serve_stream(
                server,
                peer,
                &engine,
                crate::telemetry::Protocol::Tcp,
                None,
                false,
            )
            .await
        });
        client
            .write_all(&u16::try_from(q.len()).expect("len").to_be_bytes())
            .await
            .expect("write");
        client.write_all(&q).await.expect("write");
        let len = client.read_u16().await.expect("len");
        let mut response = vec![0u8; usize::from(len)];
        client.read_exact(&mut response).await.expect("read");
        let m = Message::from_vec(&response).expect("decode");
        assert_eq!(m.metadata.response_code, expected, "deny = {deny}");
        drop(client);
        let _ = task.await;
    }
    let mut rt = crate::runtime::Runtime::clone(&crate::runtime::current());
    rt.acl.deny.clear();
    crate::runtime::install(rt);
}

pub(crate) fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("port")
}

fn query() -> Vec<u8> {
    let mut q = Message::new(0, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(
        Name::from_ascii("www.elsewhere.example.").expect("name"),
        RecordType::A,
    ));
    q.to_vec().expect("encode")
}

/// No zones, no recursion: every transport must carry back a REFUSED for the same question.
fn check(response: &[u8]) {
    let m = Message::from_vec(response).expect("decode");
    assert_eq!(m.metadata.response_code, ResponseCode::Refused);
    assert_eq!(m.queries[0].name().to_ascii(), "www.elsewhere.example.");
}

fn client_tls(cert_pem: &str, alpn: &[u8]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(cert.expect("pem")).expect("root");
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg
}

use rustls::pki_types::pem::PemObject;

fn quic_client(cert_pem: &str, alpn: &[u8]) -> quinn::Endpoint {
    let tls = client_tls(cert_pem, alpn);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("ep");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    endpoint
}

/// `DoT`, `DoH` (HTTP/2 + HTTP/3) and `DoQ` listeners of an engine without zones (every answer is
/// REFUSED), on loopback; returns the self-signed certificate (PEM) and the three addresses.
async fn listeners() -> (String, SocketAddr, SocketAddr, SocketAddr) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().expect("dir");
    let store = Arc::new(magic_dns_core::store::Store::open(dir.path(), 16 << 20).expect("store"));
    std::mem::forget(dir); // the store lives as long as the test process
    let engine = Arc::new(engine(&store));

    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec![
        "dns.example".into(),
        "*.dns.example".into(),
        "127.0.0.1".into(),
    ])
    .expect("params")
    .self_signed(&key)
    .expect("cert")
    .pem();
    let certs = Arc::new(Certs::default());
    certs.set_pem(&cert, &key.serialize_pem()).expect("pem");
    let path: Arc<str> = Arc::from("/dns-query");
    let at = |port: u16| -> SocketAddr { SocketAddr::from(([127, 0, 0, 1], port)) };
    let (dot, doh, doq) = (at(free_port()), at(free_port()), at(free_port()));
    tokio::spawn(crate::server::dot(
        dot,
        Arc::clone(&engine),
        Arc::clone(&certs),
    ));
    tokio::spawn(crate::doh::serve_tcp(
        doh,
        Arc::clone(&engine),
        Arc::clone(&certs),
        Arc::clone(&path),
    ));
    tokio::spawn(crate::doh::serve_h3(
        doh,
        Arc::clone(&engine),
        Arc::clone(&certs),
        Arc::clone(&path),
    ));
    tokio::spawn(crate::doq::serve(
        doq,
        Arc::clone(&engine),
        Arc::clone(&certs),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    (cert, dot, doh, doq)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario per transport
async fn encrypted_transports_answer() {
    let (cert, dot, doh, doq) = listeners().await;
    let q = query();

    // DoT, with a client ID in the SNI.
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls(&cert, b"dot")));
    let tcp = tokio::net::TcpStream::connect(dot).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("kids.dns.example").expect("sni");
    let mut tls = connector.connect(name, tcp).await.expect("dot handshake");
    tls.write_all(&u16::try_from(q.len()).expect("len").to_be_bytes())
        .await
        .expect("write");
    tls.write_all(&q).await.expect("write");
    let len = tls.read_u16().await.expect("len");
    let mut response = vec![0u8; usize::from(len)];
    tls.read_exact(&mut response).await.expect("read");
    check(&response);

    // DoH over HTTP/2: POST and GET.
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(cert.as_bytes()).expect("ca")])
        .resolve("dns.example", doh)
        .build()
        .expect("client");
    let url = format!("https://dns.example:{}/dns-query/kids", doh.port());
    let post = client
        .post(&url)
        .header("content-type", "application/dns-message")
        .body(q.clone())
        .send()
        .await
        .expect("post");
    assert_eq!(post.version(), reqwest::Version::HTTP_2);
    assert!(post.headers().contains_key("alt-svc"));
    check(&post.bytes().await.expect("body"));
    let dns = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&q);
    let get = client
        .get(format!("{url}?dns={dns}"))
        .send()
        .await
        .expect("get");
    check(&get.bytes().await.expect("body"));

    // DoH over HTTP/3 on the same port (UDP).
    let endpoint = quic_client(&cert, b"h3");
    let conn = endpoint
        .connect(doh, "dns.example")
        .expect("connect")
        .await
        .expect("h3 handshake");
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3");
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let req = http::Request::post(format!("https://dns.example:{}/dns-query", doh.port()))
        .header("content-type", "application/dns-message")
        .body(())
        .expect("request");
    let mut stream = send.send_request(req).await.expect("send");
    stream
        .send_data(Bytes::from(q.clone()))
        .await
        .expect("data");
    stream.finish().await.expect("finish");
    assert_eq!(
        stream.recv_response().await.expect("response").status(),
        200
    );
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("body") {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    check(&body);

    // DoQ.
    let endpoint = quic_client(&cert, b"doq");
    let conn = endpoint
        .connect(doq, "kids.dns.example")
        .expect("connect")
        .await
        .expect("doq handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("stream");
    let mut framed = u16::try_from(q.len()).expect("len").to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    send.write_all(&framed).await.expect("write");
    send.finish().expect("finish");
    let response = recv.read_to_end(65_537).await.expect("read");
    check(&response[2..]);
}

/// Shared-nothing UDP workers (ADR-006): a burst of queries through `recvmmsg`/`sendmmsg` on several
/// `SO_REUSEPORT` sockets must get one answer each.
#[cfg(target_os = "linux")]
#[test]
fn reuseport_workers_answer_a_burst() {
    burst(false);
}

/// Same burst through the `io_uring` loop (or its epoll fallback where the kernel refuses it).
#[cfg(all(target_os = "linux", feature = "io-uring"))]
#[test]
fn io_uring_workers_answer_a_burst() {
    burst(true);
}

#[cfg(target_os = "linux")]
fn burst(io_uring: bool) {
    // udp::start hands misses to the caller's multi-thread runtime.
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let _guard = runtime.enter();
    let dir = tempfile::tempdir().expect("dir");
    let store = Arc::new(magic_dns_core::store::Store::open(dir.path(), 16 << 20).expect("store"));
    let engine = Arc::new(engine(&store));

    // Own loopback address: with SO_REUSEPORT another test's QUIC socket could share a reused port.
    let addr = SocketAddr::from(([127, 0, 0, if io_uring { 3 } else { 2 }], free_port()));
    crate::udp::start(
        addr,
        &engine,
        crate::udp::Options {
            workers: 4,
            cpu_pinning: true,
            io_uring,
            batch: 16,
        },
    )
    .expect("workers");
    let q = query();
    let clients: Vec<std::net::UdpSocket> = (0..8)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").expect("client"))
        .collect();
    for c in &clients {
        c.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("timeout");
        for _ in 0..50 {
            c.send_to(&q, addr).expect("send");
        }
    }
    let mut answers = 0;
    let mut buf = [0u8; 512];
    for c in &clients {
        while let Ok((n, _)) = c.recv_from(&mut buf) {
            check(&buf[..n]);
            answers += 1;
            if answers % 50 == 0 {
                break;
            }
        }
    }
    assert_eq!(answers, 400, "every query answered once");
}

/// docs/16 A6: the resolver's encrypted upstreams (`tls://`, `https://`, `quic://`, `h3://`) against
/// our own listeners. 100 queries per destination reuse one connection; a wrong SPKI pin fails.
#[tokio::test]
async fn encrypted_upstreams_are_pooled() {
    use magic_dns_resolver::upstream::{Pool, Target};
    let (cert, dot, doh, doq) = listeners().await;
    let roots: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<Result<_, _>>()
        .expect("pem");
    let pool = Pool::new(&roots);
    let limit = std::time::Duration::from_secs(5);
    let targets = [
        format!("tls://127.0.0.1:{}@dns.example", dot.port()),
        format!("https://127.0.0.1:{}/dns-query", doh.port()),
        format!("quic://127.0.0.1:{}@dns.example", doq.port()),
        format!("h3://127.0.0.1:{}/dns-query", doh.port()),
    ];
    for spec in &targets {
        let target = Target::parse(spec).expect("target");
        for id in 0..100u16 {
            let mut q = query();
            q[..2].copy_from_slice(&id.to_be_bytes());
            let response = pool
                .exchange(&target, None, &q, limit, false)
                .await
                .unwrap_or_else(|e| panic!("{spec}: {e}"));
            check(&response);
        }
    }
    // DoT, DoQ and HTTP/3: one connection each (DoH/2 is pooled by its HTTP client).
    assert_eq!(pool.connects(), 3);

    let wrong = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; // 32 zero bytes
    let fresh = Pool::new(&roots);
    for spec in &targets {
        let target = Target::parse(spec).expect("target");
        assert!(
            fresh
                .exchange(&target, Some(wrong), &query(), limit, false)
                .await
                .is_err(),
            "{spec} accepted a wrong pin"
        );
    }
    let right = magic_dns_resolver::upstream::spki_pin(&roots[0]).expect("pin");
    let target = Target::parse(&targets[2]).expect("quic");
    assert!(
        fresh
            .exchange(&target, Some(&right), &query(), limit, false)
            .await
            .is_ok(),
        "matching pin"
    );
}
