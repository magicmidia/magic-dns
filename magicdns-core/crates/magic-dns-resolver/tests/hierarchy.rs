//! Iterative resolution, forwarding, CNAME chasing and caching against a local DNS hierarchy built
//! from our own authoritative engine: a parent serving `test.` that delegates `corp.test.` (with glue)
//! to a child server. Root hints point at the parent.
#![allow(clippy::expect_used)] // test helpers

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use magic_dns_core::resolve::{Transport, Upstream, answer};
use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData, ZoneKind};
use magic_dns_resolver::{Config, Resolver};
use tokio::net::UdpSocket;

fn rec(name: &str, rtype: &str, content: &str) -> RecordData {
    RecordData {
        name: name.into(),
        rtype: rtype.into(),
        content: content.into(),
        ttl: 300,
        priority: None,
    }
}

fn zone(name: &str, records: Vec<RecordData>) -> ZoneData {
    ZoneData {
        zone_id: name.into(),
        name: name.into(),
        serial: 1,
        soa: SoaData {
            primary_ns: format!("ns.{name}"),
            admin_email: format!("h@{}", name.trim_end_matches('.')),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 60,
        },
        records,
        kind: ZoneKind::Native,
        forwarders: vec![],
    }
}

/// Spawns an authoritative server for `data` on `addr`.
async fn serve(addr: SocketAddr, data: ZoneData) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
    store.replace_zone(&data).expect("zone");
    let socket = UdpSocket::bind(addr).await.expect("bind");
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            if let Some(out) = answer(&store, &mut buf, len, Transport::Udp) {
                let _ = socket.send_to(&buf[..out], peer).await;
            }
        }
    });
    dir
}

fn query(name: &str, rtype: RecordType) -> Vec<u8> {
    let mut q = Message::new(0x2A2A, MessageType::Query, OpCode::Query);
    q.metadata.recursion_desired = true;
    q.add_query(Query::query(Name::from_ascii(name).expect("name"), rtype));
    q.to_vec().expect("encode")
}

async fn setup() -> (Arc<Resolver>, u16, Vec<tempfile::TempDir>) {
    let port = {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe");
        probe.local_addr().expect("addr").port()
    };
    let parent = serve(
        SocketAddr::from(([127, 0, 0, 1], port)),
        zone(
            "test.",
            vec![
                rec("corp.test.", "NS", "ns.corp.test."),
                rec("ns.corp.test.", "A", "127.0.0.2"),
            ],
        ),
    )
    .await;
    let child = serve(
        SocketAddr::from(([127, 0, 0, 2], port)),
        zone(
            "corp.test.",
            vec![
                rec("corp.test.", "NS", "ns.corp.test."),
                rec("www.corp.test.", "A", "192.0.2.10"),
                rec("alias.corp.test.", "CNAME", "www.corp.test."),
            ],
        ),
    )
    .await;
    let resolver = Resolver::new(Config {
        root_hints: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        iterative_port: port,
        query_timeout: Duration::from_millis(500),
        dns64_prefix: Some("64:ff9b::".parse().expect("prefix")),
        ..Config::default()
    });
    (resolver, port, vec![parent, child])
}

#[tokio::test]
async fn iterates_from_the_hints_through_a_referral() {
    let (resolver, _port, _dirs) = setup().await;
    let bytes = resolver
        .resolve(
            &query("www.corp.test.", RecordType::A),
            Transport::Udp,
            &Upstream::Recursion,
        )
        .await
        .expect("response");
    let m = Message::from_vec(&bytes).expect("decode");
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.metadata.recursion_available);
    assert!(matches!(&m.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(192, 0, 2, 10)));

    // Second time: served from the cache by the hot path, in place.
    let q = query("www.corp.test.", RecordType::A);
    let mut buf = vec![0u8; 4096];
    buf[..q.len()].copy_from_slice(&q);
    let len = resolver
        .answer_from_cache(&mut buf, q.len(), Transport::Udp, |_| {
            Some(Upstream::Recursion)
        })
        .expect("cache hit");
    assert_eq!(
        Message::from_vec(&buf[..len])
            .expect("decode")
            .answers
            .len(),
        1
    );
}

#[tokio::test]
async fn chases_cnames_and_reports_nxdomain() {
    let (resolver, _port, _dirs) = setup().await;
    let bytes = resolver
        .resolve(
            &query("alias.corp.test.", RecordType::A),
            Transport::Udp,
            &Upstream::Recursion,
        )
        .await
        .expect("response");
    let m = Message::from_vec(&bytes).expect("decode");
    assert_eq!(m.answers.len(), 2, "CNAME + A");

    let bytes = resolver
        .resolve(
            &query("nope.corp.test.", RecordType::A),
            Transport::Udp,
            &Upstream::Recursion,
        )
        .await
        .expect("response");
    let m = Message::from_vec(&bytes).expect("decode");
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(
        m.authorities[0].record_type(),
        RecordType::SOA,
        "negative answers carry the SOA"
    );
}

#[tokio::test]
async fn forwards_and_synthesizes_dns64() {
    let (resolver, port, _dirs) = setup().await;
    let upstream = Upstream::Forward(vec![format!("127.0.0.2:{port}")]);
    let bytes = resolver
        .resolve(
            &query("www.corp.test.", RecordType::AAAA),
            Transport::Udp,
            &upstream,
        )
        .await
        .expect("response");
    let m = Message::from_vec(&bytes).expect("decode");
    assert!(matches!(&m.answers[0].data, RData::AAAA(a) if a.0.to_string() == "64:ff9b::c000:20a"));
}

#[tokio::test]
async fn stub_zones_query_their_masters_on_the_configured_port() {
    let (resolver, port, _dirs) = setup().await;
    // A master on a port different from the iterative one: the port must not be lost.
    let other = std::net::UdpSocket::bind("127.0.0.3:0")
        .expect("probe")
        .local_addr()
        .expect("addr");
    let _master = serve(
        other,
        zone(
            "lab.test.",
            vec![
                rec("db.lab.test.", "A", "192.0.2.77"),
                rec("sub.lab.test.", "NS", "ns.sub.lab.test."),
                rec("ns.sub.lab.test.", "A", "127.0.0.4"),
            ],
        ),
    )
    .await;
    // The master delegates sub.lab.test.: the referral below the stub apex must be followed.
    let _child = serve(
        SocketAddr::from(([127, 0, 0, 4], port)),
        zone(
            "sub.lab.test.",
            vec![rec("x.sub.lab.test.", "A", "192.0.2.78")],
        ),
    )
    .await;
    let upstream = Upstream::Stub {
        apex: b"\x03lab\x04test\x00".to_vec(),
        servers: vec![other.to_string()],
    };
    let bytes = resolver
        .resolve(
            &query("db.lab.test.", RecordType::A),
            Transport::Udp,
            &upstream,
        )
        .await
        .expect("response");
    let m = Message::from_vec(&bytes).expect("decode");
    assert!(matches!(&m.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(192, 0, 2, 77)));

    let bytes = resolver
        .resolve(
            &query("x.sub.lab.test.", RecordType::A),
            Transport::Udp,
            &upstream,
        )
        .await
        .expect("response");
    let m = Message::from_vec(&bytes).expect("decode");
    assert!(matches!(&m.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(192, 0, 2, 78)));
}

#[tokio::test]
async fn unreachable_upstreams_give_servfail() {
    let (resolver, _port, _dirs) = setup().await;
    let upstream = Upstream::Forward(vec!["127.0.0.9:9".into()]);
    let bytes = resolver
        .resolve(
            &query("x.example.", RecordType::A),
            Transport::Udp,
            &upstream,
        )
        .await
        .expect("response");
    assert_eq!(
        Message::from_vec(&bytes)
            .expect("decode")
            .metadata
            .response_code,
        ResponseCode::ServFail
    );
}
