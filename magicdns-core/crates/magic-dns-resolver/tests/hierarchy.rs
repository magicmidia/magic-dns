//! Iterative resolution, forwarding, CNAME chasing and caching against a local DNS hierarchy built
//! from our own authoritative engine: a parent serving `test.` that delegates `corp.test.` (with glue)
//! to a child server. Root hints point at the parent.
//!
//! The `signed` module builds a DNSSEC-signed hierarchy (`.` → `test.` → `corp.test.`, plus the
//! unsigned `unsigned.test.`) served by small in-test authoritative servers.
#![allow(clippy::expect_used)] // test helpers

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use magic_dns_core::resolve::{Transport, Upstream, answer};
use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData, ZoneKind};
use magic_dns_resolver::{AddressFamily, Config, Forwarder, Policy, RecursionMode, Resolver};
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
        ..Default::default()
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
        // Unsigned test root: validation (always on with CD=0) is covered by the DNSSEC tests.
        dnssec_validation: false,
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

async fn rcode(resolver: &Arc<Resolver>, name: &str) -> ResponseCode {
    let bytes = resolver
        .resolve(
            &query(name, RecordType::A),
            Transport::Udp,
            &Upstream::Recursion,
        )
        .await
        .expect("response");
    Message::from_vec(&bytes)
        .expect("decode")
        .metadata
        .response_code
}

/// docs/16 A14: `forward_only` fails with its forwarders, `forward_first` falls back to iterating.
#[tokio::test]
async fn recursion_modes() {
    let (resolver, _port, _dirs) = setup().await;
    let dead = vec![Forwarder {
        target: "127.0.0.9:9".into(),
        spki_pin: None,
    }];
    for (mode, expected) in [
        (RecursionMode::ForwardOnly, ResponseCode::ServFail),
        (RecursionMode::ForwardFirst, ResponseCode::NoError),
    ] {
        resolver.set_policy(Policy {
            mode,
            forwarders: dead.clone(),
            ..resolver.policy()
        });
        assert_eq!(
            rcode(&resolver, "www.corp.test.").await,
            expected,
            "{mode:?}"
        );
    }
    assert_eq!(resolver.upstream_health()[0].target, "127.0.0.9:9");
    assert!(resolver.upstream_health()[0].consecutive_failures > 0);
}

/// docs/16 A7: an IPv6-only hierarchy is reachable with `address_family = ipv6`, never with
/// `ipv4`.
#[tokio::test]
async fn ipv6_only_recursion() {
    let port = {
        let Ok(probe) = std::net::UdpSocket::bind("[::1]:0") else {
            return; // no IPv6 loopback on this host
        };
        probe.local_addr().expect("addr").port()
    };
    let _dir = serve(
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
        zone("test.", vec![rec("www.test.", "A", "192.0.2.60")]),
    )
    .await;
    let resolver = Resolver::new(Config {
        // A dead IPv4 hint next to the IPv6 one.
        root_hints: vec![
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ],
        iterative_port: port,
        query_timeout: Duration::from_millis(300),
        dnssec_validation: false,
        ..Config::default()
    });
    for (family, expected) in [
        (AddressFamily::Ipv4, ResponseCode::ServFail),
        (AddressFamily::Ipv6, ResponseCode::NoError),
    ] {
        resolver.set_policy(Policy {
            address_family: family,
            ..resolver.policy()
        });
        assert_eq!(rcode(&resolver, "www.test.").await, expected, "{family:?}");
    }
}

/// docs/16 A13: forwarders receive the client's /24; scoped answers are cached per /24, outside the
/// shared (hot path) cache.
#[tokio::test]
async fn client_subnet_answers_are_cached_per_subnet() {
    use hickory_proto::op::Edns;
    use hickory_proto::rr::rdata::opt::EdnsOption;
    use hickory_proto::rr::{Record, rdata};
    use std::sync::Mutex;
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = socket.local_addr().expect("addr");
    let seen: Arc<Mutex<Vec<[u8; 3]>>> = Arc::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let raw = &buf[..len];
            // ECS option, IPv4, source /24, scope 0: the three address bytes follow.
            let ecs = [0u8, 8, 0, 7, 0, 1, 24, 0];
            let Some(at) = raw.windows(8).position(|w| w == ecs) else {
                continue;
            };
            let subnet = [raw[at + 8], raw[at + 9], raw[at + 10]];
            log.lock().expect("log").push(subnet);
            let q = Message::from_vec(raw).expect("query");
            let mut r = Message::new(q.metadata.id, MessageType::Response, OpCode::Query);
            r.metadata.recursion_available = true;
            r.add_query(q.queries[0].clone());
            let a = RData::A(rdata::A::new(192, 0, 2, 1));
            r.answers
                .push(Record::from_rdata(q.queries[0].name().clone(), 300, a));
            let mut edns = Edns::new();
            let mut data = vec![0, 1, 24, 24];
            data.extend_from_slice(&subnet);
            edns.options_mut().insert(EdnsOption::Unknown(8, data));
            r.set_edns(edns);
            let _ = socket.send_to(&r.to_vec().expect("encode"), peer).await;
        }
    });
    let resolver = Resolver::new(Config {
        query_timeout: Duration::from_millis(500),
        dnssec_validation: false,
        ..Config::default()
    });
    resolver.set_policy(Policy {
        forwarders: vec![Forwarder {
            target: addr.to_string(),
            spki_pin: None,
        }],
        client_subnet: true,
        ..resolver.policy()
    });
    let q = query("cdn.example.", RecordType::A);
    for client in ["198.51.100.7", "198.51.100.9", "203.0.113.5"] {
        let bytes = resolver
            .resolve_for(
                &q,
                Transport::Udp,
                &Upstream::Recursion,
                false,
                Some(client.parse().expect("ip")),
            )
            .await
            .expect("response");
        let m = Message::from_vec(&bytes).expect("decode");
        assert_eq!(m.answers.len(), 1, "{client}");
    }
    assert_eq!(
        *seen.lock().expect("log"),
        [[198, 51, 100], [203, 0, 113]],
        "the second client of 198.51.100.0/24 is served from the scoped cache"
    );
    let mut buf = vec![0u8; 4096];
    buf[..q.len()].copy_from_slice(&q);
    assert!(
        resolver
            .answer_from_cache(&mut buf, q.len(), Transport::Udp, |_| {
                Some(Upstream::Recursion)
            })
            .is_none(),
        "scoped answers stay out of the shared cache"
    );
}

mod signed {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use hickory_proto::dnssec::crypto::{EcdsaSigningKey, Ed25519SigningKey};
    use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG, SigInput};
    use hickory_proto::dnssec::{Algorithm, DigestType, Nsec3HashAlgorithm, SigningKey, TBS};
    use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
    use hickory_proto::rr::rdata::{A, NS, SOA};
    use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
    use magic_dns_core::resolve::{Transport, Upstream};
    use magic_dns_resolver::{Config, Resolver};
    use tokio::net::UdpSocket;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).expect("name")
    }

    fn now() -> u32 {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        u32::try_from(secs).expect("2106")
    }

    fn rec(name: &str, data: RData) -> Record {
        Record::from_rdata(n(name), 300, data)
    }

    fn a(name: &str, ip: [u8; 4]) -> Record {
        rec(name, RData::A(A(Ipv4Addr::from(ip))))
    }

    fn delegation(cut: &str, ns: &str, ip: [u8; 4]) -> [Record; 2] {
        [rec(cut, RData::NS(NS(n(ns)))), a(ns, ip)]
    }

    fn soa(apex: &str) -> Record {
        let mname = n(&format!("ns.{}", apex.trim_start_matches('.')));
        let soa = SOA::new(mname.clone(), mname, 1, 3600, 600, 86400, 60);
        rec(apex, RData::SOA(soa))
    }

    fn rrsig(r: &Record) -> Option<&RRSIG> {
        match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(s)) => Some(s),
            _ => None,
        }
    }

    /// The type a record is about (RRSIGs: the type they cover).
    fn about(r: &Record) -> RecordType {
        rrsig(r).map_or(r.record_type(), |s| s.input().type_covered)
    }

    struct Keys {
        ksk: Box<dyn SigningKey>,
        zsk: Box<dyn SigningKey>,
    }

    impl Keys {
        fn new() -> Self {
            let der = EcdsaSigningKey::generate_pkcs8(Algorithm::ECDSAP256SHA256).expect("ksk");
            let ksk = EcdsaSigningKey::from_pkcs8(&der, Algorithm::ECDSAP256SHA256).expect("ksk");
            let der = Ed25519SigningKey::generate_pkcs8().expect("zsk");
            let zsk = Ed25519SigningKey::from_pkcs8(&der).expect("zsk");
            Self {
                ksk: Box::new(ksk),
                zsk: Box::new(zsk),
            }
        }

        fn dnskey(key: &dyn SigningKey, flags: u16) -> DNSKEY {
            DNSKEY::with_flags(flags, key.to_public_key().expect("public key"))
        }

        fn ksk(&self) -> DNSKEY {
            Self::dnskey(&*self.ksk, 257)
        }

        fn ds(&self, zone: &str) -> Record {
            let pk = self.ksk.to_public_key().expect("pk");
            let ds = DS::from_key(&pk, &n(zone), DigestType::SHA256).expect("ds");
            rec(zone, RData::DNSSEC(DNSSECRData::DS(ds)))
        }
    }

    /// RRSIG over `rrset` valid during `(inception, expiration)`.
    fn sign(
        rrset: &[&Record],
        key: &dyn SigningKey,
        flags: u16,
        signer: &Name,
        valid: (u32, u32),
    ) -> Record {
        let first = rrset[0];
        let input = SigInput {
            type_covered: first.record_type(),
            algorithm: key.algorithm(),
            num_labels: first.name.num_labels(),
            original_ttl: first.ttl,
            sig_expiration: SerialNumber::new(valid.1),
            sig_inception: SerialNumber::new(valid.0),
            key_tag: Keys::dnskey(key, flags).calculate_key_tag().expect("tag"),
            signer_name: signer.clone(),
        };
        let tbs =
            TBS::from_input(&first.name, DNSClass::IN, &input, rrset.iter().copied()).expect("tbs");
        let sig = key.sign(&tbs).expect("sign");
        let rrsig = RRSIG::from_sig(input, sig);
        Record::from_rdata(
            first.name.clone(),
            first.ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
        )
    }

    enum Denial {
        Nsec,
        Nsec3,
    }

    struct Zone {
        apex: Name,
        records: Vec<Record>,
        cuts: Vec<Name>,
    }

    /// Adds SOA, DNSKEYs and the NSEC/NSEC3 chain, then signs every authoritative `RRset` (not
    /// the delegation NS nor glue; DS yes).
    fn signed_zone(
        apex: &str,
        mut records: Vec<Record>,
        cuts: &[&str],
        keys: &Keys,
        denial: &Denial,
    ) -> Zone {
        let apex = n(apex);
        let cuts: Vec<Name> = cuts.iter().map(|c| n(c)).collect();
        let valid = (now() - 3600, now() + 86_400);
        records.push(soa(&apex.to_ascii()));
        for key in [keys.ksk(), Keys::dnskey(&*keys.zsk, 256)] {
            let data = RData::DNSSEC(DNSSECRData::DNSKEY(key));
            records.push(Record::from_rdata(apex.clone(), 300, data));
        }
        let below_cut = |name: &Name| cuts.iter().any(|c| c.zone_of(name) && c != name);
        let mut names: Vec<Name> = records
            .iter()
            .map(|r| r.name.clone())
            .filter(|x| !below_cut(x))
            .collect();
        names.sort();
        names.dedup();
        let types_at = |name: &Name| -> Vec<RecordType> {
            let mut t: Vec<RecordType> = records
                .iter()
                .filter(|r| r.name == *name)
                .map(Record::record_type)
                .collect();
            if !cuts.contains(name) || t.contains(&RecordType::DS) {
                t.push(RecordType::RRSIG); // unsigned delegations carry only NS
            }
            t
        };
        let mut chain = Vec::new();
        match denial {
            Denial::Nsec => {
                for (i, name) in names.iter().enumerate() {
                    let next = names.get(i + 1).unwrap_or(&apex).clone();
                    let mut types = types_at(name);
                    types.extend([RecordType::NSEC, RecordType::RRSIG]);
                    let data = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, types)));
                    chain.push(Record::from_rdata(name.clone(), 60, data));
                }
            }
            Denial::Nsec3 => {
                let hash = |x: &Name| {
                    let digest = Nsec3HashAlgorithm::SHA1.hash(&[], x, 0).expect("hash");
                    digest.as_ref().to_vec()
                };
                let mut hashed: Vec<(Vec<u8>, &Name)> =
                    names.iter().map(|x| (hash(x), x)).collect();
                hashed.sort();
                for (i, (h, name)) in hashed.iter().enumerate() {
                    let next = hashed[(i + 1) % hashed.len()].0.clone();
                    let sha1 = Nsec3HashAlgorithm::SHA1;
                    let rd = NSEC3::new(sha1, false, 0, vec![], next, types_at(name));
                    // The owner label is the base32hex hash, which hickory computes for "next".
                    let label = NSEC3::new(sha1, false, 0, vec![], h.clone(), [])
                        .next_hashed_owner_name_base32()
                        .expect("label")
                        .clone();
                    let owner = apex.prepend_label(label).expect("owner");
                    let data = RData::DNSSEC(DNSSECRData::NSEC3(rd));
                    chain.push(Record::from_rdata(owner, 60, data));
                }
            }
        }
        records.extend(chain);
        let mut sets: Vec<Vec<&Record>> = Vec::new();
        for r in &records {
            if below_cut(&r.name) || (r.record_type() == RecordType::NS && cuts.contains(&r.name)) {
                continue;
            }
            match sets
                .iter_mut()
                .find(|s| s[0].name == r.name && s[0].record_type() == r.record_type())
            {
                Some(s) => s.push(r),
                None => sets.push(vec![r]),
            }
        }
        let sigs: Vec<Record> = sets
            .iter()
            .map(|s| {
                if s[0].record_type() == RecordType::DNSKEY {
                    sign(s, &*keys.ksk, 257, &apex, valid)
                } else {
                    sign(s, &*keys.zsk, 256, &apex, valid)
                }
            })
            .collect();
        records.extend(sigs);
        Zone {
            apex,
            records,
            cuts,
        }
    }

    /// Minimal authoritative logic: referrals (with DS or its NSEC proof), answers with their
    /// RRSIGs, and negative answers carrying the SOA plus the whole denial chain.
    fn respond(z: &Zone, q: &Message) -> Message {
        let query = q.queries[0].clone();
        let (qname, qtype) = (query.name().clone(), query.query_type());
        let dnssec_ok = q.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
        let mut m = Message::new(q.metadata.id, MessageType::Response, OpCode::Query);
        m.add_query(query);
        let mut edns = Edns::new();
        edns.set_dnssec_ok(dnssec_ok);
        m.set_edns(edns);
        let rrset = |name: &Name, t: RecordType| -> Vec<Record> {
            z.records
                .iter()
                .filter(|r| r.name == *name && about(r) == t && (dnssec_ok || rrsig(r).is_none()))
                .cloned()
                .collect()
        };
        let referral = z
            .cuts
            .iter()
            .find(|c| c.zone_of(&qname) && !(**c == qname && qtype == RecordType::DS));
        if let Some(cut) = referral {
            let ns = rrset(cut, RecordType::NS);
            for r in &ns {
                if let RData::NS(target) = &r.data {
                    m.additionals.extend(rrset(&target.0, RecordType::A));
                }
            }
            m.authorities.extend(ns);
            let ds = rrset(cut, RecordType::DS);
            if ds.is_empty() && dnssec_ok {
                m.authorities.extend(rrset(cut, RecordType::NSEC));
            }
            m.authorities.extend(ds);
            return m;
        }
        m.metadata.authoritative = true;
        let mut answer = rrset(&qname, qtype);
        if answer.is_empty() {
            answer = rrset(&qname, RecordType::CNAME);
        }
        if !answer.is_empty() {
            m.answers = answer;
            return m;
        }
        if !z.records.iter().any(|r| qname.zone_of(&r.name)) {
            m.metadata.response_code = ResponseCode::NXDomain;
        }
        m.authorities.extend(rrset(&z.apex, RecordType::SOA));
        if dnssec_ok {
            m.authorities.extend(
                z.records
                    .iter()
                    .filter(|r| matches!(about(r), RecordType::NSEC | RecordType::NSEC3))
                    .cloned(),
            );
        }
        m
    }

    /// Queries received per server address (each `setup` binds its own port).
    static QUERIES: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<SocketAddr, usize>>,
    > = std::sync::LazyLock::new(Default::default);

    fn queries(addr: SocketAddr) -> usize {
        QUERIES
            .lock()
            .expect("queries")
            .get(&addr)
            .copied()
            .unwrap_or(0)
    }

    async fn serve(addr: SocketAddr, zone: Zone) {
        let socket = UdpSocket::bind(addr).await.expect("bind");
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                *QUERIES.lock().expect("queries").entry(addr).or_default() += 1;
                let Ok(q) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                if let Ok(out) = respond(&zone, &q).to_vec() {
                    let _ = socket.send_to(&out, peer).await;
                }
            }
        });
    }

    /// `.` (NSEC) → `test.` (NSEC) → `corp.test.` (NSEC3); `unsigned.test.` has no DS.
    async fn setup() -> Arc<Resolver> {
        setup_on().await.0
    }

    /// [`setup`], plus the port every server listens on (127.0.0.1-4).
    async fn setup_on() -> (Arc<Resolver>, u16) {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .expect("probe")
            .local_addr()
            .expect("addr")
            .port();
        let at = |last: u8| SocketAddr::from(([127, 0, 0, last], port));
        let (root, tld, corp) = (Keys::new(), Keys::new(), Keys::new());

        let mut records: Vec<Record> = delegation("test.", "ns.test.", [127, 0, 0, 2]).into();
        records.push(tld.ds("test."));
        let zone = signed_zone(".", records, &["test."], &root, &Denial::Nsec);
        serve(at(1), zone).await;

        let mut records: Vec<Record> =
            delegation("corp.test.", "ns.corp.test.", [127, 0, 0, 3]).into();
        records.extend(delegation(
            "unsigned.test.",
            "ns.unsigned.test.",
            [127, 0, 0, 4],
        ));
        records.push(corp.ds("corp.test."));
        let cuts = ["corp.test.", "unsigned.test."];
        serve(
            at(2),
            signed_zone("test.", records, &cuts, &tld, &Denial::Nsec),
        )
        .await;

        let records = vec![
            a("www.corp.test.", [192, 0, 2, 10]),
            a("bad.corp.test.", [192, 0, 2, 11]),
            a("old.corp.test.", [192, 0, 2, 12]),
        ];
        let mut zone = signed_zone("corp.test.", records, &[], &corp, &Denial::Nsec3);
        for r in &mut zone.records {
            if r.name == n("bad.corp.test.") && r.record_type() == RecordType::A {
                r.data = RData::A(A(Ipv4Addr::new(203, 0, 113, 66))); // tampered after signing
            }
        }
        let old = a("old.corp.test.", [192, 0, 2, 12]);
        let expired = sign(
            &[&old],
            &*corp.zsk,
            256,
            &zone.apex,
            (now() - 7200, now() - 3600),
        );
        zone.records
            .retain(|r| !(r.name == old.name && about(r) == RecordType::A && rrsig(r).is_some()));
        zone.records.push(expired);
        serve(at(3), zone).await;

        // No DNSSEC at all below the unsigned delegation.
        let records = vec![
            soa("unsigned.test."),
            a("www.unsigned.test.", [192, 0, 2, 20]),
        ];
        let zone = Zone {
            apex: n("unsigned.test."),
            records,
            cuts: vec![],
        };
        serve(at(4), zone).await;

        let resolver = Resolver::new(Config {
            root_hints: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            iterative_port: port,
            query_timeout: Duration::from_millis(500),
            trust_anchors: vec![root.ksk()],
            ..Config::default()
        });
        (resolver, port)
    }

    /// docs/16 A14 (RFC 8198): a second name inside a span a validated NSEC denied is answered
    /// without a query, as a secure NXDOMAIN.
    #[tokio::test]
    async fn aggressive_nsec_answers_covered_names_without_a_query() {
        let (resolver, port) = setup_on().await;
        resolver.set_policy(magic_dns_resolver::Policy {
            aggressive_nsec: true,
            ..resolver.policy()
        });
        let tld = SocketAddr::from(([127, 0, 0, 2], port));
        let m = ask(&resolver, "nx1.test.", true, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
        assert!(m.metadata.authentic_data);
        let before = queries(tld);
        let m = ask(&resolver, "nx2.test.", true, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
        assert!(m.metadata.authentic_data, "synthesized from validated NSEC");
        assert!(
            m.authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NSEC),
            "the proof goes back with DO=1"
        );
        assert_eq!(queries(tld), before, "no query left for nx2.test.");
    }

    fn query(name: &str, rtype: RecordType, dnssec_ok: bool, cd: bool) -> Vec<u8> {
        let mut q = Message::new(0x5EC5, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        q.metadata.checking_disabled = cd;
        q.add_query(Query::query(n(name), rtype));
        let mut edns = Edns::new();
        edns.set_dnssec_ok(dnssec_ok).set_max_payload(1232);
        q.set_edns(edns);
        q.to_vec().expect("encode")
    }

    async fn ask(resolver: &Arc<Resolver>, name: &str, dnssec_ok: bool, cd: bool) -> Message {
        let q = query(name, RecordType::A, dnssec_ok, cd);
        let bytes = resolver
            .resolve(&q, Transport::Udp, &Upstream::Recursion)
            .await
            .expect("response");
        Message::from_vec(&bytes).expect("decode")
    }

    fn has_rrsig(m: &Message) -> bool {
        m.answers
            .iter()
            .any(|r| r.record_type() == RecordType::RRSIG)
    }

    fn ede(m: &Message) -> Option<Vec<u8>> {
        match m.edns.as_ref()?.option(EdnsCode::Unknown(15))? {
            EdnsOption::Unknown(_, data) => Some(data.clone()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn secure_answers_carry_ad_and_rrsigs_also_from_the_cache() {
        let resolver = setup().await;
        let m = ask(&resolver, "www.corp.test.", true, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(m.metadata.authentic_data, "secure → AD");
        assert!(has_rrsig(&m), "DO=1 → RRSIG included");
        assert!(
            m.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            "DO echoed"
        );

        // Hot path: the cached entry keeps its status; DO=0 sees neither AD nor RRSIG.
        for dnssec_ok in [true, false] {
            let q = query("www.corp.test.", RecordType::A, dnssec_ok, false);
            let mut buf = vec![0u8; 4096];
            buf[..q.len()].copy_from_slice(&q);
            let len = resolver
                .answer_from_cache(&mut buf, q.len(), Transport::Udp, |_| {
                    Some(Upstream::Recursion)
                })
                .expect("cache hit");
            let m = Message::from_vec(&buf[..len]).expect("decode");
            assert_eq!(m.metadata.authentic_data, dnssec_ok);
            assert_eq!(has_rrsig(&m), dnssec_ok);
            assert_eq!(m.answers.len(), if dnssec_ok { 2 } else { 1 });
        }
    }

    #[tokio::test]
    async fn bogus_answers_are_servfail_with_ede_unless_cd() {
        let resolver = setup().await;
        for name in ["bad.corp.test.", "old.corp.test."] {
            let m = ask(&resolver, name, true, false).await;
            assert_eq!(m.metadata.response_code, ResponseCode::ServFail, "{name}");
            assert_eq!(ede(&m).as_deref(), Some(&[0, 6][..]), "{name}: EDE 6");
        }
        // Stubs that send neither DO nor AD are protected too (validation whenever CD=0).
        let m = ask(&resolver, "bad.corp.test.", false, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail, "no DO");
        let m = ask(&resolver, "bad.corp.test.", true, true).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(m.metadata.checking_disabled && !m.metadata.authentic_data);
        assert!(matches!(&m.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(203, 0, 113, 66)));
    }

    /// RFC 7646: a negative trust anchor turns the bogus zone into an insecure one.
    #[tokio::test]
    async fn negative_trust_anchor_skips_validation() {
        let resolver = setup().await;
        let m = ask(&resolver, "bad.corp.test.", true, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
        resolver.set_policy(magic_dns_resolver::Policy {
            negative_trust_anchors: vec!["corp.test.".into()],
            ..resolver.policy()
        });
        let m = ask(&resolver, "bad.corp.test.", true, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(!m.metadata.authentic_data);
    }

    #[tokio::test]
    async fn unsigned_delegation_proven_by_nsec_is_insecure() {
        let resolver = setup().await;
        let m = ask(&resolver, "www.unsigned.test.", true, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NoError);
        assert!(!m.metadata.authentic_data);
        assert!(matches!(&m.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(192, 0, 2, 20)));
    }

    #[tokio::test]
    async fn nxdomain_with_nsec3_proof_is_secure() {
        let resolver = setup().await;
        let m = ask(&resolver, "nope.corp.test.", true, false).await;
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
        assert!(
            m.metadata.authentic_data,
            "NSEC3 closest-encloser proof → secure"
        );
        assert!(
            m.authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NSEC3)
        );
    }
}
