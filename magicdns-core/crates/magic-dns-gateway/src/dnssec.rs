//! Central DNSSEC signing (docs/12 §2.2): the gateway signs each snapshot of a DNSSEC zone with the
//! zone's keys (decrypted with the KEK) and appends DNSKEY, RRSIG and NSEC/NSEC3(+NSEC3PARAM) records.
//! RDATA is produced with `magic-dns-core`'s encoders, so the bytes signed are exactly the bytes the
//! nodes store and serve; TTLs follow the nodes' `RRset` rule (minimum TTL; SOA uses MINIMUM).

use std::collections::{BTreeMap, BTreeSet};

use hickory_proto::dnssec::crypto::{EcdsaSigningKey, Ed25519SigningKey};
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput};
use hickory_proto::dnssec::{Algorithm, Nsec3HashAlgorithm, PublicKeyBuf, SigningKey, TBS};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use hickory_proto::serialize::binary::{BinDecoder, BinEncodable, Restrict};
use magic_dns_proto::v1::Record as ProtoRecord;
use rustls::pki_types::PrivatePkcs8KeyDer;

use crate::snapshot::{RecordJson, SoaJson};

/// Signatures are valid 14 days (the Control Plane re-signs every 3 days); inception 1 h back for clock skew.
const VALIDITY: u32 = 14 * 86_400;
const SKEW: u32 = 3_600;
const DNSKEY_TTL: u32 = 3_600;

/// Zone signing settings from the snapshot JSON (`dnssec` block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Nsec,
    Nsec3,
}

/// One key row of `gw_v1_dnssec_keys`, private key already decrypted.
#[derive(Debug, Clone)]
pub struct KeyMaterial {
    pub ksk: bool,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
    /// PKCS#8 DER (P-256) or 32-byte seed (Ed25519).
    pub private_key: Vec<u8>,
    /// Only `active` keys sign; `published` keys are just in the DNSKEY `RRset`.
    pub active: bool,
}

struct ZoneKey {
    dnskey: DNSKEY,
    key_tag: u16,
    ksk: bool,
    signer: Option<Box<dyn SigningKey>>,
}

fn algorithm(code: u8) -> anyhow::Result<Algorithm> {
    match code {
        13 => Ok(Algorithm::ECDSAP256SHA256),
        15 => Ok(Algorithm::ED25519),
        other => anyhow::bail!("unsupported DNSSEC algorithm {other}"),
    }
}

fn load_key(k: &KeyMaterial) -> anyhow::Result<ZoneKey> {
    let alg = algorithm(k.algorithm)?;
    let dnskey = DNSKEY::with_flags(
        if k.ksk { 257 } else { 256 },
        PublicKeyBuf::new(k.public_key.clone(), alg),
    );
    let signer: Option<Box<dyn SigningKey>> = if k.active {
        Some(match alg {
            Algorithm::ED25519 => {
                let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&k.private_key)
                    .map_err(|e| anyhow::anyhow!("Ed25519 seed: {e}"))?;
                Box::new(Ed25519SigningKey::from_ed25519(pair))
            }
            _ => Box::new(
                EcdsaSigningKey::from_pkcs8(&PrivatePkcs8KeyDer::from(k.private_key.clone()), alg)
                    .map_err(|e| anyhow::anyhow!("P-256 key: {e}"))?,
            ),
        })
    } else {
        None
    };
    if let Some(signer) = &signer {
        let derived = signer.to_public_key().map_err(|e| anyhow::anyhow!("{e}"))?;
        anyhow::ensure!(
            derived.into_inner() == k.public_key,
            "private key does not match its public key"
        );
    }
    let key_tag = dnskey
        .calculate_key_tag()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(ZoneKey {
        dnskey,
        key_tag,
        ksk: k.ksk,
        signer,
    })
}

/// An `RRset` being assembled: TTL and RDATA.
#[derive(Default)]
struct Set {
    ttl: u32,
    rdatas: Vec<RData>,
}

fn rdata_from_wire(code: u16, wire: &[u8]) -> anyhow::Result<RData> {
    let len = u16::try_from(wire.len())?;
    Ok(RData::read(
        &mut BinDecoder::new(wire),
        RecordType::from(code),
        Restrict::new(len),
    )?)
}

fn name(text: &str) -> anyhow::Result<Name> {
    let mut n = Name::from_ascii(text)?.to_lowercase();
    n.set_fqdn(true);
    Ok(n)
}

/// Lowercase base32hex without padding (NSEC3 owner labels, RFC 5155 §3.3).
fn base32hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Signs a zone. `now` is the Unix time used for inception/expiration.
///
/// # Errors
/// Records that do not encode, unusable keys, or a zone without an active KSK and ZSK.
#[allow(clippy::too_many_lines)] // one pass: sets → cuts → denial chain → signatures
pub fn sign_zone(
    apex_text: &str,
    serial: u32,
    soa: &SoaJson,
    records: &[RecordJson],
    keys: &[KeyMaterial],
    denial: Denial,
    now: u32,
) -> anyhow::Result<Vec<ProtoRecord>> {
    let apex = name(apex_text)?;
    let keys: Vec<ZoneKey> = keys.iter().map(load_key).collect::<anyhow::Result<_>>()?;
    anyhow::ensure!(
        keys.iter().any(|k| k.ksk && k.signer.is_some())
            && keys.iter().any(|k| !k.ksk && k.signer.is_some()),
        "zone {apex_text} needs an active KSK and an active ZSK"
    );

    // 1. RRsets exactly as the node stores them.
    let mut sets: BTreeMap<Name, BTreeMap<RecordType, Set>> = BTreeMap::new();
    let soa_wire = magic_dns_core::encode::soa_rdata(
        &soa.primary_ns,
        &soa.admin_email,
        serial,
        [soa.refresh, soa.retry, soa.expire, soa.minimum],
    )?;
    sets.entry(apex.clone()).or_default().insert(
        RecordType::SOA,
        Set {
            ttl: soa.minimum,
            rdatas: vec![rdata_from_wire(6, &soa_wire)?],
        },
    );
    for r in records {
        let (code, wire) = magic_dns_core::encode::rdata(&r.rtype, &r.content, r.priority)?;
        // ALIAS is synthesized per query by the node, which holds no keys: never in a signed zone.
        anyhow::ensure!(
            code != magic_dns_core::encode::rtype::ALIAS,
            "ALIAS records cannot be served from a DNSSEC-signed zone"
        );
        let set = sets
            .entry(name(&r.name)?)
            .or_default()
            .entry(RecordType::from(code))
            .or_insert(Set {
                ttl: r.ttl,
                rdatas: Vec::new(),
            });
        set.ttl = set.ttl.min(r.ttl);
        set.rdatas.push(rdata_from_wire(code, &wire)?);
    }
    sets.entry(apex.clone()).or_default().insert(
        RecordType::DNSKEY,
        Set {
            ttl: DNSKEY_TTL,
            rdatas: keys
                .iter()
                .map(|k| RData::DNSSEC(DNSSECRData::DNSKEY(k.dnskey.clone())))
                .collect(),
        },
    );

    // 2. Zone cuts (NS below the apex) and occluded names (glue/data under a cut).
    let cuts: BTreeSet<Name> = sets
        .iter()
        .filter(|(n, types)| **n != apex && types.contains_key(&RecordType::NS))
        .map(|(n, _)| n.clone())
        .collect();
    let occluded = |n: &Name| cuts.iter().any(|cut| cut != n && cut.zone_of(n));
    let negative_ttl = soa.minimum;

    // 3. Denial-of-existence chain (types listed per owner incl. RRSIG and the NSEC/NSEC3 itself).
    let owners: Vec<Name> = sets.keys().filter(|n| !occluded(n)).cloned().collect();
    let types_at = |n: &Name, extra: &[RecordType]| -> Vec<RecordType> {
        let mut types: BTreeSet<RecordType> = sets
            .get(n)
            .map(|t| t.keys().copied().collect())
            .unwrap_or_default();
        let is_cut = cuts.contains(n);
        if !types.is_empty() && (!is_cut || types.contains(&RecordType::DS)) {
            types.insert(RecordType::RRSIG);
        }
        types.extend(extra.iter().copied());
        types.into_iter().collect()
    };
    let mut chain: Vec<(Name, RecordType, RData)> = Vec::new();
    match denial {
        Denial::Nsec => {
            for (i, owner) in owners.iter().enumerate() {
                let next = owners.get(i + 1).unwrap_or(&apex).clone();
                // The NSEC is signed at its owner, insecure cuts included (RFC 4035 §2.3): RRSIG is set.
                chain.push((
                    owner.clone(),
                    RecordType::NSEC,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                        next,
                        types_at(owner, &[RecordType::NSEC, RecordType::RRSIG]),
                    ))),
                ));
            }
        }
        Denial::Nsec3 => {
            // Every owner plus the empty non-terminals between it and the apex.
            let mut names: BTreeSet<Name> = owners.iter().cloned().collect();
            for owner in &owners {
                let mut n = owner.base_name();
                while apex.zone_of(&n) && n != apex {
                    names.insert(n.clone());
                    n = n.base_name();
                }
            }
            let mut hashed: Vec<(Vec<u8>, Name)> = names
                .into_iter()
                .map(|n| {
                    let digest = Nsec3HashAlgorithm::SHA1.hash(&[], &n, 0)?;
                    Ok((digest.as_ref().to_vec(), n))
                })
                .collect::<anyhow::Result<_>>()?;
            hashed.sort();
            hashed.dedup_by(|a, b| a.0 == b.0);
            for (i, (hash, n)) in hashed.iter().enumerate() {
                let next = hashed.get(i + 1).unwrap_or(&hashed[0]).0.clone();
                let mut types = if sets.contains_key(n) {
                    types_at(n, &[])
                } else {
                    Vec::new()
                };
                if *n == apex {
                    types.push(RecordType::NSEC3PARAM);
                    types.sort();
                }
                let owner =
                    Name::from_ascii(format!("{}.", base32hex(hash)))?.append_domain(&apex)?;
                let nsec3 = NSEC3::new(Nsec3HashAlgorithm::SHA1, false, 0, Vec::new(), next, types);
                chain.push((
                    owner,
                    RecordType::NSEC3,
                    RData::DNSSEC(DNSSECRData::NSEC3(nsec3)),
                ));
            }
            sets.entry(apex.clone()).or_default().insert(
                RecordType::NSEC3PARAM,
                Set {
                    ttl: 0, // RFC 5155 §4: not used by resolvers; keep it uncached
                    rdatas: vec![RData::DNSSEC(DNSSECRData::NSEC3PARAM(NSEC3PARAM::new(
                        Nsec3HashAlgorithm::SHA1,
                        false,
                        0,
                        Vec::new(),
                    )))],
                },
            );
        }
    }
    for (owner, rtype, rdata) in chain {
        sets.entry(owner).or_default().insert(
            rtype,
            Set {
                ttl: negative_ttl,
                rdatas: vec![rdata],
            },
        );
    }

    // 4. Signatures.
    let (inception, expiration) = (
        SerialNumber::new(now.saturating_sub(SKEW)),
        SerialNumber::new(now.saturating_add(VALIDITY)),
    );
    let mut out: Vec<ProtoRecord> = Vec::new();
    let emit = |out: &mut Vec<ProtoRecord>,
                owner: &Name,
                rtype: RecordType,
                ttl: u32,
                rdata: &RData|
     -> anyhow::Result<()> {
        out.push(ProtoRecord {
            name: owner.to_ascii(),
            r#type: rtype.to_string(),
            content: String::new(),
            ttl,
            priority: None,
            rdata: rdata.to_bytes()?,
        });
        Ok(())
    };
    for (owner, types) in &sets {
        if occluded(owner) {
            continue;
        }
        for (rtype, set) in types {
            // DNSKEY/NSEC/NSEC3/NSEC3PARAM are new records; the others travel as text already.
            if matches!(
                *rtype,
                RecordType::DNSKEY | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
            ) {
                for rdata in &set.rdatas {
                    emit(&mut out, owner, *rtype, set.ttl, rdata)?;
                }
            }
            if cuts.contains(owner)
                && !matches!(
                    *rtype,
                    RecordType::DS | RecordType::NSEC | RecordType::NSEC3
                )
            {
                continue; // delegation NS is not authoritative data
            }
            let records: Vec<Record> = set
                .rdatas
                .iter()
                .map(|r| Record::from_rdata(owner.clone(), set.ttl, r.clone()))
                .collect();
            let signers = keys
                .iter()
                .filter(|k| k.signer.is_some() && k.ksk == (*rtype == RecordType::DNSKEY));
            for key in signers {
                let Some(signer) = &key.signer else { continue };
                let input = SigInput {
                    type_covered: *rtype,
                    algorithm: signer.algorithm(),
                    num_labels: owner.num_labels(),
                    original_ttl: set.ttl,
                    sig_expiration: expiration,
                    sig_inception: inception,
                    key_tag: key.key_tag,
                    signer_name: apex.clone(),
                };
                let tbs = TBS::from_input(owner, DNSClass::IN, &input, records.iter())?;
                let signature = signer
                    .sign(&tbs)
                    .map_err(|e| anyhow::anyhow!("signing {owner} {rtype}: {e}"))?;
                let rrsig = RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, signature)));
                emit(&mut out, owner, RecordType::RRSIG, set.ttl, &rrsig)?;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::Verifier;
    use hickory_proto::dnssec::crypto::EcdsaSigningKey;

    fn key(ksk: bool) -> KeyMaterial {
        let pkcs8 = EcdsaSigningKey::generate_pkcs8(Algorithm::ECDSAP256SHA256).expect("key");
        let signer =
            EcdsaSigningKey::from_pkcs8(&pkcs8, Algorithm::ECDSAP256SHA256).expect("signer");
        KeyMaterial {
            ksk,
            algorithm: 13,
            public_key: signer.to_public_key().expect("pub").into_inner(),
            private_key: pkcs8.secret_pkcs8_der().to_vec(),
            active: true,
        }
    }

    fn records() -> Vec<RecordJson> {
        let r = |n: &str, t: &str, c: &str| RecordJson {
            name: n.into(),
            rtype: t.into(),
            content: c.into(),
            ttl: 300,
            priority: None,
        };
        vec![
            r("corp.test.", "NS", "ns1.corp.test."),
            r("ns1.corp.test.", "A", "192.0.2.53"),
            r("www.a.corp.test.", "A", "192.0.2.10"),
            r("sub.corp.test.", "NS", "ns.sub.corp.test."),
            r("ns.sub.corp.test.", "A", "192.0.2.99"),
        ]
    }

    fn soa() -> SoaJson {
        SoaJson {
            primary_ns: "ns1.corp.test.".into(),
            admin_email: "h@corp.test".into(),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }
    }

    /// Every RRSIG verifies against the zone's DNSKEY `RRset`; glue and delegation NS stay unsigned.
    #[test]
    #[allow(clippy::too_many_lines)] // one scenario: sign, rebuild every RRset, verify, check the chain
    fn signatures_verify_and_cuts_are_respected() {
        let keys = [key(true), key(false)];
        for denial in [Denial::Nsec, Denial::Nsec3] {
            let out = sign_zone(
                "corp.test.",
                7,
                &soa(),
                &records(),
                &keys,
                denial,
                1_800_000_000,
            )
            .expect("signed");
            let dnskeys: Vec<DNSKEY> = out
                .iter()
                .filter(|r| r.r#type == "DNSKEY")
                .map(|r| match rdata_from_wire(48, &r.rdata).expect("dnskey") {
                    RData::DNSSEC(DNSSECRData::DNSKEY(k)) => k,
                    _ => unreachable!(),
                })
                .collect();
            assert_eq!(dnskeys.len(), 2);
            // Rebuild each signed RRset from the original + generated records and verify.
            let mut all: Vec<Record> = Vec::new();
            let soa_wire = magic_dns_core::encode::soa_rdata(
                "ns1.corp.test.",
                "h@corp.test",
                7,
                [3600, 600, 86400, 300],
            )
            .expect("soa");
            all.push(Record::from_rdata(
                name("corp.test.").expect("n"),
                300,
                rdata_from_wire(6, &soa_wire).expect("soa"),
            ));
            for r in records() {
                let (code, wire) =
                    magic_dns_core::encode::rdata(&r.rtype, &r.content, None).expect("enc");
                all.push(Record::from_rdata(
                    name(&r.name).expect("n"),
                    300,
                    rdata_from_wire(code, &wire).expect("rd"),
                ));
            }
            for r in out.iter().filter(|r| r.r#type != "RRSIG") {
                let code = u16::from(r.r#type.parse::<RecordType>().expect("type"));
                all.push(Record::from_rdata(
                    name(&r.name).expect("n"),
                    r.ttl,
                    rdata_from_wire(code, &r.rdata).expect("rd"),
                ));
            }
            let sigs: Vec<(Name, RRSIG)> = out
                .iter()
                .filter(|r| r.r#type == "RRSIG")
                .map(|r| match rdata_from_wire(46, &r.rdata).expect("rrsig") {
                    RData::DNSSEC(DNSSECRData::RRSIG(s)) => (name(&r.name).expect("n"), s),
                    _ => unreachable!(),
                })
                .collect();
            for (owner, sig) in &sigs {
                let covered = sig.input().type_covered;
                let rrset: Vec<&Record> = all
                    .iter()
                    .filter(|r| r.name == *owner && r.record_type() == covered)
                    .collect();
                assert!(!rrset.is_empty(), "{owner} {covered} has no data");
                let key = dnskeys
                    .iter()
                    .find(|k| k.calculate_key_tag().expect("tag") == sig.input().key_tag)
                    .expect("key");
                key.verify_rrsig(owner, DNSClass::IN, sig, rrset.into_iter())
                    .unwrap_or_else(|e| panic!("{owner} {covered}: {e}"));
            }
            let signed = |n: &str, t: RecordType| {
                sigs.iter()
                    .any(|(o, s)| o == &name(n).expect("n") && s.input().type_covered == t)
            };
            assert!(
                signed("corp.test.", RecordType::DNSKEY)
                    && signed("www.a.corp.test.", RecordType::A)
            );
            assert!(
                !signed("sub.corp.test.", RecordType::NS),
                "delegation NS is not signed"
            );
            assert!(
                !signed("ns.sub.corp.test.", RecordType::A),
                "glue is not signed"
            );
            let chain_type = if denial == Denial::Nsec {
                "NSEC"
            } else {
                "NSEC3"
            };
            assert!(out.iter().any(|r| r.r#type == chain_type));
            if denial == Denial::Nsec {
                // Insecure delegation: NS, NSEC and RRSIG (the NSEC's own signature), never DS.
                let cut = out
                    .iter()
                    .find(|r| r.r#type == "NSEC" && r.name == "sub.corp.test.")
                    .expect("NSEC at the cut");
                let RData::DNSSEC(DNSSECRData::NSEC(nsec)) =
                    rdata_from_wire(47, &cut.rdata).expect("nsec")
                else {
                    unreachable!()
                };
                let types: Vec<RecordType> = nsec.type_bit_maps().collect();
                assert!(
                    types.contains(&RecordType::RRSIG)
                        && types.contains(&RecordType::NS)
                        && !types.contains(&RecordType::DS),
                    "{types:?}"
                );
            }
        }
        assert_eq!(base32hex(&[0xff; 5]), "vvvvvvvv");
    }

    /// End to end with the node's engine: the signed zone loaded into a `Store` answers DO=1 queries
    /// with verifying RRSIGs and the right NSEC3/NSEC proofs.
    #[test]
    #[allow(clippy::too_many_lines)] // one scenario: sign, load, query each answer kind
    fn node_serves_signed_answers_and_proofs() {
        use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
        use magic_dns_core::resolve::{Transport, answer};
        use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData};

        let keys = [key(true), key(false)];
        for denial in [Denial::Nsec3, Denial::Nsec] {
            let signed = sign_zone(
                "corp.test.",
                7,
                &soa(),
                &records(),
                &keys,
                denial,
                1_800_000_000,
            )
            .expect("signed");
            let mut zone_records: Vec<RecordData> = records()
                .into_iter()
                .map(|r| RecordData {
                    name: r.name,
                    rtype: r.rtype,
                    content: r.content,
                    ttl: r.ttl,
                    priority: None,
                })
                .collect();
            zone_records.extend(signed.iter().map(|r| RecordData {
                name: r.name.clone(),
                rtype: r.r#type.clone(),
                content: magic_dns_core::encode::generic_text(&r.rdata),
                ttl: r.ttl,
                priority: None,
            }));
            let dir = tempfile::tempdir().expect("dir");
            let store = Store::open(dir.path(), 16 << 20).expect("store");
            store
                .replace_zone(&ZoneData {
                    zone_id: "Z".into(),
                    name: "corp.test.".into(),
                    serial: 7,
                    soa: SoaData {
                        primary_ns: "ns1.corp.test.".into(),
                        admin_email: "h@corp.test".into(),
                        refresh: 3600,
                        retry: 600,
                        expire: 86400,
                        minimum: 300,
                    },
                    records: zone_records,
                    ..ZoneData::default()
                })
                .expect("load");

            let ask = |qname: &str, qtype: RecordType| -> Message {
                let mut q = Message::new(1, MessageType::Query, OpCode::Query);
                q.add_query(Query::query(Name::from_ascii(qname).expect("n"), qtype));
                let mut edns = Edns::new();
                edns.set_dnssec_ok(true);
                edns.set_max_payload(4096);
                q.set_edns(edns);
                let bytes = q.to_vec().expect("enc");
                let mut buf = vec![0u8; 65_535];
                buf[..bytes.len()].copy_from_slice(&bytes);
                let len = answer(&store, &mut buf, bytes.len(), Transport::Tcp).expect("answered");
                Message::from_vec(&buf[..len]).expect("decode")
            };
            let types = |records: &[Record]| -> Vec<RecordType> {
                records.iter().map(Record::record_type).collect()
            };

            // Positive answer: A + its RRSIG, which verifies.
            let m = ask("www.a.corp.test.", RecordType::A);
            assert_eq!(
                types(&m.answers),
                [RecordType::A, RecordType::RRSIG],
                "{denial:?}"
            );
            assert!(
                m.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
                "DO echoed"
            );

            // NXDOMAIN: SOA + RRSIG and the denial records (NSEC3: 3 distinct proofs at most; NSEC: covering).
            let m = ask("nope.corp.test.", RecordType::A);
            assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
            let chain = if denial == Denial::Nsec3 {
                RecordType::NSEC3
            } else {
                RecordType::NSEC
            };
            let auth = types(&m.authorities);
            assert!(
                auth.contains(&RecordType::SOA) && auth.contains(&chain),
                "{denial:?}: {auth:?}"
            );
            assert!(auth.iter().filter(|t| **t == RecordType::RRSIG).count() >= 2);

            // NODATA at an existing name and an insecure delegation (no DS) proof.
            let m = ask("www.a.corp.test.", RecordType::AAAA);
            assert!(types(&m.authorities).contains(&chain), "NODATA proof");
            let m = ask("x.sub.corp.test.", RecordType::A);
            assert!(types(&m.authorities).contains(&RecordType::NS));
            assert!(
                types(&m.authorities).contains(&chain),
                "no-DS proof at the cut"
            );

            // Without DO nothing DNSSEC is added.
            let mut q = Message::new(2, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(
                Name::from_ascii("www.a.corp.test.").expect("n"),
                RecordType::A,
            ));
            let bytes = q.to_vec().expect("enc");
            let mut buf = vec![0u8; 4096];
            buf[..bytes.len()].copy_from_slice(&bytes);
            let len = answer(&store, &mut buf, bytes.len(), Transport::Udp).expect("answered");
            assert_eq!(
                types(&Message::from_vec(&buf[..len]).expect("decode").answers),
                [RecordType::A]
            );
        }
    }
}
