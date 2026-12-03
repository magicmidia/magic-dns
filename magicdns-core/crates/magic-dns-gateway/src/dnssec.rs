//! Central DNSSEC signing (docs/12 §2.2, docs/16 B11): the gateway signs each snapshot of a DNSSEC zone with
//! the zone's keys and appends DNSKEY, RRSIG, NSEC/NSEC3(+NSEC3PARAM) and, by policy, CDS/CDNSKEY records.
//! Keys come decrypted from the database, live in an HSM (PKCS#11) or, for an offline KSK, only their
//! RRSIGs over the DNSKEY `RRset` are imported. RDATA is produced with `magic-dns-core`'s encoders, so the
//! bytes signed are exactly the bytes the nodes store and serve; TTLs follow the nodes' `RRset` rule
//! (minimum TTL; SOA uses MINIMUM).

use std::collections::{BTreeMap, BTreeSet};

use hickory_proto::dnssec::crypto::{EcdsaSigningKey, Ed25519SigningKey, RsaSigningKey};
use hickory_proto::dnssec::rdata::{
    CDNSKEY, CDS, DNSKEY, DNSSECRData, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput,
};
use hickory_proto::dnssec::{
    Algorithm, DigestType, Nsec3HashAlgorithm, PublicKey as _, PublicKeyBuf, SigningKey, TBS,
};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use hickory_proto::serialize::binary::{BinDecoder, BinEncodable, Restrict};
use magic_dns_proto::v1::Record as ProtoRecord;
use rustls::pki_types::PrivatePkcs8KeyDer;

use crate::snapshot::{RecordJson, SoaJson};

/// Inception 1 h back for clock skew.
const SKEW: u32 = 3_600;

/// Authenticated denial of existence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Denial {
    Nsec,
    Nsec3,
    /// NSEC3 with the opt-out flag: insecure delegations stay out of the chain (RFC 5155 §6).
    Nsec3OptOut,
}

/// Per-zone signing policy (`gw_v1_zone_dnssec_policy`); [`Policy::default`] = behaviour before Onda 12.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Policy {
    pub denial: Denial,
    pub nsec3_iterations: u16,
    pub signature_validity_days: u32,
    /// Signatures are renewed this many days before they expire.
    pub resign_before_days: u32,
    pub dnskey_ttl: u32,
    /// CDS/CDNSKEY at the apex for the KSKs (RFC 7344/8078).
    pub publish_cds: bool,
    /// One combined signing key (flags 257) signs every `RRset`.
    pub csk: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            denial: Denial::Nsec3,
            nsec3_iterations: 0,
            signature_validity_days: 14,
            resign_before_days: 12,
            dnskey_ttl: 3_600,
            publish_cds: false,
            csk: false,
        }
    }
}

impl Policy {
    /// How long a signature set may be handed out before it is re-signed.
    #[must_use]
    pub fn reuse_secs(&self) -> u64 {
        u64::from(
            self.signature_validity_days
                .saturating_sub(self.resign_before_days)
                .max(1),
        ) * 86_400
    }
}

/// Where a key's private half lives.
#[derive(Debug, Clone)]
pub enum Private {
    /// PKCS#8 DER (ECDSA, RSA) or 32-byte seed (Ed25519), already decrypted.
    Der(Vec<u8>),
    /// Object label in the configured PKCS#11 token.
    Pkcs11(String),
    /// Offline KSK: never here; its RRSIGs are imported.
    Offline,
}

/// One key row of `gw_v1_dnssec_keys`.
#[derive(Debug, Clone)]
pub struct KeyMaterial {
    /// Flags 257: KSK, or the CSK.
    pub ksk: bool,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
    pub private: Private,
    /// Only `active` keys sign; `published` keys are just in the DNSKEY `RRset`.
    pub active: bool,
}

/// Source of PKCS#11 signers (`crate::pkcs11::Hsm`).
pub trait KeyStore {
    /// Signer for the object labelled `label`.
    ///
    /// # Errors
    /// Unknown label, wrong key type or token failure.
    fn signer(&self, label: &str, algorithm: Algorithm) -> anyhow::Result<Box<dyn SigningKey>>;
}

/// Keys and externally produced signatures of one zone.
pub struct ZoneKeys<'a> {
    pub keys: &'a [KeyMaterial],
    /// RRSIG RDATA (wire) made elsewhere by an offline KSK, over DNSKEY (and CDS/CDNSKEY).
    pub imported: &'a [Vec<u8>],
    pub hsm: Option<&'a dyn KeyStore>,
}

impl std::fmt::Debug for ZoneKeys<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneKeys")
            .field("keys", &self.keys.len())
            .field("imported", &self.imported.len())
            .finish_non_exhaustive()
    }
}

struct ZoneKey {
    dnskey: DNSKEY,
    key_tag: u16,
    ksk: bool,
    signer: Option<Box<dyn SigningKey>>,
}

/// Algorithms the signer supports (RFC 8624 MUST/RECOMMENDED for signing).
///
/// # Errors
/// Any other algorithm number.
pub fn algorithm(code: u8) -> anyhow::Result<Algorithm> {
    match code {
        8 => Ok(Algorithm::RSASHA256),
        13 => Ok(Algorithm::ECDSAP256SHA256),
        14 => Ok(Algorithm::ECDSAP384SHA384),
        15 => Ok(Algorithm::ED25519),
        other => anyhow::bail!("unsupported DNSSEC algorithm {other}"),
    }
}

fn load_key(k: &KeyMaterial, hsm: Option<&dyn KeyStore>) -> anyhow::Result<ZoneKey> {
    let alg = algorithm(k.algorithm)?;
    let dnskey = DNSKEY::with_flags(
        if k.ksk { 257 } else { 256 },
        PublicKeyBuf::new(k.public_key.clone(), alg),
    );
    let signer: Option<Box<dyn SigningKey>> = match (&k.private, k.active) {
        (_, false) | (Private::Offline, _) => None,
        (Private::Der(der), true) => Some(match alg {
            Algorithm::ED25519 => {
                let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(der)
                    .map_err(|e| anyhow::anyhow!("Ed25519 seed: {e}"))?;
                Box::new(Ed25519SigningKey::from_ed25519(pair))
            }
            Algorithm::RSASHA256 => Box::new(
                RsaSigningKey::from_pkcs8(&PrivatePkcs8KeyDer::from(der.clone()), alg)
                    .map_err(|e| anyhow::anyhow!("RSA key: {e}"))?,
            ),
            _ => Box::new(
                EcdsaSigningKey::from_pkcs8(&PrivatePkcs8KeyDer::from(der.clone()), alg)
                    .map_err(|e| anyhow::anyhow!("ECDSA key: {e}"))?,
            ),
        }),
        (Private::Pkcs11(label), true) => Some(
            hsm.ok_or_else(|| {
                anyhow::anyhow!(
                    "key {label} is in an HSM but MAGICDNS_GATEWAY_PKCS11_MODULE is not set"
                )
            })?
            .signer(label, alg)?,
        ),
    };
    if let Some(signer) = &signer {
        if alg == Algorithm::RSASHA256 {
            anyhow::ensure!(
                k.public_key.len() > 256,
                "RSASHA256 keys need at least 2048 bits"
            );
        }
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

/// `RRset` types signed by the KSK (or CSK) rather than the ZSK.
fn ksk_signed(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::DNSKEY | RecordType::CDS | RecordType::CDNSKEY
    )
}

/// Signs a zone. `now` is the Unix time used for inception/expiration.
///
/// # Errors
/// Records that do not encode, unusable keys, or a zone whose keys cannot sign every `RRset`.
#[allow(clippy::too_many_lines)] // one pass: sets → cuts → denial chain → signatures
pub fn sign_zone(
    apex_text: &str,
    serial: u32,
    soa: &SoaJson,
    records: &[RecordJson],
    zone_keys: &ZoneKeys<'_>,
    policy: &Policy,
    now: u32,
) -> anyhow::Result<Vec<ProtoRecord>> {
    let apex = name(apex_text)?;
    let keys: Vec<ZoneKey> = zone_keys
        .keys
        .iter()
        .map(|k| load_key(k, zone_keys.hsm))
        .collect::<anyhow::Result<_>>()?;
    let imported: Vec<RRSIG> = zone_keys
        .imported
        .iter()
        .map(|wire| match rdata_from_wire(46, wire)? {
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) => Ok(sig),
            _ => anyhow::bail!("imported signature is not an RRSIG"),
        })
        .collect::<anyhow::Result<_>>()?;
    let ksk_signs = keys.iter().any(|k| k.ksk && k.signer.is_some());
    if policy.csk {
        anyhow::ensure!(ksk_signs, "zone {apex_text} needs an active CSK");
    } else {
        anyhow::ensure!(
            (ksk_signs
                || imported
                    .iter()
                    .any(|s| s.input().type_covered == RecordType::DNSKEY))
                && keys.iter().any(|k| !k.ksk && k.signer.is_some()),
            "zone {apex_text} needs an active KSK (or its imported DNSKEY signature) and an active ZSK"
        );
    }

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
    let apex_sets = sets.entry(apex.clone()).or_default();
    apex_sets.insert(
        RecordType::DNSKEY,
        Set {
            ttl: policy.dnskey_ttl,
            rdatas: keys
                .iter()
                .map(|k| RData::DNSSEC(DNSSECRData::DNSKEY(k.dnskey.clone())))
                .collect(),
        },
    );
    if policy.publish_cds {
        // RFC 7344: the KSKs the parent should point at (SHA-256 DS, RFC 8624 MUST).
        let sep: Vec<&ZoneKey> = keys.iter().filter(|k| k.ksk).collect();
        let mut cds = Vec::with_capacity(sep.len());
        let mut cdnskey = Vec::with_capacity(sep.len());
        for k in sep {
            let algorithm = k.dnskey.public_key().algorithm();
            let digest = k
                .dnskey
                .to_digest(&apex, DigestType::SHA256)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            cds.push(RData::DNSSEC(DNSSECRData::CDS(CDS::new(
                k.key_tag,
                Some(algorithm),
                DigestType::SHA256,
                digest.as_ref().to_vec(),
            ))));
            cdnskey.push(RData::DNSSEC(DNSSECRData::CDNSKEY(CDNSKEY::with_flags(
                257,
                Some(algorithm),
                k.dnskey.public_key().public_bytes().to_vec(),
            ))));
        }
        apex_sets.insert(
            RecordType::CDS,
            Set {
                ttl: policy.dnskey_ttl,
                rdatas: cds,
            },
        );
        apex_sets.insert(
            RecordType::CDNSKEY,
            Set {
                ttl: policy.dnskey_ttl,
                rdatas: cdnskey,
            },
        );
    }

    // 2. Zone cuts (NS below the apex) and occluded names (glue/data under a cut).
    let cuts: BTreeSet<Name> = sets
        .iter()
        .filter(|(n, types)| **n != apex && types.contains_key(&RecordType::NS))
        .map(|(n, _)| n.clone())
        .collect();
    let occluded = |n: &Name| cuts.iter().any(|cut| cut != n && cut.zone_of(n));
    let insecure_cut = |n: &Name| {
        cuts.contains(n) && !sets.get(n).is_some_and(|t| t.contains_key(&RecordType::DS))
    };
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
    let iterations = policy.nsec3_iterations;
    match policy.denial {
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
        Denial::Nsec3 | Denial::Nsec3OptOut => {
            let opt_out = policy.denial == Denial::Nsec3OptOut;
            // Every owner plus the empty non-terminals between it and the apex; opt-out leaves the
            // insecure delegations out (RFC 5155 §7.1).
            let mut names: BTreeSet<Name> = BTreeSet::new();
            for owner in owners.iter().filter(|o| !(opt_out && insecure_cut(o))) {
                names.insert(owner.clone());
                let mut n = owner.base_name();
                while apex.zone_of(&n) && n != apex {
                    names.insert(n.clone());
                    n = n.base_name();
                }
            }
            let mut hashed: Vec<(Vec<u8>, Name)> = names
                .into_iter()
                .map(|n| {
                    let digest = Nsec3HashAlgorithm::SHA1.hash(&[], &n, iterations)?;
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
                let nsec3 = NSEC3::new(
                    Nsec3HashAlgorithm::SHA1,
                    opt_out,
                    iterations,
                    Vec::new(),
                    next,
                    types,
                );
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
                        false, // RFC 5155 §4.1.2: the opt-out flag is zero in NSEC3PARAM
                        iterations,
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
        SerialNumber::new(
            now.saturating_add(policy.signature_validity_days.saturating_mul(86_400)),
        ),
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
            // Generated records are new; the others travel as text already.
            if matches!(
                *rtype,
                RecordType::DNSKEY
                    | RecordType::CDS
                    | RecordType::CDNSKEY
                    | RecordType::NSEC
                    | RecordType::NSEC3
                    | RecordType::NSEC3PARAM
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
            let by_ksk = policy.csk || ksk_signed(*rtype);
            let mut covered = false;
            for key in keys.iter().filter(|k| k.ksk == by_ksk) {
                let Some(signer) = &key.signer else { continue };
                // Wildcard owners: `labels` excludes the `*` (RFC 4034 §3.1.3; hickory's num_labels does).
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
                covered = true;
            }
            if *owner == apex && ksk_signed(*rtype) {
                for sig in imported.iter().filter(|s| s.input().type_covered == *rtype) {
                    emit(
                        &mut out,
                        owner,
                        RecordType::RRSIG,
                        set.ttl,
                        &RData::DNSSEC(DNSSECRData::RRSIG(sig.clone())),
                    )?;
                    covered = true;
                }
            }
            anyhow::ensure!(
                covered,
                "{owner} {rtype}: no key can sign it (offline KSK without an imported signature?)"
            );
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine as _;
    use hickory_proto::dnssec::Verifier;
    use hickory_proto::dnssec::crypto::EcdsaSigningKey;

    /// 2048-bit RSA key (PKCS#8 DER) made with `openssl genpkey`: ring cannot generate RSA keys.
    const RSA_PKCS8: &str = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCWmjppRzhYqyIAFC6qHLGX7NE1BkU1Ol/QW3q+AV+ii8VMer6KnIsaRrYFO5no86N3VrcTeagP5efrVpvSabayA9KrhGLNnPHc82ivMQzfhztUoeOqkLOCnUSi4aTKy6ZRuDOfm55cdGBM/YQM1EcJWouHrEl82E26rMgzrYQ7B0R2xazZVTwa8GzRDIoYqhF7lJhydXJw93L6Tpv+U0eidLuq4uTTpBDCYV6aT8o72pDKsfETF7zkHceF5iS4GL2Cjxo04HMW2GxLApgF7s4YWJ5WCMiLkGocqBDti7804YBgCVlZQoFeAO7wDOP0iubAfgzX1OlThYrlUhkKgR7DAgMBAAECggEARHfbpG9Xo6Ax9f029enTp7Fnr4apQjjGxLBCTk3Lj9ehnFKVe+kNqKWLLTfakjjqEWBgHT+K86dfV/PpJbEf+TCZv5aRYM9AemZDKprPMnSFucVb/viIVBJx2OdjBzus4qwu9BpI1dmmynnbZgXAQfVjSAxA4LxqIjtZTX1Oh5LkMf05FKIjsSYD5XYnapTUWQPAtnepI2sJcPqCuJq1RnzKbCX92Sa6nVZHKLSPxpZzITBJXTwmX+PyWzyUTNBhTqj2DulgucUXVXLrfc61IMJV9gHM2UmqYdqg2pKzTpZu125zp5/FoZQuKY9yPTU4nGwdSfq4X5LLjZxn0X1pgQKBgQDUBg6SrrD5u13eiX0rSvs4fkISep0+geCLN2VDbPCGz3I59rISBteOpJgplQYOXwDX2L/kvgYUVS6e2uPfTqIBmxUy176xfirNvNLbMnGU2ho2iKRgIoSJMn5iWMj8Ho/OGCLB+sZ/+TiBGuQXlQrYt/J1XTXPbifa6qowi87CAwKBgQC11tqYaSWZ47Hj/VvT47gwEj49ZdhlMQPFpGkAJWxKmshqpuUwDFlpRrPEBKnHuh6XEdyDAn64eqMVMDHZakhlY/sw0XtJ2QjBGXG1NRNuKFR/fwjpkuTSbI48t7MrJJnxd8pQalIQwwfblMG62SaqK80BZG/OuLzIeLf/VV30QQKBgQDQVedJ8MfLjHWvbrAEs1fpaf7og30xZ5NJmLQzLb+m5/5YwHS3S+vRqSAvc9SQmH+OmNfuH15/6je2NmXFDlIYe9e3rtEdPVk38jvK0WVUG3+4aEoEgMZ0vZ38azuKqUkq/QJiU1VreGsySUcpePVAgHeJJX7zhU06Sm3S5/3RGwKBgQCG210rA3AbfT6E83WS46PKIv1903Z1NbCyd4hXz2lMuxY/4p6+z6nP5duUWFECCwp8x4Zesw8AChPAtwmBUM14RHoaboGc9xUDALfPyBks7UQdej1F3OdPF6s1ZJfAO1jgOBMXKILMY5gERYKX7Ew8kFdt3Or+yQtZMg5jkxAnAQKBgCxXBnnH8+r4pLLKlT1MTGLYLR4jJNT0g6ekmEmI0Z1HMtXl5PDwwAic3D3lHe7XqyegKn3PP9p3fEjFI7vDJCCZWc8+Xy0aq70vGLo9PS/Q9xTN/6QJs7uMXboXWG0yo3gXTnKXeoavRSDNCoi+dZgco5V+Mk7DB0l3n5f24Mmv";

    fn ec_key(ksk: bool, algorithm: Algorithm) -> KeyMaterial {
        let pkcs8 = EcdsaSigningKey::generate_pkcs8(algorithm).expect("key");
        let signer = EcdsaSigningKey::from_pkcs8(&pkcs8, algorithm).expect("signer");
        KeyMaterial {
            ksk,
            algorithm: u8::from(algorithm),
            public_key: signer.to_public_key().expect("pub").into_inner(),
            private: Private::Der(pkcs8.secret_pkcs8_der().to_vec()),
            active: true,
        }
    }

    pub(crate) fn key(ksk: bool) -> KeyMaterial {
        ec_key(ksk, Algorithm::ECDSAP256SHA256)
    }

    fn rsa_key(ksk: bool) -> KeyMaterial {
        let der = base64::engine::general_purpose::STANDARD
            .decode(RSA_PKCS8)
            .expect("b64");
        let signer =
            RsaSigningKey::from_pkcs8(&PrivatePkcs8KeyDer::from(der.clone()), Algorithm::RSASHA256)
                .expect("rsa");
        KeyMaterial {
            ksk,
            algorithm: 8,
            public_key: signer.to_public_key().expect("pub").into_inner(),
            private: Private::Der(der),
            active: true,
        }
    }

    pub(crate) fn records() -> Vec<RecordJson> {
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

    pub(crate) fn soa() -> SoaJson {
        SoaJson {
            primary_ns: "ns1.corp.test.".into(),
            admin_email: "h@corp.test".into(),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }
    }

    fn sign(
        records: &[RecordJson],
        keys: &[KeyMaterial],
        imported: &[Vec<u8>],
        policy: &Policy,
    ) -> anyhow::Result<Vec<ProtoRecord>> {
        sign_zone(
            "corp.test.",
            7,
            &soa(),
            records,
            &ZoneKeys {
                keys,
                imported,
                hsm: None,
            },
            policy,
            1_800_000_000,
        )
    }

    fn policy(denial: Denial) -> Policy {
        Policy {
            denial,
            ..Policy::default()
        }
    }

    /// Verifies every RRSIG of `out` against the original + generated records; returns the signatures.
    pub(crate) fn verify_all(records: &[RecordJson], out: &[ProtoRecord]) -> Vec<(Name, RRSIG)> {
        let dnskeys: Vec<DNSKEY> = out
            .iter()
            .filter(|r| r.r#type == "DNSKEY")
            .map(|r| match rdata_from_wire(48, &r.rdata).expect("dnskey") {
                RData::DNSSEC(DNSSECRData::DNSKEY(k)) => k,
                _ => unreachable!(),
            })
            .collect();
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
        for r in records {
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
        sigs
    }

    /// Every RRSIG verifies against the zone's DNSKEY `RRset`; glue and delegation NS stay unsigned.
    #[test]
    fn signatures_verify_and_cuts_are_respected() {
        let keys = [key(true), key(false)];
        for denial in [Denial::Nsec, Denial::Nsec3] {
            let out = sign(&records(), &keys, &[], &policy(denial)).expect("signed");
            assert_eq!(out.iter().filter(|r| r.r#type == "DNSKEY").count(), 2);
            let sigs = verify_all(&records(), &out);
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
            assert!(!out.iter().any(|r| r.r#type == "CDS"), "CDS only by policy");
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

    /// Policy items of the mock (B11): algorithms 14 and 8, CSK with CDS/CDNSKEY, validity, DNSKEY TTL,
    /// NSEC3 opt-out and iterations, wildcard labels, offline KSK with an imported signature.
    #[test]
    #[allow(clippy::too_many_lines)] // one scenario per policy knob
    fn policy_algorithms_csk_and_offline_ksk() {
        let mut zone = records();
        zone.push(RecordJson {
            name: "*.w.corp.test.".into(),
            rtype: "A".into(),
            content: "192.0.2.7".into(),
            ttl: 300,
            priority: None,
        });

        // ECDSAP384SHA384 and RSASHA256 (KSK + ZSK), custom validity and DNSKEY TTL.
        for keys in [
            [
                ec_key(true, Algorithm::ECDSAP384SHA384),
                ec_key(false, Algorithm::ECDSAP384SHA384),
            ],
            [rsa_key(true), rsa_key(false)],
        ] {
            let p = Policy {
                signature_validity_days: 7,
                dnskey_ttl: 86_400,
                ..Policy::default()
            };
            let out = sign(&zone, &keys, &[], &p).expect("signed");
            let sigs = verify_all(&zone, &out);
            assert!(
                sigs.iter()
                    .all(|(_, s)| s.input().sig_expiration.get() == 1_800_000_000 + 7 * 86_400)
            );
            assert!(
                out.iter()
                    .filter(|r| r.r#type == "DNSKEY")
                    .all(|r| r.ttl == 86_400)
            );
            // Wildcard owner: labels exclude the '*'.
            let (_, wild) = sigs
                .iter()
                .find(|(o, _)| o.is_wildcard())
                .expect("wildcard signed");
            assert_eq!(wild.input().num_labels, 3);
        }

        // CSK: one key signs everything, CDS/CDNSKEY published and signed by it.
        let p = Policy {
            csk: true,
            publish_cds: true,
            ..Policy::default()
        };
        let out = sign(&zone, &[key(true)], &[], &p).expect("csk");
        let sigs = verify_all(&zone, &out);
        let ksk_tag = sigs[0].1.input().key_tag;
        assert!(sigs.iter().all(|(_, s)| s.input().key_tag == ksk_tag));
        for t in [RecordType::CDS, RecordType::CDNSKEY] {
            assert!(
                sigs.iter().any(|(_, s)| s.input().type_covered == t),
                "{t} signed"
            );
        }
        let cds = out.iter().find(|r| r.r#type == "CDS").expect("CDS");
        let RData::DNSSEC(DNSSECRData::CDS(cds)) = rdata_from_wire(59, &cds.rdata).expect("cds")
        else {
            unreachable!()
        };
        assert_eq!(cds.key_tag(), ksk_tag);
        assert!(
            sign(&zone, &[key(false)], &[], &p).is_err(),
            "CSK model needs a 257 key"
        );

        // NSEC3 opt-out with iterations: the insecure delegation has no NSEC3 of its own.
        let keys = [key(true), key(false)];
        let p = Policy {
            denial: Denial::Nsec3OptOut,
            nsec3_iterations: 5,
            ..Policy::default()
        };
        let out = sign(&zone, &keys, &[], &p).expect("opt-out");
        verify_all(&zone, &out);
        let cut_hash = base32hex(
            Nsec3HashAlgorithm::SHA1
                .hash(&[], &name("sub.corp.test.").expect("n"), 5)
                .expect("hash")
                .as_ref(),
        );
        assert!(
            !out.iter()
                .any(|r| r.r#type == "NSEC3" && r.name.starts_with(&cut_hash))
        );
        let nsec3 = out.iter().find(|r| r.r#type == "NSEC3").expect("nsec3");
        let RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) =
            rdata_from_wire(50, &nsec3.rdata).expect("nsec3")
        else {
            unreachable!()
        };
        assert!(nsec3.opt_out() && nsec3.iterations() == 5);

        // Offline KSK: its DNSKEY signature is made elsewhere (here: by the same key, beforehand) and imported.
        let online = sign(&zone, &keys, &[], &Policy::default()).expect("online");
        let imported: Vec<Vec<u8>> = online
            .iter()
            .filter(|r| r.r#type == "RRSIG")
            .filter(|r| {
                matches!(rdata_from_wire(46, &r.rdata).expect("sig"),
                    RData::DNSSEC(DNSSECRData::RRSIG(s)) if s.input().type_covered == RecordType::DNSKEY)
            })
            .map(|r| r.rdata.clone())
            .collect();
        let mut offline = keys.clone();
        offline[0].private = Private::Offline;
        assert!(
            sign(&zone, &offline, &[], &Policy::default()).is_err(),
            "no DNSKEY signature"
        );
        let out = sign(&zone, &offline, &imported, &Policy::default()).expect("offline");
        let sigs = verify_all(&zone, &out);
        assert!(
            sigs.iter()
                .any(|(_, s)| s.input().type_covered == RecordType::DNSKEY)
        );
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
            let signed = sign(&records(), &keys, &[], &policy(denial)).expect("signed");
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
