//! Zone transfers (docs/12 §4): AXFR/IXFR as primary with TSIG, NOTIFY out and in, and the
//! secondary engine (SOA refresh/retry/expire timers, AXFR from the masters into LMDB).
//! hickory-proto does the message/TSIG work here: transfers are off the query hot path (ADR-009).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::rdata::tsig::{TSIG, TsigAlgorithm, make_tsig_record};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::rr::{TSigResponseContext, TSigVerifier, TSigner};
use hickory_proto::serialize::binary::{BinDecoder, BinEncodable, BinEncoder, Restrict};
use magic_dns_core::name::reversed_key_from_text;
use magic_dns_core::store::{
    DeltaData, DeltaOutcome, RecordData, SoaData, Store, TransferData, TsigData, ZoneData, ZoneKind,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;

use crate::acl::{Cidr, CidrSet};

/// Uncompressed bytes of records per AXFR message (each TCP message stays well under 64 KiB).
pub(crate) const MESSAGE_BUDGET: usize = 32 * 1024;
const FUDGE: u16 = 300;
/// Whole inbound AXFR, however slowly the master trickles it, when `transfer.timeout_secs` is unset.
const TRANSFER_DEADLINE: Duration = Duration::from_secs(600);
/// Simultaneous transfers each way when `transfer.max_concurrent` is unset.
const MAX_CONCURRENT: usize = 10;
/// Wire bytes of a whole inbound AXFR (a hostile master cannot fill memory before the record cap).
const TRANSFER_MAX_BYTES: usize = 512 << 20;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const SECONDARIES_KEY: &str = "secondaries";

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// RFC 1982: `a` is a newer serial than `b`.
fn newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

/// `transfer.max_concurrent` in force (docs/16 §2.6).
fn max_concurrent() -> usize {
    match crate::runtime::current().transfer.max_concurrent {
        0 => MAX_CONCURRENT,
        n => usize::try_from(n).unwrap_or(usize::MAX),
    }
}

/// `transfer.weekly_full_axfr`: the first refresh on Sunday after 03:00 UTC is a full AXFR.
fn weekly_full_due(full_at: u64, now: u64) -> bool {
    let day = now / 86_400;
    let sunday_0300 = day * 86_400 + 3 * 3600;
    (day + 4) % 7 == 0 && now >= sunday_0300 && full_at < sunday_0300 // 1970-01-01 was a Thursday
}

/// QTYPE of an AXFR (252) or IXFR (251) query, read from the header and question only: an IXFR carries
/// the client's SOA in the authority section, which the hot-path parser rejects.
#[must_use]
pub fn transfer_qtype(buf: &[u8]) -> Option<u16> {
    // QR = 0, opcode QUERY, QDCOUNT = 1.
    if buf.len() < 12 || buf[2] & 0xF8 != 0 || buf[4..6] != [0, 1] {
        return None;
    }
    let mut pos = 12;
    loop {
        let len = usize::from(*buf.get(pos)?);
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len;
        if len == 0 {
            break;
        }
    }
    let qtype = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
    matches!(qtype, 251 | 252).then_some(qtype)
}

pub(crate) fn signer(tsig: &TsigData) -> anyhow::Result<TSigner> {
    let algorithm = match tsig.algorithm.as_str() {
        "hmac-sha512" => TsigAlgorithm::HmacSha512,
        _ => TsigAlgorithm::HmacSha256,
    };
    Ok(TSigner::new(
        tsig.secret.clone(),
        algorithm,
        Name::from_ascii(&tsig.name)?,
        FUDGE,
    )?)
}

/// `IP[:port]` (port 53 by default).
fn endpoint(spec: &str) -> Option<SocketAddr> {
    spec.parse::<SocketAddr>().ok().or_else(|| {
        spec.trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 53))
    })
}

/// A master of a secondary zone: `IP[:port]` (DNS over TCP), or `tls://IP[:853][@hostname]` for
/// `XoT` (RFC 9103; the certificate must match `hostname`, or the IP without one).
#[derive(Debug, Clone)]
struct Master {
    addr: SocketAddr,
    tls: Option<rustls::pki_types::ServerName<'static>>,
}

fn parse_master(spec: &str) -> Option<Master> {
    let Some(rest) = spec.strip_prefix("tls://") else {
        return endpoint(spec).map(|addr| Master { addr, tls: None });
    };
    let (host, name) = rest
        .split_once('@')
        .map_or((rest, None), |(h, n)| (h, Some(n)));
    let addr = host.parse::<SocketAddr>().ok().or_else(|| {
        host.trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 853))
    })?;
    let name = match name {
        Some(n) => rustls::pki_types::ServerName::try_from(n.to_owned()).ok()?,
        None => rustls::pki_types::ServerName::IpAddress(addr.ip().into()),
    };
    Some(Master {
        addr,
        tls: Some(name),
    })
}

/// A transfer connection: plain TCP or TLS.
trait Io: AsyncRead + AsyncWrite + Unpin + std::marker::Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + std::marker::Send> Io for T {}

/// Settings of a secondary (slave) zone, persisted in LMDB so it works without the Control Plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secondary {
    pub zone_id: String,
    pub name: String,
    /// Revision serial of the Control Plane config (reported back so `CheckState` stays in sync).
    pub cp_serial: u64,
    pub masters: Vec<String>,
    pub tsig: Option<(String, String, Vec<u8>)>,
    /// Serial currently served (from the master), if the zone was ever transferred.
    #[serde(default)]
    pub served: Option<u32>,
    /// Unix time of the last successful refresh (for SOA expire).
    #[serde(default)]
    pub refreshed_at: u64,
    /// Split-horizon view index of the zone (docs/14 §1).
    #[serde(default)]
    pub view: u16,
    /// Unix time of the last full AXFR (`transfer.weekly_full_axfr`).
    #[serde(default)]
    pub full_at: u64,
}

#[derive(Debug, Default)]
struct Timer {
    due: Option<Instant>,
}

#[derive(Debug)]
pub struct Transfers {
    store: Arc<Store>,
    secondaries: Mutex<HashMap<String, Secondary>>,
    timers: Mutex<HashMap<String, Timer>>,
    wake: Notify,
    /// Node certificate and internal CA for `XoT` masters (set when TLS is configured).
    tls: std::sync::OnceLock<Arc<crate::tls::Certs>>,
    /// Outbound AXFR/IXFR over TCP in progress (`transfer.max_concurrent`).
    outbound: std::sync::atomic::AtomicUsize,
}

/// Releases an outbound transfer slot.
struct OutboundSlot<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for OutboundSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Transfers {
    /// Loads the secondary settings kept locally.
    #[must_use]
    pub fn load(store: Arc<Store>) -> Arc<Self> {
        let secondaries: HashMap<String, Secondary> = store
            .local_blob(SECONDARIES_KEY)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Vec<Secondary>>(&b).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.zone_id.clone(), s))
            .collect();
        Arc::new(Self {
            store,
            secondaries: Mutex::new(secondaries),
            timers: Mutex::new(HashMap::new()),
            wake: Notify::new(),
            tls: std::sync::OnceLock::new(),
            outbound: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Certificates `XoT` masters are verified with (and the client certificate presented to them).
    pub fn set_tls(&self, certs: Arc<crate::tls::Certs>) {
        let _ = self.tls.set(certs);
    }

    async fn connect(&self, master: &Master) -> anyhow::Result<Box<dyn Io>> {
        let tcp = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(master.addr)).await??;
        let Some(name) = &master.tls else {
            return Ok(Box::new(tcp));
        };
        let certs = self.tls.get().cloned().unwrap_or_default();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(certs.xot_client_config()?));
        let tls = tokio::time::timeout(IO_TIMEOUT, connector.connect(name.clone(), tcp)).await??;
        Ok(Box::new(tls))
    }

    /// [`transfer_in`] over a new connection to `master`.
    async fn transfer(
        &self,
        master: &Master,
        name: &Name,
        tsig: Option<&TsigData>,
        ixfr: Option<(&Record, u32)>,
    ) -> anyhow::Result<Vec<Record>> {
        let mut stream = self.connect(master).await?;
        transfer_in(&mut stream, name, tsig, ixfr).await
    }

    fn persist(&self) {
        let list: Vec<Secondary> = self
            .secondaries
            .lock()
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default();
        if let Ok(json) = serde_json::to_vec(&list) {
            if let Err(e) = self.store.set_local_blob(SECONDARIES_KEY, Some(&json)) {
                tracing::warn!(error = %e, "secondary settings not persisted");
            }
        }
    }

    /// A secondary zone's config arrived from the Control Plane (its records come from the masters).
    pub fn set_secondary(&self, zone: &ZoneData) {
        let entry = Secondary {
            zone_id: zone.zone_id.clone(),
            name: zone.name.to_ascii_lowercase(),
            cp_serial: u64::from(zone.serial),
            masters: zone.forwarders.clone(),
            tsig: zone
                .tsig
                .as_ref()
                .map(|t| (t.name.clone(), t.algorithm.clone(), t.secret.clone())),
            served: None,
            refreshed_at: 0,
            view: zone.view,
            full_at: 0,
        };
        if let Ok(mut map) = self.secondaries.lock() {
            let previous = map.get(&zone.zone_id);
            let changed =
                previous.is_none_or(|p| p.masters != entry.masters || p.tsig != entry.tsig);
            let entry = Secondary {
                served: previous.and_then(|p| p.served),
                refreshed_at: previous.map_or(0, |p| p.refreshed_at),
                full_at: previous.map_or(0, |p| p.full_at),
                ..entry
            };
            map.insert(zone.zone_id.clone(), entry);
            if changed {
                self.schedule(&zone.zone_id, Duration::ZERO);
            }
        }
        self.persist();
    }

    /// Removes a secondary's settings (the zone data is deleted by the caller).
    pub fn remove(&self, zone_id: &str) -> bool {
        let removed = self
            .secondaries
            .lock()
            .is_ok_and(|mut m| m.remove(zone_id).is_some());
        if removed {
            self.persist();
        }
        removed
    }

    /// `(zone_id, Control Plane serial)` of every secondary, for `CheckState`/heartbeat.
    #[must_use]
    pub fn cp_serials(&self) -> Vec<(String, u64)> {
        self.secondaries
            .lock()
            .map(|m| {
                m.values()
                    .map(|s| (s.zone_id.clone(), s.cp_serial))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn schedule(&self, zone_id: &str, after: Duration) {
        if let Ok(mut timers) = self.timers.lock() {
            timers.entry(zone_id.to_owned()).or_default().due = Some(Instant::now() + after);
        }
        self.wake.notify_one();
    }

    // ---------------------------------------------------------------- primary: AXFR/IXFR

    /// What an AXFR/IXFR request gets (shared by TCP and UDP). `inherit`: the client's view falls back
    /// to `default` (never for isolated views, docs/16 A5).
    #[allow(clippy::too_many_lines)] // ACL, TSIG, then up to date / journal chain / full zone
    fn plan(
        &self,
        request: &Message,
        raw: &[u8],
        peer: SocketAddr,
        client_view: u16,
        inherit: bool,
    ) -> anyhow::Result<Plan> {
        let Some(question) = request.queries.first().cloned() else {
            anyhow::bail!("transfer without question");
        };
        let zone = question.name().to_lowercase().to_ascii();
        let apex = reversed_key_from_text(&zone);
        let view = {
            let txn = self.store.read_txn()?;
            if inherit
                && self
                    .store
                    .zone_header_in(&txn, client_view, &apex)
                    .is_none()
            {
                magic_dns_core::store::DEFAULT_VIEW
            } else {
                client_view
            }
        };
        let (allowed, tsig, soa, zone_id, serial) = {
            let txn = self.store.read_txn()?;
            match self.store.zone_header_in(&txn, view, &apex) {
                Some(h)
                    if matches!(
                        ZoneKind::from_u8(h.kind),
                        ZoneKind::Native | ZoneKind::Slave | ZoneKind::Catalog
                    ) =>
                {
                    let allowed = h
                        .xfr_allow
                        .iter()
                        .filter_map(|c| Cidr::parse(c.as_str()).ok())
                        .collect::<CidrSet>()
                        .contains(peer.ip());
                    let tsig = h.tsig.as_ref().map(|t| TsigData {
                        name: t.name.to_string(),
                        algorithm: t.algorithm.to_string(),
                        secret: t.secret.to_vec(),
                    });
                    (
                        allowed,
                        tsig,
                        h.soa.to_vec(),
                        h.zone_id.to_string(),
                        h.serial.to_native(),
                    )
                }
                _ => (false, None, Vec::new(), String::new(), 0),
            }
        };
        let ixfr = question.query_type() == RecordType::IXFR;
        let kind = if ixfr { "ixfr" } else { "axfr" };
        if !allowed {
            tracing::info!(%peer, %zone, "zone transfer refused (not in transfer allow-list)");
            crate::logs::xfr_event(&zone, kind, &peer.to_string(), 0, serial, 0, "refused");
            return Ok(Plan::Refuse(question, ResponseCode::Refused));
        }
        if tsig.is_none()
            && crate::runtime::current()
                .hardening
                .require_tsig_for_transfer
        {
            tracing::info!(%peer, %zone, "zone transfer refused (zone has no TSIG key, TSIG required)");
            crate::logs::xfr_event(&zone, kind, &peer.to_string(), 0, serial, 0, "refused");
            return Ok(Plan::Refuse(question, ResponseCode::Refused));
        }
        // TSIG: required when the zone has a key; the request MAC chains the response MACs.
        let mut chain: Option<(TSigner, Vec<u8>)> = None;
        if let Some(key) = &tsig {
            let signer = signer(key)?;
            match signer.verify_message_byte(raw, None, true) {
                Ok((mac, _, range)) if range.contains(&now_secs()) => chain = Some((signer, mac)),
                _ => {
                    tracing::warn!(%peer, %zone, "zone transfer refused (TSIG missing or invalid)");
                    crate::logs::xfr_event(&zone, kind, &peer.to_string(), 0, serial, 0, "refused");
                    return Ok(Plan::Refuse(question, ResponseCode::NotAuth));
                }
            }
        }
        let name = question.name().clone();
        let soa_record = record(&name, 6, soa_ttl(&soa), &soa)?;
        // IXFR (RFC 1995 §4): the client's serial is the SOA in the authority section.
        let client_serial = request.authorities.iter().find_map(|r| match &r.data {
            RData::SOA(s) => Some(s.serial),
            _ => None,
        });
        let incremental = ixfr && crate::runtime::current().transfer.ixfr;
        let mut from = 0;
        let records = match client_serial.filter(|_| incremental) {
            // Already current (RFC 1982 serial arithmetic): one SOA.
            Some(have) if !newer(serial, have) => {
                from = have;
                vec![soa_record]
            }
            Some(have) => {
                from = have;
                match self.store.journal_chain(&zone_id, view, have, serial)? {
                    Some(chain) => incremental_records(&soa_record, &chain)?,
                    None => self.full_zone(&name, &zone, view, soa_record)?,
                }
            }
            None => self.full_zone(&name, &zone, view, soa_record)?,
        };
        let incremental = records.len() == 1
            || records
                .get(1)
                .is_some_and(|r| r.record_type() == RecordType::SOA);
        Ok(Plan::Send(Box::new(Send {
            question,
            records,
            chain,
            zone,
            kind: if ixfr && incremental { "ixfr" } else { "axfr" },
            from,
            to: serial,
        })))
    }

    /// AXFR form: SOA, every record, SOA.
    fn full_zone(
        &self,
        name: &Name,
        zone: &str,
        view: u16,
        soa_record: Record,
    ) -> anyhow::Result<Vec<Record>> {
        let sets = self.store.zone_rrsets_in(view, zone)?.unwrap_or_default();
        let mut records = vec![soa_record.clone()];
        for (owner, rtype, set) in sets {
            // SOA framed separately; ALIAS is a private type, never transferred.
            if rtype == 6 || rtype == magic_dns_core::encode::rtype::ALIAS {
                continue;
            }
            let owner = if owner == zone {
                name.clone()
            } else {
                Name::from_ascii(&owner)?
            };
            for rdata in &set.rdatas {
                records.push(record(&owner, rtype, set.ttl, rdata)?);
            }
        }
        records.push(soa_record);
        Ok(records)
    }

    /// Answers an AXFR/IXFR over TCP (or `XoT`): incremental from the journal when possible
    /// (docs/16 A2), else the full zone (RFC 1995 §4 allows it).
    ///
    /// # Errors
    /// Socket errors (the connection is then closed).
    pub async fn serve_axfr<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        query: &[u8],
        peer: SocketAddr,
        client_view: u16,
        inherit: bool,
    ) -> anyhow::Result<()> {
        let started = Instant::now();
        let request = Message::from_vec(query)?;
        if let Some(done) = crate::rpz::serve(stream, &request, query, peer).await {
            return done;
        }
        let send = match self.plan(&request, query, peer, client_view, inherit)? {
            Plan::Refuse(question, code) => {
                return write_framed(stream, &refusal(&request, question, code)?).await;
            }
            Plan::Send(send) => send,
        };
        // `transfer.max_concurrent` outbound: the extra secondary is refused and retries later.
        let _slot = OutboundSlot(&self.outbound);
        if self
            .outbound
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            >= max_concurrent()
        {
            tracing::warn!(%peer, zone = %send.zone, "too many simultaneous transfers: refused");
            return write_framed(
                stream,
                &refusal(&request, send.question, ResponseCode::Refused)?,
            )
            .await;
        }
        let Send {
            question,
            records,
            mut chain,
            zone,
            kind,
            from,
            to,
        } = *send;
        let count = records.len();
        // Messages cut by size (uncompressed length is an upper bound), not by count: large RRs
        // (TXT/DKIM, RSA RRSIGs) must never push a message past 64 KiB.
        let mut ranges = Vec::new();
        let (mut start, mut size) = (0, 0);
        for (i, r) in records.iter().enumerate() {
            let len = r.to_bytes()?.len();
            if i > start && size + len > MESSAGE_BUDGET {
                ranges.push(start..i);
                (start, size) = (i, 0);
            }
            size += len;
        }
        ranges.push(start..records.len());
        for (i, range) in ranges.into_iter().enumerate() {
            let mut m = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            m.metadata.authoritative = true;
            if i == 0 {
                m.add_query(question.clone());
            }
            m.add_answers(records[range].iter().cloned());
            let mut bytes = m.to_vec()?;
            sign_response(&mut bytes, &mut chain, i == 0, request.metadata.id)?;
            write_framed(stream, &bytes).await?;
        }
        tracing::info!(%peer, %zone, kind, records = count, signed = chain.is_some(), "zone transferred");
        crate::logs::xfr_event(
            &zone,
            kind,
            &peer.to_string(),
            from,
            to,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            if count == 1 { "noop" } else { "ok" },
        );
        Ok(())
    }

    /// IXFR over UDP (RFC 1995 §2): the incremental answer when it fits the client's payload, else
    /// only the SOA (the client retries over TCP). Returns the response length written in `buf`.
    pub fn ixfr_udp(
        &self,
        buf: &mut [u8],
        len: usize,
        peer: SocketAddr,
        client_view: u16,
        inherit: bool,
    ) -> Option<usize> {
        let raw = buf.get(..len)?;
        let request = Message::from_vec(raw).ok()?;
        let limit = request
            .edns
            .as_ref()
            .map_or(512, |e| usize::from(e.max_payload().max(512)))
            .min(buf.len());
        let bytes = match self.plan(&request, raw, peer, client_view, inherit).ok()? {
            Plan::Refuse(question, code) => refusal(&request, question, code).ok()?,
            Plan::Send(send) => {
                let Send {
                    question,
                    records,
                    mut chain,
                    ..
                } = *send;
                let encode = |answers: &[Record], chain: &mut Option<(TSigner, Vec<u8>)>| {
                    let mut m =
                        Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                    m.metadata.authoritative = true;
                    m.add_query(question.clone());
                    m.add_answers(answers.iter().cloned());
                    let mut bytes = m.to_vec().ok()?;
                    sign_response(&mut bytes, chain, true, request.metadata.id).ok()?;
                    Some(bytes)
                };
                let incremental = records.len() == 1
                    || records
                        .get(1)
                        .is_some_and(|r| r.record_type() == RecordType::SOA);
                let mut first = chain.clone();
                match encode(&records, &mut first).filter(|b| incremental && b.len() <= limit) {
                    Some(bytes) => bytes,
                    None => encode(&records[..1], &mut chain)?,
                }
            }
        };
        let out = buf.get_mut(..bytes.len())?;
        out.copy_from_slice(&bytes);
        Some(bytes.len())
    }
    // ---------------------------------------------------------------- primary: NOTIFY out

    /// Sends NOTIFY for `zone` to its `also_notify` targets plus the `transfer.also_notify` default
    /// (fire and forget, 3 tries each), unless `transfer.notify` is off (C31). Each target's outcome
    /// is a `notify` transfer event (B12).
    pub fn notify_targets(self: &Arc<Self>, zone: &str, view: u16) {
        let rt = crate::runtime::current();
        if rt.transfer.notify == Some(false) {
            return;
        }
        let apex = reversed_key_from_text(zone);
        let Ok(txn) = self.store.read_txn() else {
            return;
        };
        let Some(header) = self.store.zone_header_in(&txn, view, &apex) else {
            return;
        };
        let mut targets: Vec<SocketAddr> = header
            .also_notify
            .iter()
            .filter_map(|t| endpoint(t.as_str()))
            .chain(
                rt.transfer
                    .also_notify
                    .iter()
                    .map(String::as_str)
                    .filter_map(endpoint),
            )
            .collect();
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            return;
        }
        let serial = header.serial.to_native();
        let tsig = header.tsig.as_ref().map(|t| TsigData {
            name: t.name.to_string(),
            algorithm: t.algorithm.to_string(),
            secret: t.secret.to_vec(),
        });
        drop(txn);
        let zone = zone.to_owned();
        tokio::spawn(async move {
            for target in targets {
                let started = Instant::now();
                let mut status = "failed";
                for attempt in 0..3 {
                    match send_notify(&zone, target, tsig.as_ref()).await {
                        Ok(()) => {
                            status = "ok";
                            break;
                        }
                        Err(e) if attempt == 2 => {
                            tracing::warn!(%zone, %target, error = %e, "NOTIFY not acknowledged");
                        }
                        Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                    }
                }
                let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                crate::logs::xfr_event(&zone, "notify", &target.to_string(), 0, serial, ms, status);
            }
        });
    }

    // ---------------------------------------------------------------- secondary: NOTIFY in

    /// Handles an incoming NOTIFY (UDP/TCP); returns the response length written in `buf`. The zone is
    /// the client view's secondary, or `default`'s when the view inherits (never for isolated views).
    pub fn on_notify(
        &self,
        buf: &mut [u8],
        len: usize,
        peer: SocketAddr,
        view: u16,
        inherit: bool,
    ) -> Option<usize> {
        let request = Message::from_vec(&buf[..len]).ok()?;
        let question = request.queries.first()?.clone();
        let zone = question.name().to_lowercase().to_ascii();
        let found = {
            let map = self.secondaries.lock().ok()?;
            let find = |v: u16| {
                map.values()
                    .find(|s| s.name == zone && s.view == v)
                    .cloned()
            };
            find(view).or_else(|| {
                (inherit && view != magic_dns_core::store::DEFAULT_VIEW)
                    .then(|| find(magic_dns_core::store::DEFAULT_VIEW))
                    .flatten()
            })
        };
        let code = match found {
            Some(s)
                if s.masters
                    .iter()
                    .filter_map(|m| parse_master(m))
                    .any(|m| m.addr.ip() == peer.ip()) =>
            {
                let tsig_ok = s.tsig.as_ref().is_none_or(|(name, alg, secret)| {
                    let key = TsigData {
                        name: name.clone(),
                        algorithm: alg.clone(),
                        secret: secret.clone(),
                    };
                    signer(&key)
                        .ok()
                        .and_then(|sg| sg.verify_message_byte(&buf[..len], None, true).ok())
                        .is_some_and(|(_, _, range)| range.contains(&now_secs()))
                });
                let status = if tsig_ok { "ok" } else { "refused" };
                crate::logs::xfr_event(
                    &zone,
                    "notify",
                    &peer.to_string(),
                    s.served.unwrap_or(0),
                    0,
                    0,
                    status,
                );
                if tsig_ok {
                    tracing::info!(%zone, %peer, "NOTIFY received: refreshing");
                    self.schedule(&s.zone_id, Duration::ZERO);
                    ResponseCode::NoError
                } else {
                    ResponseCode::NotAuth
                }
            }
            _ => ResponseCode::Refused,
        };
        let mut m = Message::new(request.metadata.id, MessageType::Response, OpCode::Notify);
        m.metadata.authoritative = code == ResponseCode::NoError;
        m.metadata.response_code = code;
        m.add_query(question);
        let bytes = m.to_vec().ok()?;
        let out = buf.get_mut(..bytes.len())?;
        out.copy_from_slice(&bytes);
        Some(bytes.len())
    }

    // ---------------------------------------------------------------- secondary: engine

    /// Refreshes due secondaries forever (SOA timers; NOTIFY and config changes wake it up), at most
    /// `transfer.max_concurrent` at a time and never the same zone twice at once.
    pub async fn run(self: Arc<Self>) {
        // Every known secondary is checked once at start (served data may be stale after downtime).
        let ids: Vec<String> = self
            .secondaries
            .lock()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        for id in ids {
            self.schedule(&id, Duration::ZERO);
        }
        let mut running = tokio::task::JoinSet::new();
        let mut busy = std::collections::HashSet::new();
        loop {
            while let Some(done) = running.try_join_next() {
                if let Ok(id) = done {
                    busy.remove(&id);
                }
            }
            let due: Vec<String> = self
                .timers
                .lock()
                .map(|t| {
                    t.iter()
                        .filter(|(id, t)| {
                            !busy.contains(*id) && t.due.is_some_and(|d| d <= Instant::now())
                        })
                        .map(|(id, _)| id.clone())
                        .collect()
                })
                .unwrap_or_default();
            for id in due {
                if running.len() >= max_concurrent() {
                    break; // the rest stays due for the next round
                }
                let Some(sec) = self
                    .secondaries
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&id).cloned())
                else {
                    if let Ok(mut t) = self.timers.lock() {
                        t.remove(&id);
                    }
                    continue;
                };
                busy.insert(id.clone());
                let this = Arc::clone(&self);
                running.spawn(async move {
                    let next = this.refresh(&sec).await;
                    this.schedule(&id, next);
                    id
                });
            }
            tokio::select! {
                () = self.wake.notified() => {}
                Some(done) = running.join_next(), if !running.is_empty() => {
                    if let Ok(id) = done {
                        busy.remove(&id);
                    }
                }
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }

    /// One refresh cycle; returns when to check again (SOA refresh, retry, or 5 min without data).
    async fn refresh(&self, sec: &Secondary) -> Duration {
        let tsig = sec.tsig.as_ref().map(|(name, algorithm, secret)| TsigData {
            name: name.clone(),
            algorithm: algorithm.clone(),
            secret: secret.clone(),
        });
        let masters: Vec<Master> = sec.masters.iter().filter_map(|m| parse_master(m)).collect();
        let mut last_err = String::from("no usable master");
        for master in &masters {
            match self.pull(sec, master, tsig.as_ref()).await {
                Ok(timers) => return timers,
                Err(e) => last_err = e.to_string(),
            }
        }
        tracing::warn!(zone = %sec.name, error = %last_err, "secondary refresh failed");
        // Expired (SOA expire without a successful refresh): stop serving stale data.
        let expire = self
            .served_soa(&sec.name, sec.view)
            .map_or(0, |s| u64::from(s.expire));
        if sec.served.is_some()
            && expire > 0
            && now_secs().saturating_sub(sec.refreshed_at) > expire
        {
            tracing::error!(zone = %sec.name, "secondary zone expired: withdrawn until a master answers");
            let _ = self.store.delete_zone(&sec.zone_id);
            if let Ok(mut m) = self.secondaries.lock() {
                if let Some(s) = m.get_mut(&sec.zone_id) {
                    s.served = None;
                }
            }
            self.persist();
        }
        Duration::from_secs(
            self.served_soa(&sec.name, sec.view)
                .map_or(300, |s| u64::from(s.retry.clamp(30, 3600))),
        )
    }

    fn served_soa(&self, zone: &str, view: u16) -> Option<SoaFields> {
        soa_fields(&self.served_soa_rdata(zone, view)?)
    }

    fn served_soa_rdata(&self, zone: &str, view: u16) -> Option<Vec<u8>> {
        let txn = self.store.read_txn().ok()?;
        let header = self
            .store
            .zone_header_in(&txn, view, &reversed_key_from_text(zone))?;
        Some(header.soa.to_vec())
    }

    async fn pull(
        &self,
        sec: &Secondary,
        master: &Master,
        tsig: Option<&TsigData>,
    ) -> anyhow::Result<Duration> {
        let name = Name::from_ascii(&sec.name)?;
        // 1. SOA serial on the master: transfer only when newer (RFC 1982 serial arithmetic).
        // The SOA probe goes unsigned (common practice); the transfer itself carries TSIG.
        let probe = query(&name, RecordType::SOA, None)?;
        let soa_reply = if master.tls.is_some() {
            let mut stream = self.connect(master).await?;
            write_framed(&mut stream, &probe).await?;
            let reply = tokio::time::timeout(IO_TIMEOUT, read_framed(&mut stream)).await??;
            checked_reply(&probe, &reply)?
        } else {
            exchange_udp(master.addr, &probe).await?
        };
        let master_serial = soa_reply
            .answers
            .iter()
            .find_map(|r| match &r.data {
                RData::SOA(s) => Some(s.serial),
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("master {} has no SOA for {}", master.addr, sec.name))?;
        let mut full = false;
        let t = crate::runtime::current().transfer.clone();
        // Once a week a full AXFR even when the serial did not move (docs/16 A2).
        let weekly =
            t.weekly_full_axfr && sec.served.is_some() && weekly_full_due(sec.full_at, now_secs());
        if weekly || sec.served.is_none_or(|have| newer(master_serial, have)) {
            let started = Instant::now();
            let from = sec.served.unwrap_or(0);
            let mut kind = None;
            if let Some(have) = sec.served.filter(|_| t.ixfr && !weekly) {
                match self
                    .ixfr_in(sec, master, &name, tsig, have, master_serial)
                    .await
                {
                    Ok(k) => kind = Some(k),
                    // Protocol error, RCODE, mismatch or serial drift: full AXFR right away (docs/16 A2).
                    Err(e) => {
                        tracing::warn!(zone = %sec.name, master = %master.addr, error = %e, "IXFR failed: AXFR now");
                        crate::logs::xfr_event(
                            &sec.name,
                            "ixfr",
                            &master.addr.to_string(),
                            have,
                            master_serial,
                            0,
                            "failed",
                        );
                    }
                }
            }
            let kind = match kind {
                Some(k) => k,
                None => match self.transfer(master, &name, tsig, None).await {
                    Ok(records) => {
                        self.store_full(sec, &records).await?;
                        "axfr"
                    }
                    Err(e) => {
                        crate::logs::xfr_event(
                            &sec.name,
                            "axfr",
                            &master.addr.to_string(),
                            from,
                            master_serial,
                            0,
                            "failed",
                        );
                        return Err(e);
                    }
                },
            };
            full = kind == "axfr";
            let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            crate::logs::xfr_event(
                &sec.name,
                kind,
                &master.addr.to_string(),
                from,
                master_serial,
                ms,
                "ok",
            );
            tracing::info!(zone = %sec.name, serial = master_serial, master = %master.addr, kind, "secondary zone transferred");
        }
        if let Ok(mut m) = self.secondaries.lock() {
            if let Some(s) = m.get_mut(&sec.zone_id) {
                s.served = Some(master_serial);
                s.refreshed_at = now_secs();
                if full {
                    s.full_at = now_secs();
                }
            }
        }
        self.persist();
        let refresh = self
            .served_soa(&sec.name, sec.view)
            .map_or(3600, |s| s.refresh.clamp(60, 86_400))
            // `transfer.soa_check_secs`: besides NOTIFY, the master's serial is checked this often.
            .min(match t.soa_check_secs {
                0 => u32::MAX,
                n => n,
            });
        Ok(Duration::from_secs(u64::from(refresh)))
    }

    /// IXFR from the served serial `have` (docs/16 A2): incremental answers are applied atomically, an
    /// AXFR-form answer replaces the zone. Returns the form received; any error means "do an AXFR".
    async fn ixfr_in(
        &self,
        sec: &Secondary,
        master: &Master,
        name: &Name,
        tsig: Option<&TsigData>,
        have: u32,
        announced: u32,
    ) -> anyhow::Result<&'static str> {
        let rdata = self
            .served_soa_rdata(&sec.name, sec.view)
            .ok_or_else(|| anyhow::anyhow!("no served SOA"))?;
        let mine = record(name, 6, soa_ttl(&rdata), &rdata)?;
        let records = self
            .transfer(master, name, tsig, Some((&mine, have)))
            .await?;
        let serial = records.first().and_then(soa_of).map(|s| s.serial);
        anyhow::ensure!(
            serial == Some(announced),
            "IXFR ends at {serial:?}, SOA said {announced}"
        );
        anyhow::ensure!(
            records.len() > 1,
            "master says up to date at a newer serial"
        );
        if records[1].record_type() != RecordType::SOA {
            self.store_full(sec, &records).await?;
            return Ok("axfr");
        }
        let sequences = sequences(sec, &records)?;
        anyhow::ensure!(
            sequences.first().map(|d| d.from_serial) == Some(have),
            "IXFR does not start at {have}"
        );
        let store = Arc::clone(&self.store);
        let outcome = tokio::task::spawn_blocking(move || store.apply_ixfr(&sequences)).await??;
        anyhow::ensure!(
            outcome == DeltaOutcome::Applied,
            "IXFR does not apply: {outcome:?}"
        );
        Ok("ixfr")
    }

    async fn store_full(&self, sec: &Secondary, records: &[Record]) -> anyhow::Result<()> {
        let zone = to_zone(sec, records)?;
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.replace_zone(&zone)).await??;
        Ok(())
    }
}

/// Outcome of an AXFR/IXFR request.
enum Plan {
    Refuse(Query, ResponseCode),
    Send(Box<Send>),
}

/// Records to send (already in transfer order) and how to sign them.
struct Send {
    question: Query,
    records: Vec<Record>,
    /// TSIG signer and the MAC chained into the next response message.
    chain: Option<(TSigner, Vec<u8>)>,
    zone: String,
    kind: &'static str,
    from: u32,
    to: u32,
}

pub(crate) fn refusal(
    request: &Message,
    question: Query,
    code: ResponseCode,
) -> anyhow::Result<Vec<u8>> {
    let mut m = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    m.metadata.response_code = code;
    m.add_query(question);
    Ok(m.to_vec()?)
}

/// TSIG-signs one response message of a transfer (RFC 8945 §5.3.1), chaining the MAC.
pub(crate) fn sign_response(
    bytes: &mut Vec<u8>,
    chain: &mut Option<(TSigner, Vec<u8>)>,
    first: bool,
    id: u16,
) -> anyhow::Result<()> {
    let Some((signer, previous)) = chain else {
        return Ok(());
    };
    let tsig = if first {
        TSigResponseContext::new(id, now_secs(), signer.clone(), previous.clone(), None)
            .sign(bytes)?
    } else {
        Box::new(sign_subsequent(signer, previous, bytes, id)?)
    };
    previous.clone_from(&tsig.data.mac);
    append_record(bytes, &tsig)
}

/// Reversed key (`com\0example\0www\0`) → name.
fn name_from_key(key: &[u8]) -> anyhow::Result<Name> {
    let labels: Vec<&[u8]> = key
        .split(|b| *b == 0)
        .filter(|l| !l.is_empty())
        .rev()
        .collect();
    let mut name = Name::from_labels(labels)?;
    name.set_fqdn(true);
    Ok(name)
}

/// RFC 1995 §4 incremental form: new SOA, then per revision old SOA + deletions + new SOA + additions,
/// then the new SOA again.
fn incremental_records(
    soa: &Record,
    chain: &[magic_dns_core::journal::Entry],
) -> anyhow::Result<Vec<Record>> {
    let mut out = vec![soa.clone()];
    for entry in chain {
        let (ttl, rdata) = &entry.from_soa;
        out.push(record(&soa.name, 6, *ttl, rdata)?);
        for r in &entry.removed {
            out.push(record(&name_from_key(&r.owner)?, r.rtype, r.ttl, &r.rdata)?);
        }
        let (ttl, rdata) = &entry.to_soa;
        out.push(record(&soa.name, 6, *ttl, rdata)?);
        for r in &entry.added {
            out.push(record(&name_from_key(&r.owner)?, r.rtype, r.ttl, &r.rdata)?);
        }
    }
    out.push(soa.clone());
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
struct SoaFields {
    refresh: u32,
    retry: u32,
    expire: u32,
}

/// The four timers at the end of a SOA RDATA (after MNAME, RNAME, SERIAL).
fn soa_fields(rdata: &[u8]) -> Option<SoaFields> {
    let n = rdata.len();
    let read = |at: usize| Some(u32::from_be_bytes(rdata.get(at..at + 4)?.try_into().ok()?));
    Some(SoaFields {
        refresh: read(n.checked_sub(16)?)?,
        retry: read(n - 12)?,
        expire: read(n - 8)?,
    })
}

fn soa_ttl(rdata: &[u8]) -> u32 {
    rdata
        .len()
        .checked_sub(4)
        .and_then(|at| rdata.get(at..).and_then(|b| b.try_into().ok()))
        .map_or(3600, u32::from_be_bytes)
}

fn record(owner: &Name, rtype: u16, ttl: u32, rdata: &[u8]) -> anyhow::Result<Record> {
    let len = u16::try_from(rdata.len())?;
    let data = RData::read(
        &mut BinDecoder::new(rdata),
        RecordType::from(rtype),
        Restrict::new(len),
    )?;
    Ok(Record::from_rdata(owner.clone(), ttl, data))
}

/// TSIG of the 2nd and later messages of a transfer (RFC 8945 §5.3.1): previous MAC, the
/// message, then only the timers (not the full TSIG variables of the first message).
fn sign_subsequent(
    signer: &TSigner,
    previous: &[u8],
    message: &[u8],
    id: u16,
) -> anyhow::Result<Record<TSIG>> {
    let time = now_secs();
    let mut tbs = Vec::with_capacity(previous.len() + message.len() + 10);
    tbs.extend_from_slice(&u16::try_from(previous.len())?.to_be_bytes());
    tbs.extend_from_slice(previous);
    tbs.extend_from_slice(message);
    tbs.extend_from_slice(&time.to_be_bytes()[2..]); // 48-bit time signed
    tbs.extend_from_slice(&FUDGE.to_be_bytes());
    let mac = signer.sign(&tbs).map_err(|e| anyhow::anyhow!("{e}"))?;
    let tsig = TSIG::new(
        signer.algorithm().clone(),
        time,
        FUDGE,
        mac,
        id,
        None,
        Vec::new(),
    );
    Ok(make_tsig_record(signer.signer_name().clone(), tsig))
}
/// Appends a TSIG record to an encoded message and bumps ARCOUNT.
pub(crate) fn append_record(bytes: &mut Vec<u8>, tsig: &Record<TSIG>) -> anyhow::Result<()> {
    let mut extra = Vec::new();
    tsig.emit(&mut BinEncoder::new(&mut extra))?;
    bytes.extend_from_slice(&extra);
    let ar = u16::from_be_bytes([bytes[10], bytes[11]]).saturating_add(1);
    bytes[10..12].copy_from_slice(&ar.to_be_bytes());
    Ok(())
}

fn query(name: &Name, rtype: RecordType, tsig: Option<&TsigData>) -> anyhow::Result<Vec<u8>> {
    Ok(signed_query(name, rtype, None, tsig)?.0)
}

/// A query (with `authority`: the client's SOA of an IXFR), TSIG-signed when a key is given, with the
/// verifier for the (chained) responses.
fn signed_query(
    name: &Name,
    rtype: RecordType,
    authority: Option<&Record>,
    tsig: Option<&TsigData>,
) -> anyhow::Result<(Vec<u8>, Option<TSigVerifier>)> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut m = Message::new(u16::from_be_bytes(id), MessageType::Query, OpCode::Query);
    m.add_query(Query::query(name.clone(), rtype));
    m.authorities.extend(authority.cloned());
    let mut bytes = m.to_vec()?;
    let mut verifier = None;
    if let Some(key) = tsig {
        let (record, v) = signer(key)?.sign_message(&m, now_secs())?;
        append_record(&mut bytes, &record)?;
        verifier = v;
    }
    Ok((bytes, verifier))
}

async fn exchange_udp(target: SocketAddr, query: &[u8]) -> anyhow::Result<Message> {
    let bind: SocketAddr = if target.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(IO_TIMEOUT, socket.recv(&mut buf)).await??;
    checked_reply(query, &buf[..n])
}

/// The NOERROR reply to `query` in `bytes`.
fn checked_reply(query: &[u8], bytes: &[u8]) -> anyhow::Result<Message> {
    let reply = Message::from_vec(bytes)?;
    anyhow::ensure!(
        reply.metadata.id == u16::from_be_bytes([query[0], query[1]]),
        "reply id mismatch"
    );
    anyhow::ensure!(
        reply.metadata.response_code == ResponseCode::NoError,
        "master answered {}",
        reply.metadata.response_code
    );
    Ok(reply)
}

/// AXFR, or IXFR from `ixfr = (client SOA, its serial)`, over TCP until the closing SOA (both SOAs
/// kept); TSIG-verified across messages when a key is set. The transfer is complete at an even SOA
/// carrying the first SOA's serial: the 2nd SOA of the AXFR form, the closing one of the incremental
/// form (RFC 1995 §4); a lone SOA not newer than the client's means "up to date".
async fn transfer_in<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    name: &Name,
    tsig: Option<&TsigData>,
    ixfr: Option<(&Record, u32)>,
) -> anyhow::Result<Vec<Record>> {
    let rtype = if ixfr.is_some() {
        RecordType::IXFR
    } else {
        RecordType::AXFR
    };
    let (request, mut verifier) = signed_query(name, rtype, ixfr.map(|(soa, _)| soa), tsig)?;
    write_framed(stream, &request).await?;
    let mut records: Vec<Record> = Vec::new();
    let (mut soas, mut bytes, mut first) = (0usize, 0usize, None);
    let deadline = Instant::now()
        + match crate::runtime::current().transfer.timeout_secs {
            0 => TRANSFER_DEADLINE,
            n => Duration::from_secs(u64::from(n)),
        };
    loop {
        anyhow::ensure!(Instant::now() < deadline, "transfer took too long");
        // The deadline also bounds each read: a master that trickles bytes cannot outlast it.
        let message = tokio::time::timeout_at(deadline.into(), read_framed(stream))
            .await
            .map_err(|_| anyhow::anyhow!("transfer took too long"))??;
        bytes += message.len() + 2;
        anyhow::ensure!(bytes <= TRANSFER_MAX_BYTES, "transfer too large");
        if let Some(v) = &mut verifier {
            v.verify(&message)
                .map_err(|e| anyhow::anyhow!("TSIG on transfer: {e}"))?;
        }
        let m = Message::from_vec(&message)?;
        anyhow::ensure!(
            m.metadata.response_code == ResponseCode::NoError,
            "master answered {}",
            m.metadata.response_code
        );
        for r in m.answers {
            let serial = soa_of(&r).map(|s| s.serial);
            records.push(r);
            if let Some(serial) = serial {
                soas += 1;
                let first = *first.get_or_insert(serial);
                if soas % 2 == 0 && serial == first {
                    return Ok(records);
                }
            }
        }
        if let (Some((_, have)), [only]) = (ixfr, records.as_slice()) {
            if soa_of(only).is_some_and(|s| !newer(s.serial, have)) {
                return Ok(records);
            }
        }
        anyhow::ensure!(!records.is_empty(), "empty transfer message");
        anyhow::ensure!(records.len() < 5_000_000, "transfer too large");
    }
}

fn soa_of(r: &Record) -> Option<SOA> {
    match &r.data {
        RData::SOA(s) => Some(s.clone()),
        _ => None,
    }
}

fn soa_data(soa: &SOA) -> SoaData {
    let rname = soa.rname.to_ascii();
    SoaData {
        primary_ns: soa.mname.to_ascii(),
        admin_email: rname.trim_end_matches('.').replacen('.', "@", 1),
        refresh: u32::try_from(soa.refresh).unwrap_or(3600),
        retry: u32::try_from(soa.retry).unwrap_or(600),
        expire: u32::try_from(soa.expire).unwrap_or(604_800),
        minimum: soa.minimum,
    }
}

/// Records of the zone in store form; names outside the zone are never stored, whatever the master sends.
fn zone_records<'a>(
    sec: &Secondary,
    records: impl IntoIterator<Item = &'a Record>,
) -> anyhow::Result<Vec<RecordData>> {
    let suffix = format!(".{}", sec.name);
    let mut out = Vec::new();
    for r in records {
        let owner = r.name.to_ascii().to_ascii_lowercase();
        if r.record_type() == RecordType::SOA || (owner != sec.name && !owner.ends_with(&suffix)) {
            continue;
        }
        out.push(RecordData {
            name: r.name.to_ascii(),
            rtype: r.record_type().to_string(),
            content: magic_dns_core::encode::generic_text(&r.data.to_bytes()?),
            ttl: r.ttl,
            priority: None,
        });
    }
    Ok(out)
}

fn secondary_tsig(sec: &Secondary) -> Option<TsigData> {
    sec.tsig.as_ref().map(|(name, algorithm, secret)| TsigData {
        name: name.clone(),
        algorithm: algorithm.clone(),
        secret: secret.clone(),
    })
}

/// The sequences of an incremental IXFR answer (`records` = new SOA, sequences, new SOA) as deltas.
fn sequences(sec: &Secondary, records: &[Record]) -> anyhow::Result<Vec<DeltaData>> {
    let body = records.get(1..records.len() - 1).unwrap_or_default();
    let mut out: Vec<DeltaData> = Vec::new();
    let mut i = 0;
    let run = |i: &mut usize| {
        let start = *i;
        while body
            .get(*i)
            .is_some_and(|r| r.record_type() != RecordType::SOA)
        {
            *i += 1;
        }
        &body[start..*i]
    };
    while i < body.len() {
        let from =
            soa_of(&body[i]).ok_or_else(|| anyhow::anyhow!("IXFR sequence without its SOA"))?;
        i += 1;
        let removed = run(&mut i);
        let to = body
            .get(i)
            .and_then(soa_of)
            .ok_or_else(|| anyhow::anyhow!("IXFR sequence without its new SOA"))?;
        i += 1;
        let added = run(&mut i);
        anyhow::ensure!(
            out.last().is_none_or(|d| d.to_serial == from.serial),
            "IXFR sequences do not chain"
        );
        out.push(DeltaData {
            zone_id: sec.zone_id.clone(),
            from_serial: from.serial,
            to_serial: to.serial,
            soa: soa_data(&to),
            added: zone_records(sec, added)?,
            removed: zone_records(sec, removed)?,
            kind: ZoneKind::Slave,
            forwarders: sec.masters.clone(),
            transfer: TransferData::default(),
            tsig: secondary_tsig(sec),
        });
    }
    Ok(out)
}

fn to_zone(sec: &Secondary, records: &[Record]) -> anyhow::Result<ZoneData> {
    let soa = records
        .iter()
        .find_map(soa_of)
        .ok_or_else(|| anyhow::anyhow!("transfer without SOA"))?;
    Ok(ZoneData {
        zone_id: sec.zone_id.clone(),
        name: sec.name.clone(),
        serial: soa.serial,
        soa: soa_data(&soa),
        records: zone_records(sec, records)?,
        kind: ZoneKind::Slave,
        forwarders: sec.masters.clone(),
        tsig: secondary_tsig(sec),
        view: sec.view,
        ..ZoneData::default()
    })
}

pub(crate) async fn send_notify(
    zone: &str,
    target: SocketAddr,
    tsig: Option<&TsigData>,
) -> anyhow::Result<()> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut m = Message::new(u16::from_be_bytes(id), MessageType::Query, OpCode::Notify);
    m.metadata.authoritative = true;
    m.add_query(Query::query(Name::from_ascii(zone)?, RecordType::SOA));
    let mut bytes = m.to_vec()?;
    if let Some(key) = tsig {
        let (record, _) = signer(key)?.sign_message(&m, now_secs())?;
        append_record(&mut bytes, &record)?;
    }
    let bind: SocketAddr = if target.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    socket.send(&bytes).await?;
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf)).await??;
    anyhow::ensure!(n >= 4 && buf[..2] == bytes[..2], "unrelated NOTIFY reply");
    Ok(())
}

pub(crate) async fn write_framed<S: AsyncWrite + Unpin>(
    stream: &mut S,
    message: &[u8],
) -> anyhow::Result<()> {
    let len = u16::try_from(message.len())?;
    tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(message).await?;
        stream.flush().await
    })
    .await??;
    Ok(())
}

async fn read_framed<S: AsyncRead + Unpin>(stream: &mut S) -> anyhow::Result<Vec<u8>> {
    let len = tokio::time::timeout(IO_TIMEOUT, stream.read_u16()).await??;
    let mut buf = vec![0u8; usize::from(len)];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut buf)).await??;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use magic_dns_core::resolve::{Transport, answer};
    use magic_dns_core::store::TransferData;

    fn key(secret: u8) -> TsigData {
        TsigData {
            name: "xfr.corp.test.".into(),
            algorithm: "hmac-sha256".into(),
            secret: vec![secret; 32],
        }
    }

    fn primary_zone() -> ZoneData {
        let rec = |n: &str, t: &str, c: &str| RecordData {
            name: n.into(),
            rtype: t.into(),
            content: c.into(),
            ttl: 300,
            priority: None,
        };
        ZoneData {
            zone_id: "P".into(),
            name: "corp.test.".into(),
            serial: 42,
            soa: SoaData {
                primary_ns: "ns1.corp.test.".into(),
                admin_email: "h@corp.test".into(),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            },
            // Large enough for many TSIG-chained messages (the 2nd+ use the short TBS form).
            records: [
                rec("corp.test.", "NS", "ns1.corp.test."),
                rec("www.corp.test.", "A", "192.0.2.10"),
            ]
            .into_iter()
            .chain((0..1500).map(|i| {
                rec(
                    &format!("h{i}.corp.test."),
                    "TXT",
                    &format!("\"{}\"", "x".repeat(200)),
                )
            }))
            .collect(),
            transfer: TransferData {
                allow: vec!["127.0.0.0/8".into()],
                ..TransferData::default()
            },
            tsig: Some(key(7)),
            ..ZoneData::default()
        }
    }

    /// IXFR, `XoT` and its mutual TLS on, the rest of the runtime untouched (other tests need it);
    /// callers hold `transport_tests::RUNTIME`.
    fn ixfr_on() {
        let mut rt = crate::runtime::Runtime::clone(&crate::runtime::current());
        rt.transfer.ixfr = true;
        rt.listen.xot = true;
        rt.listen.xot_mutual_tls = true;
        crate::runtime::install(rt);
    }

    /// A primary on localhost (TCP AXFR/IXFR with TSIG, UDP SOA through the normal engine) whose
    /// journal keeps one revision.
    async fn primary() -> (SocketAddr, Arc<Store>, tempfile::TempDir) {
        ixfr_on();
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(
            Store::open(dir.path(), 16 << 20)
                .expect("store")
                .with_journal_limits(1, 8 << 20),
        );
        store.replace_zone(&primary_zone()).expect("zone");
        let transfers = Transfers::load(Arc::clone(&store));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("tcp");
        let addr = tcp.local_addr().expect("addr");
        let udp = UdpSocket::bind(addr).await.expect("udp");
        let s = Arc::clone(&store);
        let primary_store = Arc::clone(&store);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                if let Some(n) = answer(&s, &mut buf, len, Transport::Udp) {
                    let _ = udp.send_to(&buf[..n], peer).await;
                }
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, peer)) = tcp.accept().await {
                let t = Arc::clone(&transfers);
                tokio::spawn(async move {
                    while let Ok(query) = read_framed(&mut stream).await {
                        if t.serve_axfr(&mut stream, &query, peer, 0, true)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        (addr, primary_store, dir)
    }

    /// `XoT` (RFC 9103): a secondary pulls over TLS from our own `DoT` listener; under mutual TLS a
    /// secondary without a client certificate of the internal CA is refused.
    #[tokio::test]
    async fn secondary_pulls_over_xot_with_mutual_tls() {
        let _rt = crate::transport_tests::RUNTIME.lock().await;
        let _ = rustls::crypto::ring::default_provider().install_default();
        ixfr_on();
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        store.replace_zone(&primary_zone()).expect("zone");
        let engine = Arc::new(crate::transport_tests::engine(&store));
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().expect("key"))
            .expect("ca");
        let node = |leaf: Option<&str>| {
            let certs = Arc::new(crate::tls::Certs::default());
            certs.set_client_ca(&ca.pem());
            if let Some(name) = leaf {
                let key = rcgen::KeyPair::generate().expect("key");
                let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
                    .expect("params")
                    .signed_by(&key, &*ca)
                    .expect("cert");
                certs
                    .set_pem(&cert.pem(), &key.serialize_pem())
                    .expect("pem");
            }
            certs
        };
        let addr = SocketAddr::from(([127, 0, 0, 1], crate::transport_tests::free_port()));
        tokio::spawn(crate::server::dot(addr, engine, node(Some("xot.test"))));
        for _ in 0..100 {
            if TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for (certs, pulled) in [(node(None), false), (node(Some("ns2.test")), true)] {
            let (transfers, secondary, _dir) = secondary(addr, key(7));
            transfers.set_tls(certs);
            if let Some(s) = transfers.secondaries.lock().expect("lock").get_mut("S") {
                s.masters = vec![format!("tls://{addr}@xot.test")];
            }
            let sec = transfers.secondaries.lock().expect("lock")["S"].clone();
            // Under a loaded parallel test run one refresh can time out: retry the pull that must succeed.
            for _ in 0..if pulled { 5 } else { 1 } {
                let _ = transfers.refresh(&sec).await;
                if secondary.zone_rrsets("corp.test.").expect("read").is_some() {
                    break;
                }
            }
            assert_eq!(
                secondary.zone_rrsets("corp.test.").expect("read").is_some(),
                pulled,
                "client certificate: {pulled}"
            );
        }
        assert!(parse_master("tls://192.0.2.1").is_some_and(|m| m.addr.port() == 853));
        assert!(parse_master("192.0.2.1").is_some_and(|m| m.tls.is_none()));
    }

    fn secondary(
        master: SocketAddr,
        tsig: TsigData,
    ) -> (Arc<Transfers>, Arc<Store>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        let transfers = Transfers::load(Arc::clone(&store));
        transfers.set_secondary(&ZoneData {
            zone_id: "S".into(),
            name: "corp.test.".into(),
            serial: 1,
            kind: ZoneKind::Slave,
            forwarders: vec![master.to_string()],
            tsig: Some(tsig),
            ..ZoneData::default()
        });
        (transfers, store, dir)
    }

    /// C31: `transfer.notify` on sends NOTIFY to the section's default `also_notify`; off sends none.
    #[tokio::test]
    async fn automatic_notify_follows_the_transfer_section() {
        let _rt = crate::transport_tests::RUNTIME.lock().await;
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        store
            .replace_zone(&ZoneData {
                records: Vec::new(),
                ..primary_zone()
            })
            .expect("zone");
        let transfers = Transfers::load(Arc::clone(&store));
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("udp");
        let set = |notify: bool| {
            let mut rt = crate::runtime::Runtime::clone(&crate::runtime::current());
            rt.transfer.notify = Some(notify);
            rt.transfer.also_notify = vec![peer.local_addr().expect("addr").to_string()];
            crate::runtime::install(rt);
        };
        let mut buf = [0u8; 1024];
        let wait = Duration::from_millis(500);

        set(true);
        transfers.notify_targets("corp.test.", magic_dns_core::store::DEFAULT_VIEW);
        let (n, from) = tokio::time::timeout(wait, peer.recv_from(&mut buf))
            .await
            .expect("NOTIFY sent")
            .expect("recv");
        let m = Message::from_vec(&buf[..n]).expect("message");
        assert_eq!(m.metadata.op_code, OpCode::Notify);
        buf[2] |= 0x80; // QR: acknowledge
        peer.send_to(&buf[..n], from).await.expect("ack");

        set(false);
        transfers.notify_targets("corp.test.", magic_dns_core::store::DEFAULT_VIEW);
        assert!(
            tokio::time::timeout(wait, peer.recv_from(&mut buf))
                .await
                .is_err(),
            "NOTIFY off"
        );
        set(true);
    }

    #[tokio::test]
    async fn secondary_pulls_the_zone_with_tsig_and_bad_keys_are_refused() {
        let _rt = crate::transport_tests::RUNTIME.lock().await;
        let (master, _store, _primary) = primary().await;

        let (transfers, store, _dir) = secondary(master, key(7));
        let soa_check = |secs| {
            let mut rt = crate::runtime::Runtime::clone(&crate::runtime::current());
            rt.transfer.soa_check_secs = secs;
            crate::runtime::install(rt);
        };
        soa_check(0);
        let sec = transfers.secondaries.lock().expect("lock")["S"].clone();
        let next = transfers.refresh(&sec).await;
        assert_eq!(
            next,
            Duration::from_secs(3600),
            "next refresh = SOA refresh"
        );
        soa_check(120);
        let sec = transfers.secondaries.lock().expect("lock")["S"].clone();
        assert_eq!(
            transfers.refresh(&sec).await,
            Duration::from_secs(120),
            "transfer.soa_check_secs is shorter"
        );
        let sets = store
            .zone_rrsets("corp.test.")
            .expect("read")
            .expect("transferred");
        assert!(
            sets.iter()
                .any(|(owner, t, _)| owner == "www.corp.test." && *t == 1)
        );
        assert_eq!(sets.len(), 1500 + 3, "every message verified and stored");
        assert_eq!(
            transfers.cp_serials(),
            vec![("S".to_string(), 1)],
            "CheckState keeps the Control Plane serial"
        );
        assert_eq!(
            transfers.secondaries.lock().expect("lock")["S"].served,
            Some(42)
        );

        // Wrong TSIG secret: the primary answers NOTAUTH, nothing is stored.
        let (bad, bad_store, _bad_dir) = secondary(master, key(9));
        let sec = bad.secondaries.lock().expect("lock")["S"].clone();
        let _ = bad.refresh(&sec).await;
        assert!(bad_store.zone_rrsets("corp.test.").expect("read").is_none());
    }

    fn revision(serial: u32, www: &str, extra: &[(&str, &str, &str)]) -> ZoneData {
        let mut z = primary_zone();
        z.serial = serial;
        z.records[1].content = www.into();
        z.records.extend(extra.iter().map(|(n, t, c)| RecordData {
            name: (*n).into(),
            rtype: (*t).into(),
            content: (*c).into(),
            ttl: 300,
            priority: None,
        }));
        z
    }

    fn www(store: &Store) -> Vec<Vec<u8>> {
        store
            .zone_rrsets("corp.test.")
            .expect("read")
            .expect("zone")
            .into_iter()
            .find(|(o, t, _)| o == "www.corp.test." && *t == 1)
            .map(|(_, _, s)| s.rdatas)
            .expect("www A")
    }

    /// docs/16 A2 (1), (2), (4): the secondary receives only the diff (RRSIGs included) and serves the
    /// new serial; with the primary's journal truncated it gets the full zone and converges.
    #[tokio::test]
    async fn secondary_follows_by_ixfr_and_converges_without_journal() {
        use RecordType::{A, RRSIG, SOA};
        let _rt = crate::transport_tests::RUNTIME.lock().await;
        let (master, primary, _p) = primary().await;
        let (transfers, store, _d) = secondary(master, key(7));
        let sec = || transfers.secondaries.lock().expect("lock")["S"].clone();
        transfers.refresh(&sec()).await;
        assert_eq!(sec().served, Some(42));

        // Signature bytes are opaque to the node: any RRSIG RDATA shape works here.
        let rrsig = magic_dns_core::encode::generic_text(
            &[
                &[0, 1, 13, 3, 0, 0, 1, 44][..],
                &[0; 12],
                b"\x04corp\x04test\x00",
                &[9; 64],
            ]
            .concat(),
        );
        primary
            .replace_zone(&revision(
                43,
                "192.0.2.11",
                &[("www.corp.test.", "RRSIG", &rrsig)],
            ))
            .expect("rev 43");
        let soa = transfers.served_soa_rdata("corp.test.", 0).expect("soa");
        let name = Name::from_ascii("corp.test.").expect("name");
        let mine = record(&name, 6, 300, &soa).expect("soa record");
        let mut stream = TcpStream::connect(master).await.expect("connect");
        let diff = transfer_in(&mut stream, &name, Some(&key(7)), Some((&mine, 42)))
            .await
            .expect("ixfr");
        let types: Vec<RecordType> = diff.iter().map(Record::record_type).collect();
        assert_eq!(types, [SOA, SOA, A, SOA, A, RRSIG, SOA], "only the diff");

        if let Some(s) = transfers.secondaries.lock().expect("lock").get_mut("S") {
            s.full_at = 0;
        }
        transfers.refresh(&sec()).await;
        assert_eq!(
            (sec().served, sec().full_at),
            (Some(43), 0),
            "applied as IXFR"
        );
        assert_eq!(www(&store), [vec![192, 0, 2, 11]]);
        assert!(
            store
                .zone_rrsets("corp.test.")
                .expect("read")
                .expect("zone")
                .iter()
                .any(|(o, t, _)| o == "www.corp.test." && *t == 46)
        );

        // Two revisions, one kept in the journal: 43 → 45 is not there, the full zone comes instead.
        primary
            .replace_zone(&revision(44, "192.0.2.12", &[]))
            .expect("rev 44");
        primary
            .replace_zone(&revision(45, "192.0.2.13", &[]))
            .expect("rev 45");
        transfers.refresh(&sec()).await;
        assert_eq!(sec().served, Some(45));
        assert_ne!(sec().full_at, 0, "AXFR form");
        assert_eq!(www(&store), [vec![192, 0, 2, 13]]);
    }

    /// docs/16 A2 (5): over UDP a diff that does not fit is answered with the SOA alone.
    #[test]
    fn udp_ixfr_sends_the_soa_when_the_diff_does_not_fit() {
        ixfr_on();
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        let zone = |serial, www: &str, txt: &str| {
            let mut z = revision(serial, www, &[]);
            z.tsig = None;
            for r in z.records.iter_mut().filter(|r| r.rtype == "TXT") {
                r.content = format!("\"{txt}\"");
            }
            z
        };
        let transfers = Transfers::load(Arc::clone(&store));
        let ask = |have: u32| {
            let name = Name::from_ascii("corp.test.").expect("name");
            let mut q = Message::new(5, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(name.clone(), RecordType::IXFR));
            let soa = store
                .zone_rrsets("corp.test.")
                .expect("read")
                .expect("zone");
            let (_, _, set) = soa.iter().find(|(_, t, _)| *t == 6).expect("soa");
            let mut rdata = set.rdatas[0].clone();
            let at = rdata.len() - 20;
            rdata[at..at + 4].copy_from_slice(&have.to_be_bytes());
            q.authorities
                .push(record(&name, 6, 300, &rdata).expect("soa"));
            let bytes = q.to_vec().expect("encode");
            assert_eq!(transfer_qtype(&bytes), Some(251));
            let mut buf = vec![0u8; 4096];
            buf[..bytes.len()].copy_from_slice(&bytes);
            let peer = SocketAddr::from(([127, 0, 0, 1], 5300));
            let n = transfers
                .ixfr_udp(&mut buf, bytes.len(), peer, 0, true)
                .expect("answer");
            Message::from_vec(&buf[..n]).expect("decode").answers.len()
        };
        store.replace_zone(&zone(1, "192.0.2.10", "a")).expect("1");
        store.replace_zone(&zone(2, "192.0.2.11", "a")).expect("2");
        assert_eq!(ask(1), 6, "small diff: SOA, SOA 1, -A, SOA 2, +A, SOA");
        store.replace_zone(&zone(3, "192.0.2.11", "b")).expect("3");
        assert_eq!(ask(2), 1, "big diff over UDP: SOA only");
    }
}
