//! Zone transfers (docs/12 §4): AXFR/IXFR as primary with TSIG, NOTIFY out and in, and the
//! secondary engine (SOA refresh/retry/expire timers, AXFR from the masters into LMDB).
//! hickory-proto does the message/TSIG work here: transfers are off the query hot path (ADR-009).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::tsig::{TSIG, TsigAlgorithm, make_tsig_record};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::rr::{TSigResponseContext, TSigVerifier, TSigner};
use hickory_proto::serialize::binary::{BinDecoder, BinEncodable, BinEncoder, Restrict};
use magic_dns_core::name::reversed_key_from_text;
use magic_dns_core::store::{RecordData, SoaData, Store, TsigData, ZoneData, ZoneKind};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;

use crate::acl::Cidr;

/// Uncompressed bytes of records per AXFR message (each TCP message stays well under 64 KiB).
const MESSAGE_BUDGET: usize = 32 * 1024;
const FUDGE: u16 = 300;
/// Whole inbound AXFR, however slowly the master trickles it.
const TRANSFER_DEADLINE: Duration = Duration::from_secs(600);
/// Wire bytes of a whole inbound AXFR (a hostile master cannot fill memory before the record cap).
const TRANSFER_MAX_BYTES: usize = 512 << 20;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const SECONDARIES_KEY: &str = "secondaries";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn signer(tsig: &TsigData) -> anyhow::Result<TSigner> {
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
        })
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
        };
        if let Ok(mut map) = self.secondaries.lock() {
            let previous = map.get(&zone.zone_id);
            let changed =
                previous.is_none_or(|p| p.masters != entry.masters || p.tsig != entry.tsig);
            let entry = Secondary {
                served: previous.and_then(|p| p.served),
                refreshed_at: previous.map_or(0, |p| p.refreshed_at),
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

    /// Answers an AXFR/IXFR (TCP). IXFR gets the full zone, which RFC 1995 §4 allows.
    ///
    /// # Errors
    /// Socket errors (the connection is then closed).
    #[allow(clippy::too_many_lines)] // checks, then one linear encode/sign/write loop
    pub async fn serve_axfr<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        query: &[u8],
        peer: SocketAddr,
        client_view: u16,
    ) -> anyhow::Result<()> {
        let request = Message::from_vec(query)?;
        let Some(question) = request.queries.first().cloned() else {
            anyhow::bail!("transfer without question");
        };
        let zone = question.name().to_lowercase().to_ascii();
        let apex = reversed_key_from_text(&zone);
        // The client's view first, the default view otherwise (same overlay as queries).
        let view = {
            let txn = self.store.read_txn()?;
            if self
                .store
                .zone_header_in(&txn, client_view, &apex)
                .is_some()
            {
                client_view
            } else {
                magic_dns_core::store::DEFAULT_VIEW
            }
        };
        let (allowed, tsig, soa) = {
            let txn = self.store.read_txn()?;
            match self.store.zone_header_in(&txn, view, &apex) {
                Some(h)
                    if matches!(
                        ZoneKind::from_u8(h.kind),
                        ZoneKind::Native | ZoneKind::Slave
                    ) =>
                {
                    let allowed = h
                        .xfr_allow
                        .iter()
                        .filter_map(|c| Cidr::parse(c.as_str()).ok())
                        .any(|c| c.contains(peer.ip()));
                    let tsig = h.tsig.as_ref().map(|t| TsigData {
                        name: t.name.to_string(),
                        algorithm: t.algorithm.to_string(),
                        secret: t.secret.to_vec(),
                    });
                    (allowed, tsig, h.soa.to_vec())
                }
                _ => (false, None, Vec::new()),
            }
        };
        let refuse = |code: ResponseCode| -> anyhow::Result<Vec<u8>> {
            let mut m = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            m.metadata.response_code = code;
            m.add_query(question.clone());
            Ok(m.to_vec()?)
        };
        if !allowed {
            tracing::info!(%peer, %zone, "zone transfer refused (not in transfer allow-list)");
            return write_framed(stream, &refuse(ResponseCode::Refused)?).await;
        }
        // TSIG: required when the zone has a key; the request MAC chains the response MACs.
        let mut chain: Option<(TSigner, Vec<u8>)> = None;
        if let Some(key) = &tsig {
            let signer = signer(key)?;
            match signer.verify_message_byte(query, None, true) {
                Ok((mac, _, range)) if range.contains(&now_secs()) => chain = Some((signer, mac)),
                _ => {
                    tracing::warn!(%peer, %zone, "zone transfer refused (TSIG missing or invalid)");
                    return write_framed(stream, &refuse(ResponseCode::NotAuth)?).await;
                }
            }
        }

        let name = question.name().clone();
        let soa_record = record(&name, 6, soa_ttl(&soa), &soa)?;
        let sets = self.store.zone_rrsets_in(view, &zone)?.unwrap_or_default();
        let mut records = vec![soa_record.clone()];
        for (owner, rtype, set) in sets {
            // SOA framed separately; ALIAS is a private type, never transferred.
            if rtype == 6 || rtype == magic_dns_core::encode::rtype::ALIAS {
                continue;
            }
            let owner = Name::from_ascii(&owner)?;
            for rdata in &set.rdatas {
                records.push(record(&owner, rtype, set.ttl, rdata)?);
            }
        }
        records.push(soa_record);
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
            if let Some((signer, previous)) = &mut chain {
                let tsig = if i == 0 {
                    TSigResponseContext::new(
                        request.metadata.id,
                        now_secs(),
                        signer.clone(),
                        previous.clone(),
                        None,
                    )
                    .sign(&bytes)?
                } else {
                    Box::new(sign_subsequent(
                        signer,
                        previous,
                        &bytes,
                        request.metadata.id,
                    )?)
                };
                previous.clone_from(&tsig.data.mac);
                append_record(&mut bytes, &tsig)?;
            }
            write_framed(stream, &bytes).await?;
        }
        tracing::info!(%peer, %zone, records = count, signed = chain.is_some(), "zone transferred");
        Ok(())
    }

    // ---------------------------------------------------------------- primary: NOTIFY out

    /// Sends NOTIFY for `zone` to its `also_notify` targets (fire and forget, 3 tries each).
    pub fn notify_targets(self: &Arc<Self>, zone: &str, view: u16) {
        let apex = reversed_key_from_text(zone);
        let Ok(txn) = self.store.read_txn() else {
            return;
        };
        let Some(header) = self.store.zone_header_in(&txn, view, &apex) else {
            return;
        };
        let targets: Vec<SocketAddr> = header
            .also_notify
            .iter()
            .filter_map(|t| endpoint(t.as_str()))
            .collect();
        if targets.is_empty() {
            return;
        }
        let tsig = header.tsig.as_ref().map(|t| TsigData {
            name: t.name.to_string(),
            algorithm: t.algorithm.to_string(),
            secret: t.secret.to_vec(),
        });
        drop(txn);
        let zone = zone.to_owned();
        tokio::spawn(async move {
            for target in targets {
                for attempt in 0..3 {
                    match send_notify(&zone, target, tsig.as_ref()).await {
                        Ok(()) => break,
                        Err(e) if attempt == 2 => {
                            tracing::warn!(%zone, %target, error = %e, "NOTIFY not acknowledged");
                        }
                        Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                    }
                }
            }
        });
    }

    // ---------------------------------------------------------------- secondary: NOTIFY in

    /// Handles an incoming NOTIFY (UDP/TCP); returns the response length written in `buf`.
    pub fn on_notify(&self, buf: &mut [u8], len: usize, peer: SocketAddr) -> Option<usize> {
        let request = Message::from_vec(&buf[..len]).ok()?;
        let question = request.queries.first()?.clone();
        let zone = question.name().to_lowercase().to_ascii();
        let found = self
            .secondaries
            .lock()
            .ok()?
            .values()
            .find(|s| s.name == zone)
            .cloned();
        let code = match found {
            Some(s)
                if s.masters
                    .iter()
                    .filter_map(|m| endpoint(m))
                    .any(|m| m.ip() == peer.ip()) =>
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

    /// Refreshes due secondaries forever (SOA timers; NOTIFY and config changes wake it up).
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
        loop {
            let due: Vec<String> = self
                .timers
                .lock()
                .map(|t| {
                    t.iter()
                        .filter(|(_, t)| t.due.is_some_and(|d| d <= Instant::now()))
                        .map(|(id, _)| id.clone())
                        .collect()
                })
                .unwrap_or_default();
            for id in due {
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
                let next = self.refresh(&sec).await;
                self.schedule(&id, next);
            }
            tokio::select! {
                () = self.wake.notified() => {}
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
        let masters: Vec<SocketAddr> = sec.masters.iter().filter_map(|m| endpoint(m)).collect();
        let mut last_err = String::from("no usable master");
        for master in &masters {
            match self.pull(sec, *master, tsig.as_ref()).await {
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
        let txn = self.store.read_txn().ok()?;
        let header = self
            .store
            .zone_header_in(&txn, view, &reversed_key_from_text(zone))?;
        soa_fields(&header.soa)
    }

    async fn pull(
        &self,
        sec: &Secondary,
        master: SocketAddr,
        tsig: Option<&TsigData>,
    ) -> anyhow::Result<Duration> {
        let name = Name::from_ascii(&sec.name)?;
        // 1. SOA serial on the master: transfer only when newer (RFC 1982 serial arithmetic).
        // The SOA probe goes unsigned (common practice); the transfer itself carries TSIG.
        let soa_reply = exchange_udp(master, &query(&name, RecordType::SOA, None)?).await?;
        let master_serial = soa_reply
            .answers
            .iter()
            .find_map(|r| match &r.data {
                RData::SOA(s) => Some(s.serial),
                _ => None,
            })
            .ok_or_else(|| anyhow::anyhow!("master {master} has no SOA for {}", sec.name))?;
        let newer = sec.served.is_none_or(|have| {
            master_serial != have && master_serial.wrapping_sub(have) < 0x8000_0000
        });
        if newer {
            let records = axfr(master, &name, tsig).await?;
            let zone = to_zone(sec, &records)?;
            let store = Arc::clone(&self.store);
            tokio::task::spawn_blocking(move || store.replace_zone(&zone)).await??;
            tracing::info!(zone = %sec.name, serial = master_serial, %master, "secondary zone transferred");
        }
        if let Ok(mut m) = self.secondaries.lock() {
            if let Some(s) = m.get_mut(&sec.zone_id) {
                s.served = Some(master_serial);
                s.refreshed_at = now_secs();
            }
        }
        self.persist();
        let refresh = self
            .served_soa(&sec.name, sec.view)
            .map_or(3600, |s| s.refresh.clamp(60, 86_400));
        Ok(Duration::from_secs(u64::from(refresh)))
    }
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
fn append_record(bytes: &mut Vec<u8>, tsig: &Record<TSIG>) -> anyhow::Result<()> {
    let mut extra = Vec::new();
    tsig.emit(&mut BinEncoder::new(&mut extra))?;
    bytes.extend_from_slice(&extra);
    let ar = u16::from_be_bytes([bytes[10], bytes[11]]).saturating_add(1);
    bytes[10..12].copy_from_slice(&ar.to_be_bytes());
    Ok(())
}

fn query(name: &Name, rtype: RecordType, tsig: Option<&TsigData>) -> anyhow::Result<Vec<u8>> {
    Ok(signed_query(name, rtype, tsig)?.0)
}

/// A query, TSIG-signed when a key is given, with the verifier for the (chained) responses.
fn signed_query(
    name: &Name,
    rtype: RecordType,
    tsig: Option<&TsigData>,
) -> anyhow::Result<(Vec<u8>, Option<TSigVerifier>)> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut m = Message::new(u16::from_be_bytes(id), MessageType::Query, OpCode::Query);
    m.add_query(Query::query(name.clone(), rtype));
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
    let reply = Message::from_vec(&buf[..n])?;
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

/// AXFR over TCP until the closing SOA; TSIG-verified across messages when a key is set.
async fn axfr(
    master: SocketAddr,
    name: &Name,
    tsig: Option<&TsigData>,
) -> anyhow::Result<Vec<Record>> {
    let (request, mut verifier) = signed_query(name, RecordType::AXFR, tsig)?;
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(master)).await??;
    write_framed(&mut stream, &request).await?;
    let mut records: Vec<Record> = Vec::new();
    let (mut soas, mut bytes) = (0, 0usize);
    let deadline = Instant::now() + TRANSFER_DEADLINE;
    while soas < 2 {
        anyhow::ensure!(Instant::now() < deadline, "transfer took too long");
        // The deadline also bounds each read: a master that trickles bytes cannot outlast it.
        let message = tokio::time::timeout_at(deadline.into(), read_framed(&mut stream))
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
            if r.record_type() == RecordType::SOA {
                soas += 1;
                if soas == 2 {
                    break;
                }
            }
            records.push(r);
        }
        anyhow::ensure!(records.len() < 5_000_000, "transfer too large");
    }
    Ok(records)
}

fn to_zone(sec: &Secondary, records: &[Record]) -> anyhow::Result<ZoneData> {
    let soa = records
        .iter()
        .find_map(|r| match &r.data {
            RData::SOA(s) => Some(s.clone()),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("transfer without SOA"))?;
    let rname = soa.rname.to_ascii();
    let email = rname.trim_end_matches('.').replacen('.', "@", 1);
    let mut out = Vec::with_capacity(records.len());
    let suffix = format!(".{}", sec.name);
    // Names outside the zone are never stored, whatever the master sends.
    let in_zone = |r: &&Record| {
        let owner = r.name.to_ascii().to_ascii_lowercase();
        owner == sec.name || owner.ends_with(&suffix)
    };
    for r in records
        .iter()
        .filter(|r| r.record_type() != RecordType::SOA)
        .filter(in_zone)
    {
        out.push(RecordData {
            name: r.name.to_ascii(),
            rtype: r.record_type().to_string(),
            content: magic_dns_core::encode::generic_text(&r.data.to_bytes()?),
            ttl: r.ttl,
            priority: None,
        });
    }
    Ok(ZoneData {
        zone_id: sec.zone_id.clone(),
        name: sec.name.clone(),
        serial: soa.serial,
        soa: SoaData {
            primary_ns: soa.mname.to_ascii(),
            admin_email: email,
            refresh: u32::try_from(soa.refresh).unwrap_or(3600),
            retry: u32::try_from(soa.retry).unwrap_or(600),
            expire: u32::try_from(soa.expire).unwrap_or(604_800),
            minimum: soa.minimum,
        },
        records: out,
        kind: ZoneKind::Slave,
        forwarders: sec.masters.clone(),
        tsig: sec.tsig.as_ref().map(|(name, algorithm, secret)| TsigData {
            name: name.clone(),
            algorithm: algorithm.clone(),
            secret: secret.clone(),
        }),
        view: sec.view,
        ..ZoneData::default()
    })
}

async fn send_notify(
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

async fn write_framed<S: AsyncWrite + Unpin>(stream: &mut S, message: &[u8]) -> anyhow::Result<()> {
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
                also_notify: vec![],
            },
            tsig: Some(key(7)),
            ..ZoneData::default()
        }
    }

    /// A primary on localhost (TCP AXFR with TSIG, UDP SOA through the normal engine).
    async fn primary() -> (SocketAddr, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        store.replace_zone(&primary_zone()).expect("zone");
        let transfers = Transfers::load(Arc::clone(&store));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("tcp");
        let addr = tcp.local_addr().expect("addr");
        let udp = UdpSocket::bind(addr).await.expect("udp");
        let s = Arc::clone(&store);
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
                        if t.serve_axfr(&mut stream, &query, peer, 0).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, dir)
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

    #[tokio::test]
    async fn secondary_pulls_the_zone_with_tsig_and_bad_keys_are_refused() {
        let (master, _primary) = primary().await;

        let (transfers, store, _dir) = secondary(master, key(7));
        let sec = transfers.secondaries.lock().expect("lock")["S"].clone();
        let next = transfers.refresh(&sec).await;
        assert_eq!(
            next,
            Duration::from_secs(3600),
            "next refresh = SOA refresh"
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
}
