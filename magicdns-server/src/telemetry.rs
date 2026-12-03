//! Query telemetry (docs/11, ADR-007). The hot path copies one fixed-size [`Event`] into a lock-free
//! bounded queue (`force_push`: when full the oldest event is dropped and counted — DNS never waits).
//! A dedicated task drains it every second (or every 1,000 events), feeds the local live tail and
//! ships batches to the gateway; a failed shipment is dropped, never retried into the hot path.

use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_queue::ArrayQueue;
use magic_dns_filter::LogMode;
use magic_dns_proto::v1::telemetry_service_client::TelemetryServiceClient;
use magic_dns_proto::v1::{QueryLog, QueryLogBatch};
use tokio::sync::broadcast;
use tonic::codec::CompressionEncoding;

use crate::sync::Node;

const BATCH: usize = 1_000;
const RULE_MAX: usize = 96;
/// Response bytes kept per event for `[telemetry] answers` (A9): decoded off the hot path.
const RESPONSE_MAX: usize = 512;
/// RDATAs per query log (`QueryLog.answers`).
const ANSWERS_MAX: usize = 8;

/// Where the answer came from (docs/11 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Source {
    #[default]
    Auth,
    Cache,
    Upstream,
    Blocked,
    Rewrite,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Cache => "cache",
            Self::Upstream => "upstream",
            Self::Blocked => "blocked",
            Self::Rewrite => "rewrite",
        }
    }
}

/// What the pipeline decided for one query, filled by `server::Engine::handle` (stack only).
#[derive(Debug, Clone, Copy)]
pub struct Trace {
    pub source: Source,
    pub log: LogMode,
    /// Extended DNS Error sent (RFC 8914), if any.
    pub ede: Option<u16>,
    /// EDE this node attaches to an answer it wrote itself (block, refusal), sent by `complete`.
    pub local_ede: Option<u16>,
    /// A `log_only` blocklist matched (`QueryLog.flags` bit 1, docs/11 §1).
    pub log_only: bool,
    rule: [u8; RULE_MAX],
    rule_len: u8,
}

impl Default for Trace {
    fn default() -> Self {
        Self {
            source: Source::Auth,
            log: LogMode::Full,
            ede: None,
            local_ede: None,
            log_only: false,
            rule: [0; RULE_MAX],
            rule_len: 0,
        }
    }
}

impl Trace {
    /// Records the matched rule (`rule:<pattern>`, `list:<id>`, `rewrite:<target>`), truncated.
    pub fn set_rule(&mut self, args: std::fmt::Arguments<'_>) {
        let mut cursor = std::io::Cursor::new(&mut self.rule[..]);
        let _ = cursor.write_fmt(args); // a full buffer just truncates
        self.rule_len = u8::try_from(cursor.position()).unwrap_or(u8::MAX);
    }
}

/// Transport a query arrived on (query logs, `DNSTap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
}

impl Protocol {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }

    /// `DNSTap` `SocketProtocol`.
    #[must_use]
    pub fn dnstap(self) -> i32 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
            Self::Dot => 3,
            Self::Doh => 4,
            Self::Doq => 7,
        }
    }
}

/// One query, fixed size (no allocation on the hot path).
#[derive(Debug, Clone, Copy)]
pub struct Event {
    at_us: i64,
    client: Option<IpAddr>,
    qname: [u8; 255],
    qname_len: u8,
    qtype: u16,
    rcode: u8,
    protocol: Protocol,
    latency_us: u32,
    trace: Trace,
    response: [u8; RESPONSE_MAX],
    response_len: u16,
}

impl Event {
    /// Builds the event from the response written in `response` (its question section is the query's).
    #[must_use]
    pub fn new(
        at: SystemTime,
        started: Instant,
        peer: SocketAddr,
        protocol: Protocol,
        response: &[u8],
        trace: Trace,
    ) -> Option<Self> {
        let (qname, qtype) = question(response)?;
        let qname_len = u8::try_from(qname.len()).ok()?; // checked before the copy: ≤ 255
        let mut name = [0u8; 255];
        name[..qname.len()].copy_from_slice(qname);
        Some(Self {
            at_us: at
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX)),
            client: trace.log.apply(peer.ip()),
            qname: name,
            qname_len,
            qtype,
            rcode: response[3] & 0x0F,
            protocol,
            latency_us: u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX),
            trace,
            response: [0; RESPONSE_MAX],
            response_len: 0,
        })
    }

    /// `[telemetry] answers`: keeps a truncated copy of the response, whose answer section
    /// [`Self::to_proto`] decodes on the telemetry task (no parsing on the hot path).
    pub fn attach(&mut self, response: &[u8]) {
        let n = response.len().min(RESPONSE_MAX);
        self.response[..n].copy_from_slice(&response[..n]);
        self.response_len = u16::try_from(n).unwrap_or(0);
    }

    fn to_proto(self) -> QueryLog {
        let wire = &self.qname[..usize::from(self.qname_len)];
        let qname = dotted(wire);
        QueryLog {
            logged_at_us: self.at_us,
            client_ip: match self.client {
                Some(IpAddr::V4(a)) => a.octets().to_vec(),
                Some(IpAddr::V6(a)) => a.octets().to_vec(),
                None => Vec::new(),
            },
            flags: u32::from(high_entropy(&qname)) | u32::from(self.trace.log_only) << 1,
            qname,
            qtype: magic_dns_core::encode::type_name(self.qtype),
            rcode: rcode_name(self.rcode),
            protocol: self.protocol.as_str().into(),
            source: self.trace.source.as_str().into(),
            latency_us: self.latency_us,
            matched_rule: String::from_utf8_lossy(
                &self.trace.rule[..usize::from(self.trace.rule_len)],
            )
            .into_owned(),
            answers: answers(&self.response[..usize::from(self.response_len)]),
            ede_code: self.trace.ede.map(u32::from),
        }
    }
}

/// Up to [`ANSWERS_MAX`] answer RDATAs in presentation form; a record cut by the 512-byte copy
/// ends the list.
fn answers(msg: &[u8]) -> Vec<String> {
    use hickory_proto::rr::Record;
    use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
    if msg.len() < 12 {
        return Vec::new();
    }
    let count = usize::from(u16::from_be_bytes([msg[6], msg[7]])).min(ANSWERS_MAX);
    let Some((qname, _)) = question(msg) else {
        return Vec::new();
    };
    let mut decoder = BinDecoder::new(msg);
    // Header, then question name + type + class.
    if decoder.read_slice(12 + qname.len() + 4).is_err() {
        return Vec::new();
    }
    (0..count)
        .map_while(|_| Record::read(&mut decoder).ok())
        .map(|r| r.data.to_string())
        .collect()
}

/// Question name (uncompressed in queries/our responses) and type of a DNS message.
fn question(msg: &[u8]) -> Option<(&[u8], u16)> {
    let mut pos = 12;
    loop {
        let len = usize::from(*msg.get(pos)?);
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len;
        if len == 0 {
            break;
        }
    }
    let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
    Some((msg.get(12..pos)?, qtype))
}

fn dotted(wire: &[u8]) -> String {
    let mut out = String::with_capacity(wire.len());
    let mut pos = 0;
    while let Some(&len) = wire.get(pos) {
        if len == 0 {
            break;
        }
        let label = wire
            .get(pos + 1..pos + 1 + usize::from(len))
            .unwrap_or_default();
        out.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        out.push('.');
        pos += 1 + usize::from(len);
    }
    if out.is_empty() {
        out.push('.');
    }
    out
}

fn rcode_name(rcode: u8) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE{other}"),
    }
}

/// Possible DNS tunneling (docs/11 §1): a label ≥ 24 characters with Shannon entropy ≥ 3.8 bits.
fn high_entropy(qname: &str) -> bool {
    qname.split('.').filter(|l| l.len() >= 24).any(|label| {
        let mut counts = [0u32; 256];
        for b in label.bytes() {
            counts[usize::from(b)] += 1;
        }
        #[allow(clippy::cast_precision_loss)] // label lengths are < 64
        let len = label.len() as f64;
        let entropy: f64 = counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = f64::from(c) / len;
                -p * p.log2()
            })
            .sum();
        entropy >= 3.8
    })
}

#[derive(Debug)]
pub struct Telemetry {
    /// `[telemetry] answers`: events carry the response for `QueryLog.answers` (read at start).
    pub answers: bool,
    queue: ArrayQueue<Event>,
    /// Dropped since the last batch (sent to the gateway), and in total (metrics).
    dropped: AtomicU64,
    pub dropped_total: AtomicU64,
    tail: broadcast::Sender<Arc<QueryLog>>,
}

impl Telemetry {
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(capacity: usize) -> Arc<Self> {
        Self::with_answers(capacity, false)
    }

    #[must_use]
    pub fn with_answers(capacity: usize, answers: bool) -> Arc<Self> {
        Arc::new(Self {
            answers,
            queue: ArrayQueue::new(capacity.max(1)),
            dropped: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            tail: broadcast::channel(4096).0,
        })
    }

    /// Hot path: never blocks, never allocates.
    #[allow(clippy::large_types_passed_by_value)] // moved into the queue: one copy either way
    pub fn record(&self, event: Event) {
        if self.queue.force_push(event).is_some() {
            self.dropped.fetch_add(1, Relaxed);
            self.dropped_total.fetch_add(1, Relaxed);
        }
    }

    /// Local live tail (admin API): events as they are drained (≤ 1 s behind).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<QueryLog>> {
        self.tail.subscribe()
    }

    /// Drains the queue forever, shipping batches when the node is registered.
    pub async fn run(self: Arc<Self>, node: Option<Arc<Node>>) {
        let mut client = None;
        let mut last_flush = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self.queue.len() < BATCH && last_flush.elapsed() < Duration::from_secs(1) {
                continue;
            }
            last_flush = Instant::now();
            while !self.queue.is_empty() {
                let logs: Vec<QueryLog> = std::iter::from_fn(|| self.queue.pop())
                    .take(BATCH)
                    .map(Event::to_proto)
                    .collect();
                if self.tail.receiver_count() > 0 {
                    for log in &logs {
                        let _ = self.tail.send(Arc::new(log.clone()));
                    }
                }
                let Some(node) = &node else { continue };
                let count = logs.len() as u64;
                let batch = QueryLogBatch {
                    logs,
                    dropped: self.dropped.swap(0, Relaxed),
                };
                // Bounded: a slow gateway must not stall the local live tail for long.
                let shipped = tokio::time::timeout(
                    Duration::from_secs(5),
                    self.ship(node, &mut client, batch),
                )
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("gateway timeout")));
                if let Err(e) = shipped {
                    client = None; // reconnect next time
                    self.dropped_total.fetch_add(count, Relaxed);
                    tracing::debug!(error = %e, "telemetry batch dropped");
                }
            }
        }
    }

    async fn ship(
        &self,
        node: &Node,
        client: &mut Option<TelemetryServiceClient<tonic::transport::Channel>>,
        batch: QueryLogBatch,
    ) -> anyhow::Result<()> {
        if client.is_none() {
            *client = Some(
                TelemetryServiceClient::new(node.channel().await?)
                    .send_compressed(CompressionEncoding::Zstd)
                    .accept_compressed(CompressionEncoding::Zstd),
            );
        }
        if let Some(c) = client {
            c.push_query_logs(batch).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_round_trip_and_queue_drops_oldest() {
        let response = b"\x00\x01\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00\x03WWW\x07example\x00\x00\x1c\x00\x01";
        let mut trace = Trace {
            source: Source::Blocked,
            log: LogMode::Truncate,
            ..Trace::default()
        };
        trace.set_rule(format_args!("list:{}", "01ABC"));
        let peer: SocketAddr = "192.0.2.77:5353".parse().expect("addr");
        let e = Event::new(
            SystemTime::now(),
            Instant::now(),
            peer,
            Protocol::Udp,
            response,
            trace,
        )
        .expect("event");
        let log = e.to_proto();
        assert_eq!(
            (log.qname.as_str(), log.qtype.as_str(), log.rcode.as_str()),
            ("www.example.", "AAAA", "NXDOMAIN")
        );
        assert_eq!(
            (log.source.as_str(), log.matched_rule.as_str()),
            ("blocked", "list:01ABC")
        );
        assert_eq!(log.client_ip, vec![192, 0, 2, 0], "truncated to /24");

        let t = Telemetry::new(2);
        for _ in 0..3 {
            t.record(e);
        }
        assert_eq!(t.queue.len(), 2);
        assert_eq!(t.dropped_total.load(Relaxed), 1);
        assert!(high_entropy(
            "dGhpcyBpcyBhIHNlY3JldCBtZXNzYWdl9x7q.tunnel.example."
        ));
        assert!(!high_entropy("aaaaaaaaaaaaaaaaaaaaaaaaaaaa.example."));
    }

    /// A9: the answer RDATAs (CNAME chain + addresses) and the EDE sent reach the query log.
    #[test]
    fn answers_and_ede_are_logged() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RData, Record, RecordType, rdata};
        let (www, edge) = (
            Name::from_ascii("www.example.").expect("name"),
            Name::from_ascii("edge.example.").expect("name"),
        );
        let mut m = Message::new(1, MessageType::Response, OpCode::Query);
        m.add_query(Query::query(www.clone(), RecordType::A));
        m.answers.push(Record::from_rdata(
            www,
            60,
            RData::CNAME(rdata::CNAME(edge.clone())),
        ));
        for last in [1, 2] {
            let a = RData::A(rdata::A::new(192, 0, 2, last));
            m.answers.push(Record::from_rdata(edge.clone(), 60, a));
        }
        let wire = m.to_vec().expect("encode");
        let trace = Trace {
            ede: Some(15),
            ..Trace::default()
        };
        let peer: SocketAddr = "192.0.2.77:5353".parse().expect("addr");
        let mut e = Event::new(
            SystemTime::now(),
            Instant::now(),
            peer,
            Protocol::Udp,
            &wire,
            trace,
        )
        .expect("event");
        e.attach(&wire);
        let log = e.to_proto();
        assert_eq!(log.answers, ["edge.example.", "192.0.2.1", "192.0.2.2"]);
        assert_eq!(log.ede_code, Some(15));
    }
}
