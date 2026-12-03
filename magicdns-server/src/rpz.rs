//! RPZ zone exported from the filter bundle (docs/16 A12): with `rpz_export` in the bundle the node keeps
//! the normalized text of its blocklists (`<storage>/rpz/<id>.zst`; the engine only keeps hashes) and
//! serves the zone by AXFR over TCP to the allowed addresses, TSIG mandatory (IXFR gets the full zone).
//! SOA serial = bundle revision; NOTIFY to `also_notify` on every revision. The zone is generated while
//! it is sent (a blocking producer, a bounded channel), never held in memory.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType, TSigner};
use hickory_proto::serialize::binary::BinEncodable;
use magic_dns_core::store::TsigData;
use magic_dns_filter::Bundle;
use magic_dns_filter::rpz::RpzAction;
use tokio::io::AsyncWrite;

use crate::acl::{Cidr, CidrSet};
use crate::xfr::{
    MESSAGE_BUDGET, now_secs, refusal, send_notify, sign_response, signer, write_framed,
};

/// Records per batch from the generator to the sender.
const BATCH: usize = 512;
const TTL: u32 = 60;

/// The zone being exported (one per node: the bundle is global).
pub struct Export {
    zone: Name,
    zone_text: String,
    /// The zone in lowercase wire form, for the SOA/NS check of [`answer`].
    zone_wire: Vec<u8>,
    tsig: TsigData,
    allow: CidrSet,
    also_notify: Vec<SocketAddr>,
    serial: u32,
    bundle: Bundle,
    dir: PathBuf,
}

static CURRENT: LazyLock<ArcSwapOption<Export>> = LazyLock::new(ArcSwapOption::empty);

/// List ids become file names: only plain ids (ULIDs, numbers).
fn list_path(dir: &Path, id: &str) -> Option<PathBuf> {
    (!id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    .then(|| dir.join("rpz").join(format!("{id}.zst")))
}

fn open_text(dir: &Path, id: &str) -> Option<impl BufRead> {
    let file = File::open(list_path(dir, id)?).ok()?;
    Some(BufReader::new(zstd::Decoder::new(file).ok()?))
}

/// Whether the stored text of list `id` is the revision `sha256` (its first line).
#[must_use]
pub fn has_text(dir: &Path, id: &str, sha256: &str) -> bool {
    let mut first = String::new();
    open_text(dir, id)
        .is_some_and(|mut r| r.read_line(&mut first).is_ok() && first.trim() == sha256)
}

/// Stores the normalized text of list `id` (first line: its `sha256`).
///
/// # Errors
/// File system errors, or an id that cannot be a file name.
pub fn save_text(dir: &Path, id: &str, sha256: &str, lines: &[String]) -> anyhow::Result<()> {
    let path = list_path(dir, id).ok_or_else(|| anyhow::anyhow!("blocklist id {id:?}"))?;
    std::fs::create_dir_all(dir.join("rpz"))?;
    let tmp = path.with_extension("tmp");
    let mut out = zstd::Encoder::new(File::create(&tmp)?, 3)?.auto_finish();
    writeln!(out, "{sha256}")?;
    for line in lines {
        writeln!(out, "{line}")?;
    }
    drop(out);
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// What the RPZ export of `bundle` leaves out (skipped policies, regex rules, lists without local
/// text), without generating it: reported in `FilterStats.warnings` and the heartbeat.
#[must_use]
pub fn warnings(bundle: &Bundle, dir: &Path) -> Vec<String> {
    if bundle.rpz_export.is_none() {
        return Vec::new();
    }
    magic_dns_filter::rpz::export(
        bundle,
        &mut |id, _| list_path(dir, id).is_some_and(|p| p.is_file()),
        &mut |_, _| {},
    )
    .unwrap_or_else(|e| vec![format!("RPZ: {e}")])
}

/// Applies the bundle's `rpz_export` (blocking: file clean-up). Returns the export when it is new or
/// changed revision (the caller then sends NOTIFY).
#[must_use]
pub fn install(bundle: &Bundle, dir: &Path) -> Option<Arc<Export>> {
    let Some(cfg) = &bundle.rpz_export else {
        CURRENT.store(None);
        let _ = std::fs::remove_dir_all(dir.join("rpz"));
        return None;
    };
    let keep: Vec<PathBuf> = bundle
        .blocklists
        .iter()
        .filter_map(|l| list_path(dir, &l.id))
        .collect();
    if let Ok(entries) = std::fs::read_dir(dir.join("rpz")) {
        for e in entries.flatten() {
            if !keep.contains(&e.path()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let zone_text = format!(
        "{}.",
        cfg.zone.trim().trim_end_matches('.').to_ascii_lowercase()
    );
    let (Ok(zone), Ok(secret)) = (
        Name::from_ascii(&zone_text),
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            cfg.tsig.secret.trim(),
        ),
    ) else {
        tracing::warn!(zone = %cfg.zone, "rpz_export unusable (zone name or TSIG secret)");
        CURRENT.store(None);
        return None;
    };
    let export = Arc::new(Export {
        zone_wire: zone.to_bytes().unwrap_or_default(),
        zone,
        zone_text,
        tsig: TsigData {
            name: cfg.tsig.name.clone(),
            algorithm: cfg.tsig.algorithm.clone(),
            secret,
        },
        allow: cfg
            .allow
            .iter()
            .filter_map(|c| Cidr::parse(c).ok())
            .collect(),
        also_notify: cfg
            .also_notify
            .iter()
            .filter_map(|t| t.parse::<SocketAddr>().ok())
            .collect(),
        serial: u32::try_from(bundle.revision % (1 << 32)).unwrap_or(0),
        bundle: bundle.clone(),
        dir: dir.to_path_buf(),
    });
    let changed = CURRENT
        .load()
        .as_ref()
        .is_none_or(|old| old.serial != export.serial || old.zone_text != export.zone_text);
    CURRENT.store(Some(Arc::clone(&export)));
    changed.then_some(export)
}

/// NOTIFY to every `also_notify` target (3 tries each, in the background).
pub fn notify(export: &Arc<Export>) {
    let export = Arc::clone(export);
    tokio::spawn(async move {
        for &target in &export.also_notify {
            for attempt in 0..3 {
                match send_notify(&export.zone_text, target, Some(&export.tsig)).await {
                    Ok(()) => break,
                    Err(e) if attempt == 2 => {
                        tracing::warn!(zone = %export.zone_text, %target, error = %e, "RPZ NOTIFY not acknowledged");
                    }
                    Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                }
            }
        }
    });
}

/// A plain SOA or NS query for the RPZ zone apex from an allowed address (a BIND secondary asks the
/// SOA before every transfer). A signed query gets a signed answer, NOTAUTH when its TSIG does not
/// verify. `None` = another name or a client not allowed: the normal path answers (REFUSED).
pub fn answer(buf: &mut [u8], len: usize, peer: SocketAddr) -> Option<usize> {
    let export = CURRENT.load();
    let export = export.as_ref()?;
    let qname = buf.get(12..12 + export.zone_wire.len())?;
    if !qname.eq_ignore_ascii_case(&export.zone_wire) || !export.allow.contains(peer.ip()) {
        return None;
    }
    let raw = buf.get(..len)?;
    let request = Message::from_vec(raw).ok()?;
    let question = request.queries.first()?.clone();
    let mut chain: Option<(TSigner, Vec<u8>)> = None;
    if request.signature().is_some() {
        let s = signer(&export.tsig).ok()?;
        match s.verify_message_byte(raw, None, true) {
            Ok((mac, _, range)) if range.contains(&now_secs()) => chain = Some((s, mac)),
            _ => {
                return copy_out(
                    buf,
                    &refusal(&request, question, ResponseCode::NotAuth).ok()?,
                );
            }
        }
    }
    let (soa, ns) = apex(export).ok()?;
    let record = match question.query_type() {
        RecordType::SOA => soa,
        RecordType::NS => ns,
        _ => return None,
    };
    let mut m = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    m.metadata.authoritative = true;
    m.add_query(question);
    m.add_answer(record);
    let mut bytes = m.to_vec().ok()?;
    sign_response(&mut bytes, &mut chain, true, request.metadata.id).ok()?;
    copy_out(buf, &bytes)
}

fn copy_out(buf: &mut [u8], bytes: &[u8]) -> Option<usize> {
    buf.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(bytes.len())
}

/// The zone's SOA (serial = bundle revision) and NS records.
fn apex(export: &Export) -> anyhow::Result<(Record, Record)> {
    let localhost = Name::from_ascii("localhost.")?;
    let soa = Record::from_rdata(
        export.zone.clone(),
        TTL,
        RData::SOA(SOA::new(
            localhost.clone(),
            Name::from_ascii("root.localhost.")?,
            export.serial,
            3600,
            600,
            86_400,
            TTL,
        )),
    );
    let ns = Record::from_rdata(export.zone.clone(), TTL, RData::NS(NS(localhost)));
    Ok((soa, ns))
}

/// Serves an AXFR/IXFR of the RPZ zone; `None` when the question is not that zone.
pub async fn serve<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request: &Message,
    raw: &[u8],
    peer: SocketAddr,
) -> Option<anyhow::Result<()>> {
    let export = CURRENT.load_full()?;
    let question = request.queries.first()?.clone();
    if question.name().to_lowercase().to_ascii() != export.zone_text {
        return None;
    }
    Some(serve_export(stream, export, request, raw, peer, question).await)
}

async fn serve_export<S: AsyncWrite + Unpin>(
    stream: &mut S,
    export: Arc<Export>,
    request: &Message,
    raw: &[u8],
    peer: SocketAddr,
    question: Query,
) -> anyhow::Result<()> {
    let started = Instant::now();
    let zone = export.zone_text.clone();
    let event = |status: &str, ms: u64| {
        crate::logs::xfr_event(
            &zone,
            "axfr",
            &peer.to_string(),
            0,
            export.serial,
            ms,
            status,
        );
    };
    let mut chain: Option<(TSigner, Vec<u8>)> = None;
    let code = if !export.allow.contains(peer.ip()) || request.signature().is_none() {
        Some(ResponseCode::Refused)
    } else {
        let s = signer(&export.tsig)?;
        match s.verify_message_byte(raw, None, true) {
            Ok((mac, _, range)) if range.contains(&now_secs()) => {
                chain = Some((s, mac));
                None
            }
            _ => Some(ResponseCode::NotAuth),
        }
    };
    if let Some(code) = code {
        tracing::info!(%peer, %zone, %code, "RPZ transfer refused");
        event("refused", 0);
        return write_framed(stream, &refusal(request, question, code)?).await;
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Record>>(4);
    let producer = Arc::clone(&export);
    let generator = tokio::task::spawn_blocking(move || generate(&producer, &tx));
    let id = request.metadata.id;
    let (mut message, mut size, mut first, mut count) = (Vec::new(), 0, true, 0usize);
    let mut flush = async |records: &mut Vec<Record>, first: &mut bool| -> anyhow::Result<()> {
        let mut m = Message::new(id, MessageType::Response, OpCode::Query);
        m.metadata.authoritative = true;
        if *first {
            m.add_query(question.clone());
        }
        m.add_answers(records.drain(..));
        let mut bytes = m.to_vec()?;
        sign_response(&mut bytes, &mut chain, *first, id)?;
        *first = false;
        write_framed(stream, &bytes).await
    };
    while let Some(batch) = rx.recv().await {
        for r in batch {
            let len = r.to_bytes()?.len();
            if !message.is_empty() && size + len > MESSAGE_BUDGET {
                flush(&mut message, &mut first).await?;
                size = 0;
            }
            size += len;
            count += 1;
            message.push(r);
        }
    }
    generator.await??;
    if !message.is_empty() {
        flush(&mut message, &mut first).await?;
    }
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(%peer, %zone, records = count, "RPZ zone transferred");
    event("ok", ms);
    Ok(())
}

/// SOA, NS, the triggers, SOA, in batches (stops early when the receiver is gone).
fn generate(export: &Export, tx: &tokio::sync::mpsc::Sender<Vec<Record>>) -> anyhow::Result<()> {
    let (soa, ns) = apex(export)?;
    let mut batch = vec![soa.clone(), ns];
    let (nxdomain, nodata, passthru) = (
        Name::root(),
        Name::from_ascii("*.")?,
        Name::from_ascii("rpz-passthru.")?,
    );
    let mut open = true;
    let warnings = magic_dns_filter::rpz::export(
        &export.bundle,
        &mut |id, f| {
            let Some(reader) = open_text(&export.dir, id) else {
                return false;
            };
            for line in reader.lines().skip(1).map_while(Result::ok) {
                f(&line);
            }
            true
        },
        &mut |trigger, action| {
            if !open {
                return;
            }
            let Ok(owner) = Name::from_ascii(trigger).and_then(|t| t.append_domain(&export.zone))
            else {
                return; // not a DNS name, or too long under the zone
            };
            let cname = |target: Name| RData::CNAME(CNAME(target));
            let data: Vec<RData> = match action {
                RpzAction::Passthru => vec![cname(passthru.clone())],
                RpzAction::NxDomain => vec![cname(nxdomain.clone())],
                RpzAction::NoData => vec![cname(nodata.clone())],
                RpzAction::Cname(target) => match Name::from_ascii(format!("{target}.")) {
                    Ok(t) => vec![cname(t)],
                    Err(_) => return,
                },
                RpzAction::Local { v4, v6 } => v4
                    .map(|a| RData::A(A(a)))
                    .into_iter()
                    .chain(v6.map(|a| RData::AAAA(AAAA(a))))
                    .collect(),
            };
            batch.extend(
                data.into_iter()
                    .map(|d| Record::from_rdata(owner.clone(), TTL, d)),
            );
            if batch.len() >= BATCH {
                open = tx.blocking_send(std::mem::take(&mut batch)).is_ok();
            }
        },
    )?;
    for warning in warnings {
        tracing::warn!(%warning, "RPZ export");
    }
    batch.push(soa);
    if open {
        let _ = tx.blocking_send(batch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xfr::{append_record, now_secs};

    /// docs/16 A12: TSIG mandatory, the zone streams with SOA serial = revision, triggers mapped;
    /// plain SOA/NS queries answered to the allowed clients.
    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one export, checked through AXFR and plain queries
    async fn rpz_zone_is_served_by_axfr_with_tsig_only() {
        let dir = tempfile::tempdir().expect("dir");
        let secret = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [5u8; 32]);
        let bundle: Bundle = serde_json::from_str(&format!(
            r#"{{"revision": 9, "default_block_mode": "nxdomain",
                "blocklists": [{{"id": "L1", "sha256": "abc"}}],
                "policies": [{{"id": "p", "name": "All", "blocklist_ids": ["L1"], "block_mode": "nxdomain"}}],
                "rpz_export": {{"zone": "rpz.magicdns", "tsig": {{"name": "rpz-magicdns.", "algorithm": "hmac-sha256", "secret": "{secret}"}},
                                "allow": ["127.0.0.0/8"], "also_notify": []}}}}"#
        ))
        .expect("bundle");
        save_text(
            dir.path(),
            "L1",
            "abc",
            &["ads.com".into(), "@@ok.ads.com".into()],
        )
        .expect("save");
        assert!(has_text(dir.path(), "L1", "abc"));
        assert!(install(&bundle, dir.path()).is_some(), "new export");
        assert!(install(&bundle, dir.path()).is_none(), "same revision");

        let ask = |tsig: bool| {
            let name = Name::from_ascii("rpz.magicdns.").expect("name");
            let mut m = Message::new(4, MessageType::Query, OpCode::Query);
            m.add_query(Query::query(name, RecordType::AXFR));
            let mut bytes = m.to_vec().expect("encode");
            if tsig {
                let key = TsigData {
                    name: "rpz-magicdns.".into(),
                    algorithm: "hmac-sha256".into(),
                    secret: vec![5; 32],
                };
                let (r, _) = signer(&key)
                    .expect("signer")
                    .sign_message(&m, now_secs())
                    .expect("sign");
                append_record(&mut bytes, &r).expect("tsig");
            }
            (Message::from_vec(&bytes).expect("decode"), bytes)
        };
        let peer = SocketAddr::from(([127, 0, 0, 1], 5300));
        let answers = |out: &[u8]| {
            let mut records = Vec::new();
            let mut rest = out;
            while rest.len() > 2 {
                let n = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                let m = Message::from_vec(&rest[2..2 + n]).expect("message");
                records.push((m.metadata.response_code, m.answers));
                rest = &rest[2 + n..];
            }
            records
        };

        let (request, raw) = ask(false);
        let mut out = Vec::new();
        serve(&mut out, &request, &raw, peer)
            .await
            .expect("rpz zone")
            .expect("io");
        assert_eq!(answers(&out)[0].0, ResponseCode::Refused, "no TSIG");

        let (request, raw) = ask(true);
        let mut out = Vec::new();
        serve(&mut out, &request, &raw, peer)
            .await
            .expect("rpz zone")
            .expect("io");
        let records: Vec<Record> = answers(&out).into_iter().flat_map(|(_, a)| a).collect();
        let text: Vec<String> = records
            .iter()
            .map(|r| format!("{} {} {}", r.name, r.record_type(), r.data))
            .collect();
        assert!(matches!(&records[0].data, RData::SOA(s) if s.serial == 9));
        assert_eq!(
            records.last().map(Record::record_type),
            Some(RecordType::SOA)
        );
        for expected in [
            "ok.ads.com.rpz.magicdns. CNAME rpz-passthru.",
            "*.ok.ads.com.rpz.magicdns. CNAME rpz-passthru.",
            "ads.com.rpz.magicdns. CNAME .",
            "*.ads.com.rpz.magicdns. CNAME .",
        ] {
            assert!(text.iter().any(|t| t == expected), "{expected} in {text:?}");
        }

        // A plain SOA/NS query (what a BIND secondary asks first) is answered to allowed clients.
        let plain = |rtype: RecordType| {
            let mut m = Message::new(5, MessageType::Query, OpCode::Query);
            m.add_query(Query::query(
                Name::from_ascii("RPZ.magicdns.").expect("name"),
                rtype,
            ));
            let mut buf = m.to_vec().expect("encode");
            let len = buf.len();
            buf.resize(4096, 0);
            (buf, len)
        };
        let (mut buf, len) = plain(RecordType::SOA);
        let n = answer(&mut buf, len, peer).expect("SOA answered");
        let m = Message::from_vec(&buf[..n]).expect("response");
        assert!(m.metadata.authoritative);
        assert!(matches!(&m.answers[0].data, RData::SOA(s) if s.serial == 9));
        let (mut buf, len) = plain(RecordType::NS);
        let n = answer(&mut buf, len, peer).expect("NS answered");
        let m = Message::from_vec(&buf[..n]).expect("response");
        assert_eq!(m.answers[0].record_type(), RecordType::NS);
        let (mut buf, len) = plain(RecordType::SOA);
        let outsider = SocketAddr::from(([192, 0, 2, 1], 5300));
        assert!(answer(&mut buf, len, outsider).is_none(), "not allowed");
    }
}
