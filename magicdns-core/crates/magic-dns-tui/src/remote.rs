//! Remote mode (docs/16 B10): the same tabs fed by the Control Plane API v1 (docs/08) instead of the local
//! admin socket. Each call returns a [`Patch`] applied to the [`App`] on the UI task, so a slow API never
//! blocks the keyboard.

use magic_dns_cli::CliError;
use magic_dns_cli::remote::Remote;
use magic_dns_proto::v1::{
    FilterBlocklist, FilterStatsResponse, LocalRecord, NodeMetrics, QueryLog, ReplicationLink,
    StatusResponse, ZoneSummary,
};
use serde_json::{Value, json};

use crate::app::{Action, App, Incident, since};

pub type Patch = Box<dyn FnOnce(&mut App) + Send>;

#[derive(Debug, Clone)]
pub struct Api {
    pub remote: Remote,
    /// `--node`: target of the Overview KPIs, F5 (resync), F6 (cache flush) and the logs filter.
    pub node: Option<String>,
}

/// Error band text; 401/403 name what is missing.
#[must_use]
pub fn describe(e: &CliError, ability: &str) -> String {
    match e.message.get(..3) {
        Some("401") => "401: token inválido ou expirado".into(),
        Some("403") => format!("403: o token não tem a habilidade `{ability}`"),
        _ => e.message.clone(),
    }
}

fn failed(key: &'static str, ability: &str, e: &CliError) -> Patch {
    let text = describe(e, ability);
    Box::new(move |app| {
        app.errors.insert(key, text);
    })
}

fn ok(key: &'static str, apply: impl FnOnce(&mut App) + Send + 'static) -> Patch {
    Box::new(move |app| {
        app.errors.remove(key);
        apply(app);
    })
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Object(o)) => o
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn num(v: &Value, key: &str) -> f64 {
    v.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

fn data(v: &Value) -> &[Value] {
    v.get("data")
        .and_then(Value::as_array)
        .or_else(|| v.as_array())
        .map_or(&[], Vec::as_slice)
}

/// `2026-11-20T10:00:00.123456Z` → µs since the epoch (0 when unparsable).
/// shortcut: UTC (`Z`) only — the API serializes UTC; parse offsets if that ever changes.
#[must_use]
#[allow(clippy::many_single_char_names)] // calendar fields
pub fn iso_us(s: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|t| t.parse::<i64>().ok());
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(sec)) =
        (n(0..4), n(5..7), n(8..10), n(11..13), n(14..16), n(17..19))
    else {
        return 0;
    };
    let frac = s
        .get(19..)
        .and_then(|t| t.strip_prefix('.'))
        .map_or(0, |t| {
            let digits: String = t.chars().take_while(char::is_ascii_digit).take(6).collect();
            format!("{digits:0<6}").parse().unwrap_or(0)
        });
    // Days from the civil date (H. Hinnant's algorithm).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    (days * 86_400 + h * 3600 + mi * 60 + sec) * 1_000_000 + frac
}

fn incident(v: &Value) -> Incident {
    Incident {
        id: text(v, "id"),
        severity: text(v, "severity"),
        title: text(v, "title"),
        status: text(v, "status"),
        since: since(iso_us(&text(v, "created_at")) / 1_000_000),
    }
}

/// Node resource (`metrics` object, docs/16 P6 names) or the `/overview` KPIs (same names at the top).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // JSON numbers → proto widths
fn status_from(v: &Value, label: String) -> (StatusResponse, Option<f64>) {
    let m = v.get("metrics").filter(|m| m.is_object()).unwrap_or(v);
    let metrics = NodeMetrics {
        cpu_percent: num(m, "cpu_percent") as f32,
        rss_bytes: num(m, "rss_bytes") as u64,
        qps: num(m, "qps") as f32,
        qps_ipv4: num(m, "qps_ipv4") as f32,
        qps_ipv6: num(m, "qps_ipv6") as f32,
        latency_p50_us: num(m, "latency_p50_us") as u32,
        latency_p99_us: num(m, "latency_p99_us") as u32,
        drop_percent: num(m, "drop_percent") as f32,
        io_backend: text(m, "io_backend"),
        blocked_percent: num(m, "blocked_percent") as f32,
        uptime_secs: num(m, "uptime_secs") as u64,
        ..NodeMetrics::default()
    };
    let ratio = v
        .get("cache")
        .and_then(|c| c.get("hit_ratio"))
        .or_else(|| v.get("cache_hit_ratio"))
        .and_then(Value::as_f64);
    let status = StatusResponse {
        version: text(v, "version"),
        node_id: label,
        cluster_id: text(v, "cluster"),
        uptime_seconds: metrics.uptime_secs,
        metrics: Some(metrics),
        ..StatusResponse::default()
    };
    (status, ratio.map(|r| r * 100.0))
}

fn link_state(status: &str) -> &'static str {
    match status {
        "synced" | "ok" | "in_sync" => "ok",
        "pending" | "syncing" | "lagging" | "outdated" => "lagging",
        "failed" | "error" => "error",
        _ => "idle",
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // JSON numbers → proto widths
fn query_log(v: &Value) -> QueryLog {
    let client_ip = text(v, "client_ip")
        .parse::<std::net::IpAddr>()
        .map_or_else(
            |_| Vec::new(),
            |ip| match ip {
                std::net::IpAddr::V4(a) => a.octets().to_vec(),
                std::net::IpAddr::V6(a) => a.octets().to_vec(),
            },
        );
    QueryLog {
        logged_at_us: iso_us(&text(v, "logged_at")),
        client_ip,
        qname: text(v, "qname"),
        qtype: text(v, "qtype"),
        rcode: text(v, "rcode"),
        protocol: text(v, "protocol"),
        source: text(v, "source"),
        latency_us: num(v, "latency_us") as u32,
        matched_rule: text(v, "matched_rule"),
        flags: num(v, "flags") as u32,
        answers: v
            .get("answers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        ede_code: v.get("ede_code").and_then(Value::as_u64).map(|c| c as u32),
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // JSON numbers → proto widths
impl Api {
    /// Overview KPIs: `GET /nodes/{node}` with `--node`, else `GET /overview`.
    pub async fn overview(&self) -> Patch {
        let (result, label) = match &self.node {
            Some(node) => (
                self.remote.get(&format!("/nodes/{node}"), &[]).await,
                format!("nó {node}"),
            ),
            None => (
                self.remote.get("/overview", &[]).await,
                "Control Plane".to_owned(),
            ),
        };
        match result {
            Ok(v) => {
                let (mut status, cache) = status_from(&v, label);
                ok("overview", move |app| {
                    let m = status.metrics.clone().unwrap_or_default();
                    status.links = app.status.take().map(|s| s.links).unwrap_or_default();
                    app.push_qps(f64::from(m.qps_ipv4), f64::from(m.qps_ipv6));
                    app.cache_pct = cache;
                    app.status = Some(status);
                })
            }
            Err(e) => failed("overview", "nodes:read", &e),
        }
    }

    /// Replication panel: `GET /sync/status`, one link per (zone, node).
    pub async fn sync_status(&self) -> Patch {
        let v = match self.remote.get("/sync/status", &[]).await {
            Ok(v) => v,
            Err(e) => return failed("sync", "nodes:read", &e),
        };
        let mut links = Vec::new();
        for zone in data(&v) {
            let zone_serial = num(zone, "zone_serial");
            for node in zone
                .get("nodes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let peer = text(node, "node");
                if self.node.as_ref().is_some_and(|n| *n != peer) {
                    continue;
                }
                let synced = num(node, "synced_serial");
                links.push(ReplicationLink {
                    peer,
                    transport: "grpc".into(),
                    state: link_state(&text(node, "status")).into(),
                    lag_ms: num(node, "lag_ms") as u32,
                    serial: synced as u64,
                    detail: if synced < zone_serial {
                        format!("CP em {zone_serial}")
                    } else {
                        String::new()
                    },
                    zone: text(zone, "zone"),
                });
            }
        }
        ok("sync", move |app| {
            app.status.get_or_insert_default().links = links;
        })
    }

    /// Incident Center: `GET /incidents` (latest 50, every status).
    pub async fn incidents(&self) -> Patch {
        let query = [("per_page", "50".to_owned())];
        match self.remote.get("/incidents", &query).await {
            Ok(v) => {
                let list: Vec<Incident> = data(&v).iter().map(incident).collect();
                ok("incidents", move |app| app.incidents = list)
            }
            Err(e) => failed("incidents", "incidents:read", &e),
        }
    }

    pub async fn zones(&self) -> Patch {
        let query = [("per_page", "200".to_owned())];
        match self.remote.get("/zones", &query).await {
            Ok(v) => {
                let zones: Vec<ZoneSummary> = data(&v)
                    .iter()
                    .map(|z| ZoneSummary {
                        zone_id: text(z, "id"),
                        name: text(z, "name"),
                        serial: num(z, "serial") as u64,
                        rrsets: num(z, "records_count") as u32,
                        view_name: text(z, "view"),
                        r#type: text(z, "type"),
                        ..ZoneSummary::default()
                    })
                    .collect();
                ok("zones", move |app| app.zones = zones)
            }
            Err(e) => failed("zones", "zones:read", &e),
        }
    }

    pub async fn filters(&self) -> Patch {
        match self.remote.get("/filtering/blocklists", &[]).await {
            Ok(v) => {
                let blocklists = data(&v)
                    .iter()
                    .map(|b| FilterBlocklist {
                        id: text(b, "name"),
                        entries: num(b, "rules_count") as u64,
                        sha256: text(b, "sha256"),
                    })
                    .collect();
                let stats = FilterStatsResponse {
                    blocklists,
                    ..FilterStatsResponse::default()
                };
                ok("filters", move |app| app.filters = Some(stats))
            }
            Err(e) => failed("filters", "filtering:read", &e),
        }
    }

    /// New query logs since `newest` (µs), oldest first.
    /// shortcut: polls the latest 200 and drops what was already seen; lines sharing the newest µs are lost.
    pub async fn logs(&self, newest: &mut i64) -> Patch {
        let mut query = vec![("limit", "200".to_owned())];
        if let Some(node) = &self.node {
            query.push(("node", node.clone()));
        }
        match self.remote.get("/logs", &query).await {
            Ok(v) => {
                let mut fresh: Vec<QueryLog> = data(&v)
                    .iter()
                    .map(query_log)
                    .filter(|l| l.logged_at_us > *newest)
                    .collect();
                fresh.sort_by_key(|l| l.logged_at_us);
                if let Some(last) = fresh.last() {
                    *newest = last.logged_at_us;
                }
                ok("logs", move |app| {
                    for log in fresh {
                        app.on_log(log);
                    }
                })
            }
            Err(e) => failed("logs", "logs:read", &e),
        }
    }

    /// Runs one key action (everything except [`Action::Quit`]).
    pub async fn run(&self, action: Action) -> Patch {
        match action {
            Action::Quit => Box::new(|_| {}),
            Action::Ack(id) => {
                match self
                    .remote
                    .post(&format!("/incidents/{id}/ack"), &json!({}))
                    .await
                {
                    Ok(v) => {
                        let updated = incident(&v);
                        ok("ack", move |app| {
                            if let Some(row) = app.incidents.iter_mut().find(|i| i.id == updated.id)
                            {
                                *row = updated;
                            }
                            "incidente reconhecido (ACK)".clone_into(&mut app.message);
                        })
                    }
                    Err(e) => failed("ack", "incidents:write", &e),
                }
            }
            Action::Timeline(id) => match self.remote.get(&format!("/incidents/{id}"), &[]).await {
                Ok(v) => {
                    let mut lines = vec![
                        format!(
                            "{} · {} · {} ocorrência(s)",
                            text(&v, "severity").to_uppercase(),
                            text(&v, "status"),
                            num(&v, "occurrences")
                        ),
                        text(&v, "details"),
                        String::new(),
                        "Timeline:".into(),
                    ];
                    lines.extend(
                        v.get("events")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .map(|e| {
                                format!(
                                    "  {}  {:<12} {} {}",
                                    text(e, "created_at"),
                                    text(e, "type"),
                                    text(e, "message"),
                                    text(e, "user")
                                )
                            }),
                    );
                    let title = text(&v, "title");
                    ok("timeline", move |app| app.modal = Some((title, lines)))
                }
                Err(e) => failed("timeline", "incidents:read", &e),
            },
            Action::Records(zone) => {
                match self
                    .remote
                    .get(&format!("/zones/{}/records", zone.name), &[])
                    .await
                {
                    Ok(v) => {
                        let records: Vec<LocalRecord> = data(&v)
                            .iter()
                            .map(|r| LocalRecord {
                                name: text(r, "name"),
                                r#type: text(r, "type"),
                                ttl: num(r, "ttl") as u32,
                                content: text(r, "content"),
                            })
                            .collect();
                        ok("records", move |app| app.records = records)
                    }
                    Err(e) => failed("records", "zones:read", &e),
                }
            }
            Action::ForceSync => self.node_action("resync", json!({})).await,
            Action::FlushCache => self.node_action("cache/flush", json!({})).await,
            Action::Refresh => {
                let (zones, filters) = tokio::join!(self.zones(), self.filters());
                Box::new(move |app| {
                    zones(app);
                    filters(app);
                })
            }
        }
    }

    /// `POST /nodes/{node}/{path}`; without `--node` there is no target.
    async fn node_action(&self, path: &str, body: Value) -> Patch {
        let Some(node) = &self.node else {
            return Box::new(|app| {
                "F5/F6 no modo remoto exigem --node <nome>".clone_into(&mut app.message);
            });
        };
        match self
            .remote
            .post(&format!("/nodes/{node}/{path}"), &body)
            .await
        {
            Ok(_) => {
                let done = format!("{path} solicitado em {node}");
                ok("node", move |app| app.message = done)
            }
            Err(e) => failed("node", "nodes:write", &e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_api_timestamps() {
        assert_eq!(iso_us("1970-01-02T00:00:01.5Z"), 86_401_500_000);
        assert_eq!(iso_us("2000-03-01T00:00:00Z"), 951_868_800_000_000);
        assert_eq!(iso_us("garbage"), 0);
    }
}
