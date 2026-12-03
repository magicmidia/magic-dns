//! TUI state and key handling. No I/O here: the loops in `main.rs` run the returned [`Action`]s.

use std::collections::{BTreeMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use magic_dns_proto::v1::{
    FilterStatsResponse, LocalRecord, NodeAlert, QueryLog, StatusResponse, ZoneSummary,
};
use regex::{Regex, RegexBuilder};

/// Left-rail labels (docs/04 §3.2).
pub const TABS: [&str; 6] = ["Ovr", "Zon", "Rep", "Flh", "Log", "Flt"];
pub const OVERVIEW: usize = 0;
pub const ZONES: usize = 1;
pub const REPLICATION: usize = 2;
pub const INCIDENTS: usize = 3;
pub const LOGS: usize = 4; // 5 = Filtros
/// Panels of each tab, cycled with Tab / Shift+Tab (Overview: alerts, replication, QPS; Zones: list, records).
const PANELS: [usize; 6] = [3, 2, 1, 1, 1, 1];
pub const HISTORY: usize = 120;
/// Query log lines kept on screen.
pub const LOG_LINES: usize = 500;

/// One row of the alerts panel / Falhas tab: a local `NodeAlert` or a Control Plane incident.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Incident {
    /// Incident ULID (empty for local node alerts, which cannot be acknowledged).
    pub id: String,
    pub severity: String,
    pub title: String,
    pub status: String,
    pub since: String,
}

impl Incident {
    #[must_use]
    pub fn from_alert(a: &NodeAlert) -> Self {
        let subject = if a.subject.is_empty() {
            String::new()
        } else {
            format!(" {}", a.subject)
        };
        Self {
            id: String::new(),
            severity: a.severity.clone(),
            title: format!("{}{subject}: {}", a.kind, a.message),
            status: "ativo".into(),
            since: since(a.since_unix),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Quit,
    ForceSync,
    FlushCache,
    Refresh,
    Records(ZoneSummary),
    Ack(String),
    Timeline(String),
}

/// `/` filter: case-insensitive regex; an invalid one filters nothing (prompt turns red).
#[derive(Debug, Default)]
pub struct Search {
    pub input: String,
    pub editing: bool,
    regex: Option<Regex>,
}

impl Search {
    #[must_use]
    pub fn invalid(&self) -> bool {
        !self.input.is_empty() && self.regex.is_none()
    }

    #[must_use]
    pub fn active(&self) -> bool {
        self.editing || !self.input.is_empty()
    }

    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        self.regex.as_ref().is_none_or(|r| r.is_match(text))
    }

    fn compile(&mut self) {
        self.regex = if self.input.is_empty() {
            None
        } else {
            RegexBuilder::new(&self.input)
                .case_insensitive(true)
                .size_limit(1 << 20)
                .build()
                .ok()
        };
    }
}

#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent UI toggles
pub struct App {
    pub tab: usize,
    pub panel: usize,
    /// Fed by the Control Plane API (`--remote`) instead of the local admin socket.
    pub remote: bool,
    pub status: Option<StatusResponse>,
    pub cache_pct: Option<f64>,
    pub last_counters: Option<(u64, u64)>,
    pub qps_v4: VecDeque<f64>,
    pub qps_v6: VecDeque<f64>,
    pub interval_ms: u32,
    pub zones: Vec<ZoneSummary>,
    pub zone_sel: usize,
    pub records: Vec<LocalRecord>,
    pub incidents: Vec<Incident>,
    pub incident_sel: usize,
    pub logs: VecDeque<QueryLog>,
    pub log_sel: usize,
    pub logs_paused: bool,
    pub logs_blocked_only: bool,
    pub logs_errors_only: bool,
    pub logs_note: String,
    pub filters: Option<FilterStatsResponse>,
    pub search: Search,
    /// Inspector / timeline popup: title and lines.
    pub modal: Option<(String, Vec<String>)>,
    pub message: String,
    /// Error band, one entry per failing source (cleared when that source answers again).
    pub errors: BTreeMap<&'static str, String>,
    pub help: bool,
}

impl App {
    /// Local mode: one `StreamStats` tick.
    #[allow(clippy::cast_precision_loss)] // counters → rates for display
    pub fn on_status(&mut self, s: StatusResponse) {
        if let Some(c) = s.counters {
            if let Some((v4, v6)) = self.last_counters {
                let ms = f64::from(self.interval_ms.max(1));
                let rate = |now: u64, last: u64| now.saturating_sub(last) as f64 * 1000.0 / ms;
                self.push_qps(rate(c.ipv4, v4), rate(c.ipv6, v6));
            }
            self.last_counters = Some((c.ipv4, c.ipv6));
            let lookups = c.cache_hits + c.cache_misses;
            self.cache_pct = (lookups > 0).then(|| c.cache_hits as f64 * 100.0 / lookups as f64);
        }
        self.incidents = s.alerts.iter().map(Incident::from_alert).collect();
        self.status = Some(s);
    }

    pub fn push_qps(&mut self, v4: f64, v6: f64) {
        for (series, value) in [(&mut self.qps_v4, v4), (&mut self.qps_v6, v6)] {
            if series.len() == HISTORY {
                series.pop_front();
            }
            series.push_back(value);
        }
    }

    #[must_use]
    pub fn current_qps(&self) -> f64 {
        self.qps_v4.back().unwrap_or(&0.0) + self.qps_v6.back().unwrap_or(&0.0)
    }

    pub fn on_log(&mut self, log: QueryLog) {
        if self.logs_paused {
            return;
        }
        if self.logs.len() == LOG_LINES {
            self.logs.pop_back();
        }
        self.logs.push_front(log);
    }

    #[must_use]
    pub fn visible_zones(&self) -> Vec<&ZoneSummary> {
        self.zones
            .iter()
            .filter(|z| {
                self.search
                    .matches(&format!("{} {} {}", z.name, z.view_name, z.r#type))
            })
            .collect()
    }

    #[must_use]
    pub fn visible_incidents(&self) -> Vec<&Incident> {
        self.incidents
            .iter()
            .filter(|i| {
                self.search
                    .matches(&format!("{} {} {}", i.severity, i.status, i.title))
            })
            .collect()
    }

    #[must_use]
    pub fn visible_logs(&self) -> Vec<&QueryLog> {
        self.logs
            .iter()
            .filter(|l| !self.logs_blocked_only || l.source == "blocked")
            .filter(|l| {
                !self.logs_errors_only || !matches!(l.rcode.as_str(), "NOERROR" | "NXDOMAIN")
            })
            .filter(|l| {
                self.search.matches(&format!(
                    "{} {} {} {} {} {}",
                    client_ip(&l.client_ip),
                    l.qtype,
                    l.qname,
                    l.rcode,
                    l.source,
                    l.protocol
                ))
            })
            .collect()
    }

    pub fn on_key(&mut self, key: KeyEvent) -> Option<Action> {
        if self.search.editing {
            match key.code {
                KeyCode::Char(c) => self.search.input.push(c),
                KeyCode::Backspace => {
                    self.search.input.pop();
                }
                KeyCode::Enter => self.search.editing = false,
                KeyCode::Esc => self.search = Search::default(),
                _ => return None,
            }
            self.search.compile();
            self.reset_selection();
            return None;
        }
        if self.modal.is_some() || self.help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Enter | KeyCode::F(1) | KeyCode::Char('q')
            ) {
                self.modal = None;
                self.help = false;
            }
            return None;
        }
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Some(Action::Quit);
            }
            KeyCode::Char('q') => return Some(Action::Quit),
            KeyCode::Esc => {
                self.search = Search::default();
                self.errors.clear();
                self.message.clear();
            }
            KeyCode::F(1) => self.help = true,
            KeyCode::Char(c @ '1'..='6') => {
                self.tab = usize::from(c as u8 - b'1');
                self.panel = 0;
                self.search = Search::default();
            }
            KeyCode::Tab => self.panel = (self.panel + 1) % PANELS[self.tab],
            KeyCode::BackTab => {
                self.panel = (self.panel + PANELS[self.tab] - 1) % PANELS[self.tab];
            }
            KeyCode::Char('/') if self.tab != OVERVIEW => {
                self.search = Search {
                    editing: true,
                    ..Search::default()
                };
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Enter => return self.enter(),
            KeyCode::F(2) => return self.ack(),
            KeyCode::F(5) => return Some(Action::ForceSync),
            KeyCode::F(6) => return Some(Action::FlushCache),
            KeyCode::Char('r') => return Some(Action::Refresh),
            KeyCode::Char(' ') if self.tab == LOGS => self.logs_paused = !self.logs_paused,
            KeyCode::Char('b') if self.tab == LOGS => {
                self.logs_blocked_only = !self.logs_blocked_only;
            }
            KeyCode::Char('e') if self.tab == LOGS => {
                self.logs_errors_only = !self.logs_errors_only;
            }
            _ => {}
        }
        None
    }

    fn reset_selection(&mut self) {
        (self.zone_sel, self.incident_sel, self.log_sel) = (0, 0, 0);
    }

    fn move_selection(&mut self, delta: isize) {
        let len = match (self.tab, self.panel) {
            (OVERVIEW, 0) | (INCIDENTS, _) => self.visible_incidents().len(),
            (ZONES, 0) => self.visible_zones().len(),
            (LOGS, _) => self.visible_logs().len(),
            _ => return,
        };
        let sel = match self.tab {
            ZONES => &mut self.zone_sel,
            LOGS => &mut self.log_sel,
            _ => &mut self.incident_sel,
        };
        *sel = sel.saturating_add_signed(delta).min(len.saturating_sub(1));
    }

    fn enter(&mut self) -> Option<Action> {
        match self.tab {
            ZONES => self
                .visible_zones()
                .get(self.zone_sel)
                .map(|z| Action::Records((*z).clone())),
            LOGS => {
                self.modal = self.visible_logs().get(self.log_sel).map(|l| inspect(l));
                None
            }
            OVERVIEW | INCIDENTS => {
                let incident = (*self.visible_incidents().get(self.incident_sel)?).clone();
                if self.remote {
                    return Some(Action::Timeline(incident.id));
                }
                self.modal = Some((
                    incident.title,
                    vec![
                        format!("Severidade: {}", incident.severity),
                        format!("Desde: {}", incident.since),
                        "Alerta local do nó (somente leitura; o ACK é feito no Control Plane)."
                            .into(),
                    ],
                ));
                None
            }
            _ => None,
        }
    }

    fn ack(&mut self) -> Option<Action> {
        if !matches!(self.tab, OVERVIEW | INCIDENTS) {
            return None;
        }
        if !self.remote {
            "ACK é feito no Control Plane: use --remote <url> --token <t>"
                .clone_into(&mut self.message);
            return None;
        }
        self.visible_incidents()
            .get(self.incident_sel)
            .map(|i| Action::Ack(i.id.clone()))
    }
}

/// Inspector of one query log line: every field, answers and matched rule.
fn inspect(l: &QueryLog) -> (String, Vec<String>) {
    let mut lines = vec![
        format!("Hora (UTC):  {}", clock(l.logged_at_us)),
        format!("Cliente:     {}", client_ip(&l.client_ip)),
        format!("Protocolo:   {}", l.protocol),
        format!("Tipo:        {}", l.qtype),
        format!("QNAME:       {}", l.qname),
        format!("RCODE:       {}", l.rcode),
        format!("Origem:      {}", l.source),
        format!("Latência:    {}µs", l.latency_us),
        format!(
            "Regra:       {}",
            if l.matched_rule.is_empty() {
                "—"
            } else {
                &l.matched_rule
            }
        ),
        format!(
            "EDE:         {}",
            l.ede_code.map_or_else(|| "—".into(), |c| c.to_string())
        ),
        format!(
            "Flags:       {}{}",
            l.flags,
            if l.flags & 1 == 1 {
                " (rótulo de alta entropia)"
            } else {
                ""
            }
        ),
        "Respostas:".into(),
    ];
    if l.answers.is_empty() {
        lines.push("  —".into());
    }
    lines.extend(l.answers.iter().map(|a| format!("  {a}")));
    (format!("{} {}", l.qtype, l.qname), lines)
}

/// `HH:MM:SS` (UTC) of a µs timestamp.
#[must_use]
pub fn clock(us: i64) -> String {
    let secs = us.div_euclid(1_000_000);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60
    )
}

/// "há 2m14s" since a Unix timestamp ("—" when unknown).
#[must_use]
pub fn since(unix: i64) -> String {
    if unix <= 0 {
        return "—".into();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!(
        "há {}",
        human(now.saturating_sub(u64::try_from(unix).unwrap_or(0)))
    )
}

#[must_use]
pub fn human(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{}s", s / 60, s % 60),
        s if s < 86_400 => format!("{}h{}m", s / 3600, (s % 3600) / 60),
        s => format!("{}d{}h", s / 86_400, (s % 86_400) / 3600),
    }
}

#[must_use]
pub fn client_ip(raw: &[u8]) -> String {
    match raw.len() {
        4 => <[u8; 4]>::try_from(raw)
            .map(|a| std::net::IpAddr::from(a).to_string())
            .unwrap_or_default(),
        16 => <[u8; 16]>::try_from(raw)
            .map(|a| std::net::IpAddr::from(a).to_string())
            .unwrap_or_default(),
        _ => "-".into(),
    }
}
