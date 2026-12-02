//! `magic-dns-tui` (docs/04 §3): htop/k9s-style view of the local daemon over its admin API.
//! Tabs: [1] Overview [2] Zones [3] Replication [4] Incidents [5] Query Logs [6] Filters.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use clap::Parser;
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use magic_dns_cli::local::{self, Target};
use magic_dns_proto::v1::admin_service_client::AdminServiceClient;
use magic_dns_proto::v1::{
    CacheFlushRequest, FilterStatsRequest, FilterStatsResponse, ForceSyncRequest,
    ListRecordsRequest, ListZonesRequest, LocalRecord, QueryLog, StatusResponse,
    StreamQueryLogsRequest, StreamStatsRequest, ZoneSummary,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Sparkline, Table, Tabs,
    Wrap,
};
use ratatui::{DefaultTerminal, Frame};
use tonic::transport::Channel;

const TABS: [&str; 6] = [
    "[1] Overview",
    "[2] Zonas",
    "[3] Replicação",
    "[4] Falhas",
    "[5] Query Logs",
    "[6] Filtros",
];
const HISTORY: usize = 120;
/// Query log lines kept on screen.
const LOG_LINES: usize = 500;

#[derive(Debug, Parser)]
#[command(name = "magic-dns-tui", version, about = "MagicDNS terminal UI")]
struct Args {
    /// Daemon Unix socket (default /run/magic-dns/daemon.sock).
    #[arg(long)]
    socket: Option<String>,
    /// Daemon admin API over loopback TCP (e.g. 127.0.0.1:5380).
    #[arg(long, env = "MAGICDNS_ADMIN")]
    admin: Option<String>,
    /// Refresh interval in milliseconds.
    #[arg(long, default_value_t = 250)]
    interval_ms: u32,
}

#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent UI toggles
struct App {
    tab: usize,
    status: Option<StatusResponse>,
    last_queries: Option<u64>,
    qps: VecDeque<u64>,
    interval_ms: u32,
    zones: Vec<ZoneSummary>,
    zone_state: ListState,
    records: Vec<LocalRecord>,
    message: String,
    help: bool,
    logs: VecDeque<QueryLog>,
    logs_paused: bool,
    logs_blocked_only: bool,
    logs_errors_only: bool,
    logs_note: String,
    filters: Option<FilterStatsResponse>,
}

impl App {
    fn on_log(&mut self, log: QueryLog) {
        if self.logs_paused {
            return;
        }
        if self.logs.len() == LOG_LINES {
            self.logs.pop_back();
        }
        self.logs.push_front(log);
    }
}

impl App {
    fn on_status(&mut self, s: StatusResponse) {
        let queries = s.counters.as_ref().map_or(0, |c| c.queries);
        if let Some(last) = self.last_queries {
            let per_sec = queries.saturating_sub(last) * 1000 / u64::from(self.interval_ms.max(1));
            if self.qps.len() == HISTORY {
                self.qps.pop_front();
            }
            self.qps.push_back(per_sec);
        }
        self.last_queries = Some(queries);
        self.status = Some(s);
    }

    fn current_qps(&self) -> u64 {
        self.qps.back().copied().unwrap_or(0)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let target = Target::resolve(args.admin.clone(), args.socket.clone());
    let client = local::connect(&target)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let mut terminal = ratatui::init();
    let result = run(&mut terminal, &target, client, args.interval_ms).await;
    ratatui::restore();
    result
}

async fn run(
    terminal: &mut DefaultTerminal,
    target: &Target,
    mut client: AdminServiceClient<Channel>,
    interval_ms: u32,
) -> anyhow::Result<()> {
    let mut app = App {
        interval_ms: interval_ms.max(100),
        ..App::default()
    };
    let mut stats = client
        .stream_stats(StreamStatsRequest {
            interval_ms: app.interval_ms,
        })
        .await
        .context("stats stream")?
        .into_inner();
    refresh_zones(&mut client, &mut app).await;
    let mut logs = open_logs(&mut client, &mut app).await;
    let mut events = EventStream::new();

    loop {
        terminal.draw(|f| draw(f, &mut app))?;
        tokio::select! {
            item = stats.next() => if let Some(Ok(s)) = item {
                app.on_status(s);
            } else {
                // Daemon restarted or went away: back off and reconnect instead of spinning.
                "daemon indisponível — reconectando…".clone_into(&mut app.message);
                terminal.draw(|f| draw(f, &mut app))?;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if let Ok(mut fresh) = local::connect(target).await {
                    if let Ok(stream) = fresh.stream_stats(StreamStatsRequest { interval_ms: app.interval_ms }).await {
                        stats = stream.into_inner();
                        client = fresh;
                        app.message.clear();
                        refresh_zones(&mut client, &mut app).await;
                        logs = open_logs(&mut client, &mut app).await;
                    }
                }
            },
            item = async {
                match &mut logs {
                    Some(stream) => stream.next().await,
                    None => std::future::pending().await,
                }
            } => match item {
                Some(Ok(log)) => app.on_log(log),
                _ => logs = None, // daemon restart: reopened with the stats stream
            },
            Some(Ok(event)) = events.next() => {
                if let Event::Key(key) = event {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc if !app.help => return Ok(()),
                        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
                        KeyCode::Esc | KeyCode::F(1) => app.help = !app.help,
                        KeyCode::Char(c @ '1'..='6') => app.tab = usize::from(c as u8 - b'1'),
                        KeyCode::Tab => app.tab = (app.tab + 1) % TABS.len(),
                        KeyCode::BackTab => app.tab = (app.tab + TABS.len() - 1) % TABS.len(),
                        KeyCode::Down | KeyCode::Char('j') => select(&mut app, 1),
                        KeyCode::Up | KeyCode::Char('k') => select(&mut app, -1),
                        KeyCode::Enter => load_records(&mut client, &mut app).await,
                        KeyCode::F(5) => {
                            app.message = match client.force_sync(ForceSyncRequest { full_snapshot: false }).await {
                                Ok(r) if r.get_ref().accepted => "sincronização solicitada".into(),
                                Ok(_) => "nó não registrado no Control Plane".into(),
                                Err(e) => e.message().to_owned(),
                            };
                            refresh_zones(&mut client, &mut app).await;
                        }
                        KeyCode::F(6) => {
                            app.message = match client.cache_flush(CacheFlushRequest { domain: String::new() }).await {
                                Ok(r) => format!("cache limpo ({} entradas)", r.get_ref().entries_removed),
                                Err(e) => e.message().to_owned(),
                            };
                        }
                        KeyCode::Char('r') => refresh_zones(&mut client, &mut app).await,
                        KeyCode::Char(' ') if app.tab == 4 => app.logs_paused = !app.logs_paused,
                        KeyCode::Char('b') if app.tab == 4 => app.logs_blocked_only = !app.logs_blocked_only,
                        KeyCode::Char('e') if app.tab == 4 => app.logs_errors_only = !app.logs_errors_only,
                        _ => {}
                    }
                }
            }
        }
    }
}

fn select(app: &mut App, delta: isize) {
    if app.zones.is_empty() {
        return;
    }
    let last = app.zones.len() - 1;
    let current = app.zone_state.selected().unwrap_or(0);
    let next = current.saturating_add_signed(delta).min(last);
    app.zone_state.select(Some(next));
}

async fn open_logs(
    client: &mut AdminServiceClient<Channel>,
    app: &mut App,
) -> Option<tonic::Streaming<QueryLog>> {
    match client
        .stream_query_logs(StreamQueryLogsRequest::default())
        .await
    {
        Ok(stream) => {
            app.logs_note.clear();
            Some(stream.into_inner())
        }
        Err(e) => {
            e.message().clone_into(&mut app.logs_note);
            None
        }
    }
}

async fn refresh_zones(client: &mut AdminServiceClient<Channel>, app: &mut App) {
    app.filters = client
        .filter_stats(FilterStatsRequest {})
        .await
        .ok()
        .map(tonic::Response::into_inner);
    match client.list_zones(ListZonesRequest::default()).await {
        Ok(r) => {
            app.zones = r.into_inner().zones;
            if app.zone_state.selected().is_none() && !app.zones.is_empty() {
                app.zone_state.select(Some(0));
            }
        }
        Err(e) => e.message().clone_into(&mut app.message),
    }
}

async fn load_records(client: &mut AdminServiceClient<Channel>, app: &mut App) {
    let Some(zone) = app.zone_state.selected().and_then(|i| app.zones.get(i)) else {
        return;
    };
    let request = ListRecordsRequest {
        zone: zone.name.clone(),
        r#type: String::new(),
        view: zone.view,
        ..Default::default()
    };
    match client.list_records(request).await {
        Ok(r) => app.records = r.into_inner().records,
        Err(e) => e.message().clone_into(&mut app.message),
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);

    f.render_widget(Paragraph::new(header(app)), rows[0]);
    f.render_widget(
        Tabs::new(TABS)
            .select(app.tab)
            .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        rows[1],
    );
    match app.tab {
        0 => overview(f, app, rows[2]),
        1 => zones(f, app, rows[2]),
        2 => replication(f, app, rows[2]),
        3 => placeholder(
            f,
            rows[2],
            TABS[3],
            "O Incident Center fica no Control Plane: use a Web ou `magic-dns-cli --remote <url> incident list`.",
        ),
        4 => query_logs(f, app, rows[2]),
        _ => filters(f, app, rows[2]),
    }
    let footer = if app.message.is_empty() {
        "[F1] Ajuda  [F5] Forçar sync  [F6] Flush cache  [r] Recarregar  [Enter] Registros  [q] Sair".to_string()
    } else {
        app.message.clone()
    };
    f.render_widget(Paragraph::new(footer).dark_gray(), rows[3]);
    if app.help {
        help(f, area);
    }
}

fn header(app: &App) -> Line<'static> {
    let Some(s) = &app.status else {
        return Line::from(" MAGIC-DNS | conectando…");
    };
    let dot = if s.node_id.is_empty() || s.nats_connected {
        Span::raw(" ● ").green()
    } else {
        Span::raw(" ● ").yellow()
    };
    Line::from(vec![
        dot,
        Span::raw(format!("MAGIC-DNS v{} | ", s.version)).bold(),
        Span::raw(if s.node_id.is_empty() {
            "nó não registrado".to_string()
        } else {
            format!("nó {}", s.node_id)
        }),
        Span::raw(format!(
            " | QPS: {} | Zonas: {} | Uptime: {}",
            app.current_qps(),
            s.zones,
            human(s.uptime_seconds)
        )),
    ])
}

fn overview(f: &mut Frame, app: &App, area: Rect) {
    let narrow = area.width < 80;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(if narrow {
            vec![Constraint::Percentage(100)]
        } else {
            vec![Constraint::Length(32), Constraint::Min(30)]
        })
        .split(area);
    let c = app
        .status
        .as_ref()
        .and_then(|s| s.counters)
        .unwrap_or_default();
    let line = |k: &str, v: u64, color: Color| {
        Row::new(vec![
            Cell::from(k.to_string()),
            Cell::from(v.to_string()).fg(color),
        ])
    };
    let table = Table::new(
        vec![
            line("Consultas", c.queries, Color::White),
            line("UDP", c.udp, Color::White),
            line("TCP", c.tcp, Color::White),
            line("IPv4", c.ipv4, Color::White),
            line("IPv6", c.ipv6, Color::Cyan),
            line("NOERROR", c.noerror, Color::Green),
            line("NXDOMAIN", c.nxdomain, Color::Yellow),
            line("REFUSED", c.refused, Color::Yellow),
            line("SERVFAIL", c.servfail, Color::Red),
            line("FORMERR", c.formerr, Color::Red),
            line("Truncadas (TC)", c.truncated, Color::White),
            line("Descartadas", c.dropped, Color::DarkGray),
            line("Cache hit", c.cache_hits, Color::Green),
            line("Cache miss", c.cache_misses, Color::Yellow),
            line("Bloqueadas", c.blocked, Color::Red),
            line("Safe Search", c.rewritten, Color::Cyan),
        ],
        [Constraint::Length(16), Constraint::Min(8)],
    )
    .block(Block::default().borders(Borders::ALL).title(" Contadores "));
    f.render_widget(table, cols[0]);
    if !narrow {
        let data: Vec<u64> = app.qps.iter().copied().collect();
        let max = data.iter().copied().max().unwrap_or(0);
        let spark = Sparkline::default()
            .block(Block::default().borders(Borders::ALL).title(format!(
                " QPS tempo real (atual {}, pico {max}) ",
                app.current_qps()
            )))
            .data(&data)
            .style(Style::new().cyan());
        f.render_widget(spark, cols[1]);
    }
}

fn zones(f: &mut Frame, app: &mut App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(area);
    let items: Vec<ListItem> = app
        .zones
        .iter()
        .map(|z| {
            ListItem::new(format!(
                "{}  view {}  serial {}  ({} RRsets)",
                z.name, z.view, z.serial, z.rrsets
            ))
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Zonas locais (↑/↓, Enter) "),
        )
        .highlight_style(Style::new().reversed());
    f.render_stateful_widget(list, cols[0], &mut app.zone_state);
    let rows: Vec<Row> = app
        .records
        .iter()
        .map(|r| {
            Row::new(vec![
                r.name.clone(),
                r.ttl.to_string(),
                r.r#type.clone(),
                r.content.clone(),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Percentage(35),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Min(10),
        ],
    )
    .header(Row::new(vec!["NOME", "TTL", "TIPO", "CONTEÚDO"]).bold())
    .block(Block::default().borders(Borders::ALL).title(" Registros "));
    f.render_widget(table, cols[1]);
}

fn replication(f: &mut Frame, app: &App, area: Rect) {
    let Some(s) = &app.status else {
        return placeholder(f, area, "Replicação", "conectando…");
    };
    let last = if s.last_sync_unix == 0 {
        "nunca".to_string()
    } else {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        format!(
            "há {}",
            human(now.saturating_sub(u64::try_from(s.last_sync_unix).unwrap_or(0)))
        )
    };
    let mut lines = vec![
        Line::from(format!(
            "Nó: {}",
            if s.node_id.is_empty() {
                "não registrado (magic-dnsd --register <token>)"
            } else {
                &s.node_id
            }
        )),
        Line::from(vec![
            Span::raw("NATS: "),
            if s.nats_connected {
                Span::raw("conectado (deltas em tempo real)").green()
            } else {
                Span::raw("desconectado (polling)").yellow()
            },
        ]),
        Line::from(format!("Última sincronização: {last}")),
        Line::from(format!("Escutando: {}", s.listen.join(", "))),
        Line::from(""),
        Line::from("Zonas e seriais locais:").bold(),
    ];
    lines.extend(
        app.zones
            .iter()
            .map(|z| Line::from(format!("  {:<40} {}", z.name, z.serial))),
    );
    f.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Replicação (F5 força sync) "),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn placeholder(f: &mut Frame, area: Rect, title: &str, text: &str) {
    f.render_widget(
        Paragraph::new(text.to_string()).dark_gray().block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {title} ")),
        ),
        area,
    );
}

fn help(f: &mut Frame, area: Rect) {
    let w = 60.min(area.width);
    let h = 13.min(area.height);
    let popup = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    let text = vec![
        Line::from("1–6 / Tab / Shift+Tab  alterna abas"),
        Line::from("j/k ou ↑/↓             move a seleção"),
        Line::from("Enter                  registros da zona"),
        Line::from("F5                     força sincronização"),
        Line::from("F6                     limpa o cache"),
        Line::from("r                      recarrega zonas"),
        Line::from("F1 / Esc               fecha esta ajuda"),
        Line::from("q / Ctrl+C             sair"),
    ];
    f.render_widget(Clear, popup);
    f.render_widget(
        Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(" Ajuda ")),
        popup,
    );
}

fn human(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{}s", s / 60, s % 60),
        s if s < 86_400 => format!("{}h{}m", s / 3600, (s % 3600) / 60),
        s => format!("{}d{}h", s / 86_400, (s % 86_400) / 3600),
    }
}

fn query_logs(f: &mut Frame, app: &App, area: Rect) {
    let title = format!(
        " Query Logs {} {}{} ",
        if app.logs_paused {
            "[PAUSADO]"
        } else {
            "[AO VIVO]"
        },
        if app.logs_blocked_only {
            "[só bloqueadas] "
        } else {
            ""
        },
        if app.logs_errors_only {
            "[só erros]"
        } else {
            ""
        },
    );
    if !app.logs_note.is_empty() {
        placeholder(f, area, "[5] Query Logs", &app.logs_note);
        return;
    }
    let rows = app
        .logs
        .iter()
        .filter(|l| !app.logs_blocked_only || l.source == "blocked")
        .filter(|l| !app.logs_errors_only || !matches!(l.rcode.as_str(), "NOERROR" | "NXDOMAIN"))
        .take(usize::from(area.height))
        .map(|l| {
            let color = match (l.source.as_str(), l.rcode.as_str()) {
                ("blocked", _) => Color::Red,
                (_, "SERVFAIL") => Color::Yellow,
                ("cache", _) => Color::Green,
                _ => Color::White,
            };
            let secs = l.logged_at_us / 1_000_000;
            let time = format!(
                "{:02}:{:02}:{:02}",
                secs / 3600 % 24,
                secs / 60 % 60,
                secs % 60
            );
            Row::new(vec![
                Cell::from(time),
                Cell::from(client_ip(&l.client_ip)),
                Cell::from(l.qtype.clone()),
                Cell::from(l.qname.clone()),
                Cell::from(l.rcode.clone()),
                Cell::from(l.source.to_uppercase()),
                Cell::from(format!("{}µs", l.latency_us)),
            ])
            .fg(color)
        });
    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(22),
            Constraint::Length(6),
            Constraint::Min(20),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(9),
        ],
    )
    .header(
        Row::new(vec![
            "HORA (UTC)",
            "CLIENTE",
            "TIPO",
            "QNAME",
            "RCODE",
            "ORIGEM",
            "LAT",
        ])
        .bold(),
    )
    .block(Block::default().borders(Borders::ALL).title(title));
    f.render_widget(table, area);
}

fn client_ip(raw: &[u8]) -> String {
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

fn filters(f: &mut Frame, app: &App, area: Rect) {
    let Some(s) = &app.filters else {
        placeholder(
            f,
            area,
            "[6] Filtros",
            "Sem dados de filtragem ([r] recarrega).",
        );
        return;
    };
    let mut lines = vec![
        Line::from(format!(
            "Revisão do bundle: {}   Políticas: {}",
            s.revision, s.policies
        )),
        Line::from(format!(
            "Bloqueadas: {}   Safe Search: {}",
            s.blocked, s.rewritten
        )),
        Line::from(""),
        Line::from("Blocklists:").bold(),
    ];
    lines.extend(s.blocklists.iter().map(|l| {
        Line::from(format!(
            "  {}  {} entradas  sha256 {}",
            l.id,
            l.entries,
            &l.sha256[..l.sha256.len().min(12)]
        ))
    }));
    if !s.warnings.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from("Avisos (regras ignoradas):").yellow());
        lines.extend(s.warnings.iter().map(|w| Line::from(format!("  {w}"))));
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Filtros ")),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qps_is_derived_from_counter_deltas() {
        let mut app = App {
            interval_ms: 500,
            ..App::default()
        };
        let status = |q| StatusResponse {
            counters: Some(magic_dns_proto::v1::Counters {
                queries: q,
                ..Default::default()
            }),
            ..Default::default()
        };
        app.on_status(status(100));
        app.on_status(status(150));
        assert_eq!(app.current_qps(), 100);
        assert_eq!(human(3725), "1h2m");
    }
}
