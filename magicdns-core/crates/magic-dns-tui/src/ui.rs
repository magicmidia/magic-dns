//! Rendering (docs/04 §3.2–3.4): header, left rail, one view per tab, footer, popups.

use std::time::{SystemTime, UNIX_EPOCH};

use magic_dns_proto::v1::ReplicationLink;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Axis, Block, Borders, Cell, Chart, Clear, Dataset, GraphType, List, ListItem, ListState,
    Paragraph, Row, Table, TableState, Wrap,
};

use crate::app::{
    App, INCIDENTS, LOGS, OVERVIEW, REPLICATION, TABS, ZONES, client_ip, clock, human,
};

/// Below this width the replication panel and the QPS chart are hidden (docs/04 §3.4).
const NARROW: u16 = 80;

pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    let band = u16::from(!app.errors.is_empty());
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(band),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);
    f.render_widget(Paragraph::new(header(app)), rows[0]);
    if band == 1 {
        let text: Vec<&str> = app.errors.values().map(String::as_str).collect();
        f.render_widget(
            Paragraph::new(format!(" ✖ {}", text.join(" · ")))
                .style(Style::new().fg(Color::White).bg(Color::Red)),
            rows[1],
        );
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(12), Constraint::Min(20)])
        .split(rows[2]);
    rail(f, app, cols[0]);
    let body = cols[1];
    match app.tab {
        OVERVIEW => overview(f, app, body, area.width < NARROW),
        ZONES => zones(f, app, body),
        REPLICATION => replication(f, app, body),
        INCIDENTS => incidents(f, app, body),
        LOGS => query_logs(f, app, body),
        _ => filters(f, app, body),
    }
    f.render_widget(footer(app), rows[3]);
    if let Some((title, lines)) = &app.modal {
        popup(f, area, title, lines.iter().map(|l| Line::from(l.as_str())));
    } else if app.help {
        popup(f, area, "Ajuda", HELP.iter().map(|l| Line::from(*l)));
    }
}

const HELP: [&str; 13] = [
    "1–6                    alterna abas",
    "Tab / Shift+Tab        alterna painéis da aba",
    "j/k ou ↑/↓             move a seleção",
    "Enter                  registros / inspetor / timeline",
    "/                      busca regex (Esc limpa)",
    "F2                     ACK do alerta (modo remoto)",
    "F5                     força sincronização",
    "F6                     limpa o cache",
    "r                      recarrega",
    "Space / b / e          logs: pausa, só bloqueadas, só erros",
    "Esc                    limpa filtro, fecha janela",
    "F1                     esta ajuda",
    "q / Ctrl+C             sair",
];

fn focus(app: &App, panel: usize) -> Style {
    if app.panel == panel {
        Style::new().fg(Color::Cyan)
    } else {
        Style::new()
    }
}

fn panel_block(app: &App, panel: usize, title: String) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(focus(app, panel))
        .title(title)
}

fn header(app: &App) -> Line<'static> {
    let Some(s) = &app.status else {
        return Line::from(" MAGIC-DNS | conectando…");
    };
    let open = |sev: &str| {
        app.incidents
            .iter()
            .any(|i| i.severity == sev && i.status != "resolved")
    };
    let dot = if open("crit") {
        Span::raw(" ● ").red()
    } else if open("warn") || (!app.remote && !s.node_id.is_empty() && !s.nats_connected) {
        Span::raw(" ● ").yellow()
    } else {
        Span::raw(" ● ").green()
    };
    let node = if app.remote {
        s.node_id.clone()
    } else if s.node_id.is_empty() {
        "nó não registrado".into()
    } else {
        format!("nó {}", short(&s.node_id))
    };
    let cluster = if s.cluster_id.is_empty() {
        String::new()
    } else {
        format!(" (cluster {})", short(&s.cluster_id))
    };
    let m = s.metrics.clone().unwrap_or_default();
    let cache = app
        .cache_pct
        .map_or_else(|| "—".into(), |p| format!("{p:.1}%"));
    let ram = if m.rss_bytes == 0 {
        "—".into()
    } else {
        format!("{}MB", m.rss_bytes >> 20)
    };
    Line::from(vec![
        dot,
        Span::raw(format!("MAGIC-DNS v{} | ", s.version)).bold(),
        Span::raw(format!(
            "{node}{cluster} | QPS: {} | Cache: {cache} | RAM: {ram} | Up: {}",
            si(app.current_qps()),
            uptime(s.uptime_seconds)
        )),
    ])
}

/// 266400 → "3d 2h"; 0 (unknown) → "—".
fn uptime(secs: u64) -> String {
    match secs {
        0 => "—".into(),
        s if s >= 86_400 => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
        s if s >= 3600 => format!("{}h {}m", s / 3600, s % 3600 / 60),
        s => format!("{}m", s / 60),
    }
}

/// First 8 characters of an id (ULIDs are 26).
fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// 42800 → "42.8k".
fn si(v: f64) -> String {
    if v >= 1000.0 {
        format!("{:.1}k", v / 1000.0)
    } else {
        format!("{v:.0}")
    }
}

fn rail(f: &mut Frame, app: &App, area: Rect) {
    let m = app
        .status
        .as_ref()
        .and_then(|s| s.metrics.clone())
        .unwrap_or_default();
    let mut lines: Vec<Line> = TABS
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let text = format!("[{}] {name}{}", i + 1, if i == app.tab { "*" } else { "" });
            if i == app.tab {
                Line::from(text).cyan().bold()
            } else {
                Line::from(text)
            }
        })
        .collect();
    let io = if m.io_backend.is_empty() {
        "—".to_string()
    } else {
        m.io_backend.trim_start_matches("io_").to_string()
    };
    lines.extend([
        Line::from("──────────").dark_gray(),
        Line::from(format!("CPU: {:.0}%", m.cpu_percent)),
        Line::from(format!("IO: {io}")),
        Line::from(format!("v4: {}", si(*app.qps_v4.back().unwrap_or(&0.0)))),
        Line::from(format!("v6: {}", si(*app.qps_v6.back().unwrap_or(&0.0)))).cyan(),
        Line::from(format!("Blk: {:.0}%", m.blocked_percent)),
    ]);
    f.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::RIGHT)),
        area,
    );
}

fn severity_color(severity: &str) -> Color {
    match severity {
        "crit" => Color::Red,
        "warn" => Color::Yellow,
        _ => Color::White,
    }
}

fn overview(f: &mut Frame, app: &App, area: Rect, narrow: bool) {
    let shown = app
        .incidents
        .iter()
        .filter(|i| i.status != "resolved")
        .count();
    let alerts_height = u16::try_from(shown).unwrap_or(u16::MAX).clamp(1, 6) + 2;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(alerts_height), Constraint::Min(4)])
        .split(area);
    alerts(f, app, rows[0], shown);
    if narrow {
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(1)])
            .split(rows[1]);
        counters(f, app, parts[0]);
        f.render_widget(Paragraph::new(latency(app)), parts[1]);
        return;
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);
    let mut text: Vec<Line> = app
        .status
        .iter()
        .flat_map(|s| s.links.iter().flat_map(link_lines))
        .collect();
    if text.is_empty() {
        text.push(Line::from("sem links de replicação").dark_gray());
    }
    f.render_widget(
        Paragraph::new(text).block(panel_block(app, 1, " REPLICAÇÃO DO CLUSTER ".into())),
        cols[0],
    );
    qps_chart(f, app, cols[1]);
}

fn alerts(f: &mut Frame, app: &App, area: Rect, open: usize) {
    let title = format!(
        " ALERTAS ATIVOS ({}) — {open} abertos ",
        if app.remote { "Incident Center" } else { "nó" }
    );
    let block = panel_block(app, 0, title);
    let items: Vec<ListItem> = app
        .incidents
        .iter()
        .filter(|i| i.status != "resolved")
        .map(|i| {
            ListItem::new(format!(
                "[{}] {} ({})",
                i.severity.to_uppercase(),
                i.title,
                i.since
            ))
            .fg(severity_color(&i.severity))
        })
        .collect();
    if items.is_empty() {
        f.render_widget(
            Paragraph::new("Nenhum alerta ativo").green().block(block),
            area,
        );
        return;
    }
    let mut state = ListState::default().with_selected(Some(app.incident_sel.min(open - 1)));
    f.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_symbol("> ")
            .highlight_style(Style::new().add_modifier(Modifier::BOLD)),
        area,
        &mut state,
    );
}

/// Two lines per link: `peer (TRANSPORT) [████░░░░] 92%` and lag / serial / detail.
fn link_lines(l: &ReplicationLink) -> [Line<'static>; 2] {
    let (filled, label, color) = match l.state.as_str() {
        "ok" => (8, "100%".to_string(), Color::Green),
        "lagging" => {
            // shortcut: a lag-to-percent heuristic (−1% per 60 ms, floor 10%) until the gateway reports progress.
            let pct = 100 - (l.lag_ms / 60).clamp(1, 90);
            (pct * 8 / 100, format!("{pct}%"), Color::Yellow)
        }
        "error" => (0, "ERR".to_string(), Color::Red),
        _ => (0, "idle".to_string(), Color::DarkGray),
    };
    let filled = usize::try_from(filled).unwrap_or(8);
    let zone = if l.zone.is_empty() {
        String::new()
    } else {
        format!("{} ", l.zone)
    };
    let first = Line::from(vec![
        Span::raw(format!(
            "{zone}{} ({}) ",
            l.peer,
            l.transport.to_uppercase()
        )),
        Span::raw(format!(
            "[{}{}] {label}",
            "█".repeat(filled),
            "░".repeat(8 - filled)
        ))
        .fg(color),
    ]);
    let detail = if l.detail.is_empty() {
        String::new()
    } else {
        format!(" | {}", l.detail)
    };
    let second = if l.state == "error" {
        Line::from(format!("  {}", l.detail)).red()
    } else {
        Line::from(format!(
            "  Lag: {}ms | Serial: {}{detail}",
            l.lag_ms, l.serial
        ))
        .dark_gray()
    };
    [first, second]
}

fn latency(app: &App) -> Line<'static> {
    let m = app
        .status
        .as_ref()
        .and_then(|s| s.metrics.clone())
        .unwrap_or_default();
    Line::from(format!(
        " p50: {}µs | p99: {}µs | Drop: {:.1}% ",
        m.latency_p50_us, m.latency_p99_us, m.drop_percent
    ))
}

fn qps_chart(f: &mut Frame, app: &App, area: Rect) {
    let points = |series: &std::collections::VecDeque<f64>| -> Vec<(f64, f64)> {
        series
            .iter()
            .enumerate()
            .map(|(i, v)| (f64::from(u32::try_from(i).unwrap_or(u32::MAX)), *v))
            .collect()
    };
    let (v4, v6) = (points(&app.qps_v4), points(&app.qps_v6));
    let max = v4.iter().chain(&v6).map(|p| p.1).fold(1.0_f64, f64::max);
    let datasets = vec![
        Dataset::default()
            .name("IPv4")
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(Style::new().fg(Color::White))
            .data(&v4),
        Dataset::default()
            .name("IPv6")
            .marker(Marker::Braille)
            .graph_type(GraphType::Line)
            .style(Style::new().fg(Color::Cyan))
            .data(&v6),
    ];
    let width = f64::from(u32::try_from(crate::app::HISTORY).unwrap_or(120));
    let chart = Chart::new(datasets)
        .block(
            panel_block(app, 2, " QPS TEMPO REAL (IPv4 / IPv6) ".into()).title_bottom(latency(app)),
        )
        .x_axis(Axis::default().bounds([0.0, width]))
        .y_axis(
            Axis::default()
                .bounds([0.0, max * 1.1])
                .labels([si(0.0), si(max / 2.0), si(max)]),
        );
    f.render_widget(chart, area);
}

fn counters(f: &mut Frame, app: &App, area: Rect) {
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
            line("NOERROR", c.noerror, Color::Green),
            line("NXDOMAIN", c.nxdomain, Color::Yellow),
            line("SERVFAIL", c.servfail, Color::Red),
            line("REFUSED", c.refused, Color::Yellow),
            line("Cache hit", c.cache_hits, Color::Green),
            line("Cache miss", c.cache_misses, Color::Yellow),
            line("Bloqueadas", c.blocked, Color::Red),
            line("Descartadas", c.dropped, Color::DarkGray),
        ],
        [Constraint::Length(14), Constraint::Min(8)],
    )
    .block(Block::default().borders(Borders::ALL).title(" Contadores "));
    f.render_widget(table, area);
}

fn zones(f: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(area);
    let visible = app.visible_zones();
    let items: Vec<ListItem> = visible
        .iter()
        .map(|z| {
            let view = if z.view_name.is_empty() {
                z.view.to_string()
            } else {
                z.view_name.clone()
            };
            ListItem::new(format!(
                "{}  {}  view {view}  serial {}  ({} RRsets)",
                z.name, z.r#type, z.serial, z.rrsets
            ))
        })
        .collect();
    let mut state = ListState::default()
        .with_selected((!visible.is_empty()).then(|| app.zone_sel.min(visible.len() - 1)));
    f.render_stateful_widget(
        List::new(items)
            .block(panel_block(
                app,
                0,
                format!(" Zonas ({}) — ↑/↓, Enter ", visible.len()),
            ))
            .highlight_style(Style::new().reversed()),
        cols[0],
        &mut state,
    );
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
    .block(panel_block(app, 1, " Registros ".into()));
    f.render_widget(table, cols[1]);
}

fn replication(f: &mut Frame, app: &App, area: Rect) {
    let Some(s) = &app.status else {
        return placeholder(f, area, "Replicação", "conectando…");
    };
    let mut lines = Vec::new();
    if !app.remote {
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
        lines.extend([
            Line::from(format!(
                "Nó: {}   Cluster: {}   Configuração: {} (rev. {})",
                if s.node_id.is_empty() {
                    "não registrado (magic-dnsd --register --token-stdin)"
                } else {
                    &s.node_id
                },
                if s.cluster_id.is_empty() {
                    "—"
                } else {
                    &s.cluster_id
                },
                s.config_source,
                s.config_revision
            )),
            Line::from(format!(
                "Última sincronização: {last}   Escutando: {}",
                s.listen.join(", ")
            )),
            Line::from(""),
        ]);
    }
    lines.push(Line::from("Links:").bold());
    for l in &s.links {
        if app.search.matches(&format!(
            "{} {} {} {} {}",
            l.peer, l.transport, l.state, l.zone, l.detail
        )) {
            lines.extend(link_lines(l));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from("Zonas e seriais:").bold());
    lines.extend(
        app.visible_zones()
            .iter()
            .map(|z| Line::from(format!("  {:<40} {}", z.name, z.serial))),
    );
    f.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Replicação & Nós (F5 força sync) "),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn incidents(f: &mut Frame, app: &App, area: Rect) {
    let visible = app.visible_incidents();
    let title = if app.remote {
        " Incident Center — Enter: timeline, F2: ACK "
    } else {
        " Falhas — alertas do nó (somente leitura; ACK com --remote) "
    };
    if visible.is_empty() {
        placeholder(f, area, title.trim(), "Nenhum alerta.");
        return;
    }
    let rows = visible.iter().map(|i| {
        let status_color = match i.status.as_str() {
            "open" | "ativo" => Color::Red,
            "acknowledged" => Color::Yellow,
            _ => Color::Green,
        };
        Row::new(vec![
            Cell::from(i.severity.to_uppercase()).fg(severity_color(&i.severity)),
            Cell::from(i.status.clone()).fg(status_color),
            Cell::from(i.since.clone()),
            Cell::from(i.title.clone()),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Length(13),
            Constraint::Length(12),
            Constraint::Min(20),
        ],
    )
    .header(Row::new(vec!["SEV", "ESTADO", "DESDE", "TÍTULO"]).bold())
    .row_highlight_style(Style::new().reversed())
    .block(Block::default().borders(Borders::ALL).title(title));
    let mut state =
        TableState::default().with_selected(Some(app.incident_sel.min(visible.len() - 1)));
    f.render_stateful_widget(table, area, &mut state);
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

fn popup<'a>(f: &mut Frame, area: Rect, title: &str, lines: impl Iterator<Item = Line<'a>>) {
    let lines: Vec<Line> = lines.collect();
    let w = 80.min(area.width.saturating_sub(4)).max(10);
    let h = u16::try_from(lines.len() + 2)
        .unwrap_or(u16::MAX)
        .min(area.height.saturating_sub(2))
        .max(3);
    let rect = Rect {
        x: area.x + area.width.saturating_sub(w) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w.min(area.width),
        height: h.min(area.height),
    };
    f.render_widget(Clear, rect);
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {title} ")),
        ),
        rect,
    );
}

fn footer(app: &App) -> Paragraph<'static> {
    if app.search.active() {
        let style = if app.search.invalid() {
            Style::new().fg(Color::White).bg(Color::Red)
        } else {
            Style::new().cyan()
        };
        let cursor = if app.search.editing { "▏" } else { "" };
        return Paragraph::new(Line::from(vec![
            Span::styled(format!("/{}{cursor}", app.search.input), style),
            Span::raw("  [Enter] aplica  [Esc] limpa").dark_gray(),
        ]));
    }
    if !app.message.is_empty() {
        return Paragraph::new(app.message.clone()).yellow();
    }
    let hints = if app.tab == LOGS {
        "[Space] Pausar  [/] Regex  [b] Só bloqueadas  [e] Só erros  [Enter] Inspecionar  [q] Sair"
    } else {
        "[F1] Ajuda  [F2] ACK  [F5] Forçar sync  [F6] Flush cache  [/] Filtrar  [Tab] Painel  [q] Sair"
    };
    Paragraph::new(hints).dark_gray()
}

fn query_logs(f: &mut Frame, app: &App, area: Rect) {
    if !app.logs_note.is_empty() {
        placeholder(f, area, "Query Logs", &app.logs_note);
        return;
    }
    let title = format!(
        " Query Logs {} {}{}",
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
            "[só erros] "
        } else {
            ""
        },
    );
    let visible = app.visible_logs();
    let rows = visible.iter().map(|l| {
        let color = match (l.source.as_str(), l.rcode.as_str()) {
            ("blocked", _) | (_, "SERVFAIL") => Color::Red,
            (_, "NXDOMAIN") | ("upstream", _) => Color::Yellow,
            ("cache", _) => Color::Cyan,
            _ => Color::White,
        };
        Row::new(vec![
            Cell::from(clock(l.logged_at_us)),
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
            "HORA", "CLIENTE", "TIPO", "QNAME", "RCODE", "ORIGEM", "LAT",
        ])
        .bold(),
    )
    .row_highlight_style(Style::new().reversed())
    .block(Block::default().borders(Borders::ALL).title(title));
    let mut state = TableState::default()
        .with_selected((!visible.is_empty()).then(|| app.log_sel.min(visible.len() - 1)));
    f.render_stateful_widget(table, area, &mut state);
}

fn filters(f: &mut Frame, app: &App, area: Rect) {
    let Some(s) = &app.filters else {
        placeholder(
            f,
            area,
            "Filtros",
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
    lines.extend(
        s.blocklists
            .iter()
            .map(|l| {
                format!(
                    "  {}  {} entradas  sha256 {}",
                    l.id,
                    l.entries,
                    &l.sha256[..l.sha256.len().min(12)]
                )
            })
            .filter(|l| app.search.matches(l))
            .map(Line::from),
    );
    if !s.warnings.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from("Avisos (regras ignoradas):").yellow());
        lines.extend(
            s.warnings
                .iter()
                .filter(|w| app.search.matches(w))
                .map(|w| Line::from(format!("  {w}"))),
        );
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Filtros ")),
        area,
    );
}
