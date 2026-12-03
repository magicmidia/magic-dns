use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use magic_dns_proto::v1::{
    Counters, NodeAlert, NodeMetrics, QueryLog, ReplicationLink, StatusResponse, ZoneSummary,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

use crate::app::{Action, App, INCIDENTS};
use crate::remote::Api;
use crate::ui;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render(app: &App, w: u16, h: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("terminal");
    terminal.draw(|f| ui::draw(f, app)).expect("draw");
    let buf = terminal.backend().buffer();
    (0..h)
        .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

fn status(ipv4: u64) -> StatusResponse {
    StatusResponse {
        version: "0.13.0".into(),
        node_id: "01JNODE0000000000000000000".into(),
        counters: Some(Counters {
            queries: ipv4,
            ipv4,
            cache_hits: 9,
            cache_misses: 1,
            ..Counters::default()
        }),
        metrics: Some(NodeMetrics {
            rss_bytes: 94 << 20,
            latency_p50_us: 140,
            latency_p99_us: 680,
            io_backend: "io_uring".into(),
            ..NodeMetrics::default()
        }),
        // What alerts::evaluate raises when every upstream stops answering.
        alerts: vec![NodeAlert {
            kind: "upstream_down".into(),
            severity: "crit".into(),
            subject: "1.1.1.1:53".into(),
            message: "sem resposta".into(),
            since_unix: 0,
        }],
        links: vec![ReplicationLink {
            peer: "gateway".into(),
            transport: "grpc".into(),
            state: "ok".into(),
            serial: 2_026_111_904,
            ..ReplicationLink::default()
        }],
        ..StatusResponse::default()
    }
}

#[test]
fn qps_is_derived_from_counter_deltas() {
    let mut app = App {
        interval_ms: 500,
        ..App::default()
    };
    app.on_status(status(100));
    app.on_status(status(150));
    assert!((app.current_qps() - 100.0).abs() < f64::EPSILON);
    assert_eq!(crate::app::human(3725), "1h2m");
}

#[test]
fn overview_follows_the_wireframe_wide_and_narrow() {
    let mut app = App {
        interval_ms: 500,
        ..App::default()
    };
    app.on_status(status(10));
    let wide = render(&app, 120, 30);
    for want in [
        "[CRIT] upstream_down 1.1.1.1:53",
        "REPLICAÇÃO DO CLUSTER",
        "gateway (GRPC)",
        "QPS TEMPO REAL",
        "p50: 140µs | p99: 680µs",
        "Cache: 90.0%",
        "RAM: 94MB",
        "[1] Ovr*",
        "IO: uring",
    ] {
        assert!(wide.contains(want), "missing {want:?} in\n{wide}");
    }
    let narrow = render(&app, 70, 24);
    assert!(narrow.contains("upstream_down"), "{narrow}");
    assert!(narrow.contains("p99: 680µs"), "{narrow}");
    assert!(!narrow.contains("REPLICAÇÃO"), "{narrow}");
    assert!(!narrow.contains("QPS TEMPO REAL"), "{narrow}");
}

#[test]
fn regex_search_filters_and_an_invalid_one_turns_red_without_filtering() {
    let zone = |name: &str| ZoneSummary {
        name: name.into(),
        ..ZoneSummary::default()
    };
    let mut app = App {
        zones: vec![zone("corp.test."), zone("lab.test.")],
        ..App::default()
    };
    app.on_key(key(KeyCode::Char('2')));
    app.on_key(key(KeyCode::Char('/')));
    for c in "^CORP".chars() {
        app.on_key(key(KeyCode::Char(c)));
    }
    assert_eq!(app.visible_zones().len(), 1);
    app.on_key(key(KeyCode::Char('(')));
    assert!(app.search.invalid());
    assert_eq!(app.visible_zones().len(), 2);
    assert!(render(&app, 100, 20).contains("/^CORP("));
    app.on_key(key(KeyCode::Esc));
    assert!(!app.search.active());
    assert_eq!(app.visible_zones().len(), 2);
}

#[test]
fn enter_inspects_a_log_line_and_f2_is_remote_only() {
    let mut app = App::default();
    app.on_key(key(KeyCode::Char('5')));
    app.on_log(QueryLog {
        qname: "ads.example.".into(),
        qtype: "A".into(),
        rcode: "NOERROR".into(),
        source: "blocked".into(),
        matched_rule: "||ads.example^".into(),
        answers: vec!["0.0.0.0".into()],
        ..QueryLog::default()
    });
    assert_eq!(app.on_key(key(KeyCode::Enter)), None);
    let screen = render(&app, 100, 30);
    for want in ["A ads.example.", "Regra:       ||ads.example^", "0.0.0.0"] {
        assert!(screen.contains(want), "missing {want:?} in\n{screen}");
    }
    app.on_key(key(KeyCode::Esc));
    assert!(app.modal.is_none());

    app.on_status(status(1));
    app.on_key(key(KeyCode::Char('4')));
    assert_eq!(app.on_key(key(KeyCode::F(2))), None);
    assert!(app.message.contains("--remote"));
}

/// Fake API: one incident; ACK answers 403 to the read-only token.
async fn fake_api() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 16 << 10];
            let mut n = 0;
            let head = loop {
                let Ok(read) = stream.read(&mut buf[n..]).await else {
                    return;
                };
                n += read;
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                if read == 0 || text.contains("\r\n\r\n") {
                    break text;
                }
            };
            let line = head.lines().next().unwrap_or_default().to_owned();
            let read_only = head.to_ascii_lowercase().contains("bearer ro\r\n");
            let incident = |status: &str| {
                format!(
                    r#"{{"id":"01INC","severity":"crit","title":"Heartbeat perdido: ns3","status":"{status}","created_at":"2026-11-20T10:00:00Z"}}"#
                )
            };
            let (code, body) = if line.starts_with("POST /api/v1/incidents/01INC/ack") {
                if read_only {
                    (
                        "403 Forbidden",
                        r#"{"message":"Invalid ability provided."}"#.to_owned(),
                    )
                } else {
                    (
                        "200 OK",
                        format!(r#"{{"data":{}}}"#, incident("acknowledged")),
                    )
                }
            } else {
                (
                    "200 OK",
                    format!(r#"{{"data":[{}],"meta":{{}}}}"#, incident("open")),
                )
            };
            let response = format!(
                "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    url
}

#[tokio::test]
async fn remote_f2_acks_and_a_token_without_incidents_write_shows_the_error() {
    let url = fake_api().await;
    let api = |token: &str| Api {
        remote: magic_dns_cli::remote::Remote::new(&url, token.into()).expect("client"),
        node: None,
    };
    let mut app = App {
        remote: true,
        tab: INCIDENTS,
        ..App::default()
    };
    let writer = api("rw");
    (writer.incidents().await)(&mut app);
    assert_eq!(app.incidents[0].status, "open");

    let action = app.on_key(key(KeyCode::F(2))).expect("ack action");
    assert_eq!(action, Action::Ack("01INC".into()));
    (writer.run(action.clone()).await)(&mut app);
    assert_eq!(app.incidents[0].status, "acknowledged");

    (api("ro").run(action).await)(&mut app);
    assert!(app.errors["ack"].contains("incidents:write"));
    assert_eq!(app.on_key(key(KeyCode::Down)), None, "keeps running");
    assert!(render(&app, 120, 20).contains("incidents:write"));
}
