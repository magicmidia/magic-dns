//! `magic-dns-tui` (docs/04 §3): htop/k9s-style view of the local daemon over its admin API, or of the
//! Control Plane with `--remote <url> --token <t> [--node <nome>]` (docs/16 B10).
//! Tabs: [1] Overview [2] Zones [3] Replication [4] Incidents [5] Query Logs [6] Filters.

mod app;
mod remote;
mod ui;

use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use crossterm::event::{Event, EventStream, KeyEventKind};
use futures_util::StreamExt;
use magic_dns_cli::local::{self, Target};
use magic_dns_proto::v1::admin_service_client::AdminServiceClient;
use magic_dns_proto::v1::{
    CacheFlushRequest, FilterStatsRequest, ForceSyncRequest, ListRecordsRequest, ListZonesRequest,
    QueryLog, StreamQueryLogsRequest, StreamStatsRequest, ZoneSummary,
};
use ratatui::DefaultTerminal;
use tonic::transport::Channel;

use crate::app::{Action, App};
use crate::remote::{Api, Patch};

#[derive(Debug, Parser)]
#[command(name = "magic-dns-tui", version, about = "MagicDNS terminal UI")]
struct Args {
    /// Daemon Unix socket (default /run/magic-dns/daemon.sock).
    #[arg(long)]
    socket: Option<String>,
    /// Daemon admin API over loopback TCP (e.g. 127.0.0.1:5380).
    #[arg(long, env = "MAGICDNS_ADMIN")]
    admin: Option<String>,
    /// Refresh interval in milliseconds (local mode).
    #[arg(long, default_value_t = 250)]
    interval_ms: u32,
    /// Control Plane URL: remote mode over the API v1 (e.g. `https://dns-ctrl.corp.local`).
    #[arg(long, env = "MAGICDNS_REMOTE")]
    remote: Option<String>,
    /// API token for remote mode.
    #[arg(long, env = "MAGICDNS_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// Remote mode: node shown in the Overview and targeted by F5/F6.
    #[arg(long, requires = "remote")]
    node: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if let Some(url) = &args.remote {
        let token = args
            .token
            .clone()
            .context("--remote exige --token (ou MAGICDNS_TOKEN)")?;
        let api = Api {
            remote: magic_dns_cli::remote::Remote::new(url, token)
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            node: args.node.clone(),
        };
        let mut terminal = ratatui::init();
        let result = run_remote(&mut terminal, api).await;
        ratatui::restore();
        return result;
    }
    let target = Target::resolve(args.admin.clone(), args.socket.clone());
    let client = local::connect(&target)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut terminal = ratatui::init();
    let result = run_local(&mut terminal, &target, client, args.interval_ms).await;
    ratatui::restore();
    result
}

/// Remote mode: pollers and key actions run as tasks and send [`Patch`]es back to this loop.
async fn run_remote(terminal: &mut DefaultTerminal, api: Api) -> anyhow::Result<()> {
    let mut app = App {
        remote: true,
        ..App::default()
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Patch>();
    {
        let (api, tx) = (api.clone(), tx.clone());
        tokio::spawn(async move {
            // The first tick fires at once: no separate initial load.
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tick.tick().await;
                let (overview, sync, incidents, zones, filters) = tokio::join!(
                    api.overview(),
                    api.sync_status(),
                    api.incidents(),
                    api.zones(),
                    api.filters()
                );
                if [overview, sync, incidents, zones, filters]
                    .into_iter()
                    .any(|p| tx.send(p).is_err())
                {
                    return;
                }
            }
        });
    }
    {
        let (api, tx) = (api.clone(), tx.clone());
        tokio::spawn(async move {
            let mut newest = 0;
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if tx.send(api.logs(&mut newest).await).is_err() {
                    return;
                }
            }
        });
    }
    let mut events = EventStream::new();
    loop {
        terminal.draw(|f| ui::draw(f, &app))?;
        tokio::select! {
            Some(patch) = rx.recv() => patch(&mut app),
            Some(Ok(event)) = events.next() => {
                let Event::Key(key) = event else { continue };
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match app.on_key(key) {
                    Some(Action::Quit) => return Ok(()),
                    Some(action) => {
                        let (api, tx) = (api.clone(), tx.clone());
                        tokio::spawn(async move {
                            let _ = tx.send(api.run(action).await);
                        });
                    }
                    None => {}
                }
            }
        }
    }
}

async fn run_local(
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
    refresh(&mut client, &mut app).await;
    let mut logs = open_logs(&mut client, &mut app).await;
    let mut events = EventStream::new();

    loop {
        terminal.draw(|f| ui::draw(f, &app))?;
        tokio::select! {
            item = stats.next() => if let Some(Ok(s)) = item {
                app.errors.remove("daemon");
                app.on_status(s);
            } else {
                // Daemon restarted or went away: back off and reconnect instead of spinning.
                app.errors.insert("daemon", "daemon indisponível — reconectando…".into());
                terminal.draw(|f| ui::draw(f, &app))?;
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Ok(mut fresh) = local::connect(target).await {
                    if let Ok(stream) = fresh.stream_stats(StreamStatsRequest { interval_ms: app.interval_ms }).await {
                        stats = stream.into_inner();
                        client = fresh;
                        app.errors.remove("daemon");
                        refresh(&mut client, &mut app).await;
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
                let Event::Key(key) = event else { continue };
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match app.on_key(key) {
                    Some(Action::Quit) => return Ok(()),
                    Some(action) => run_local_action(&mut client, &mut app, action).await,
                    None => {}
                }
            }
        }
    }
}

async fn run_local_action(client: &mut AdminServiceClient<Channel>, app: &mut App, action: Action) {
    match action {
        Action::ForceSync => {
            app.message = match client
                .force_sync(ForceSyncRequest {
                    full_snapshot: false,
                })
                .await
            {
                Ok(r) if r.get_ref().accepted => "sincronização solicitada".into(),
                Ok(_) => "nó não registrado no Control Plane".into(),
                Err(e) => e.message().to_owned(),
            };
            refresh(client, app).await;
        }
        Action::FlushCache => {
            app.message = match client
                .cache_flush(CacheFlushRequest {
                    domain: String::new(),
                })
                .await
            {
                Ok(r) => format!("cache limpo ({} entradas)", r.get_ref().entries_removed),
                Err(e) => e.message().to_owned(),
            };
        }
        Action::Refresh => refresh(client, app).await,
        Action::Records(zone) => load_records(client, app, &zone).await,
        // Local alerts are read-only: on_key never asks for these without --remote.
        Action::Ack(_) | Action::Timeline(_) | Action::Quit => {}
    }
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

async fn refresh(client: &mut AdminServiceClient<Channel>, app: &mut App) {
    app.filters = client
        .filter_stats(FilterStatsRequest {})
        .await
        .ok()
        .map(tonic::Response::into_inner);
    match client.list_zones(ListZonesRequest::default()).await {
        Ok(r) => app.zones = r.into_inner().zones,
        Err(e) => e.message().clone_into(&mut app.message),
    }
}

async fn load_records(client: &mut AdminServiceClient<Channel>, app: &mut App, zone: &ZoneSummary) {
    let request = ListRecordsRequest {
        zone: zone.name.clone(),
        r#type: String::new(),
        view: zone.view,
        view_name: zone.view_name.clone(),
    };
    match client.list_records(request).await {
        Ok(r) => app.records = r.into_inner().records,
        Err(e) => e.message().clone_into(&mut app.message),
    }
}

#[cfg(test)]
mod tests;
