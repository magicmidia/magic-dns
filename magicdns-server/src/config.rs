//! `magic-dnsd.toml` configuration.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub sync: SyncConfig,
    #[serde(default)]
    pub admin: AdminConfig,
}

/// Local administration endpoint for magic-dns-cli / magic-dns-tui (docs/04 §2).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Unix socket (Unix only). Default `/run/magic-dns/daemon.sock`.
    #[serde(default = "default_socket")]
    #[cfg_attr(not(unix), allow(dead_code))] // Unix sockets only exist on Unix
    pub socket: Option<PathBuf>,
    /// Loopback TCP listener, for platforms without Unix sockets (e.g. Windows dev).
    #[serde(default)]
    pub listen: Option<SocketAddr>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            socket: default_socket(),
            listen: None,
        }
    }
}

#[allow(clippy::unnecessary_wraps)] // serde default must match the field type
fn default_socket() -> Option<PathBuf> {
    cfg!(unix).then(|| PathBuf::from("/run/magic-dns/daemon.sock"))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// UDP and TCP listen addresses (IPv4 and IPv6, ADR-006).
    pub listen: Vec<SocketAddr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub path: PathBuf,
    #[serde(default = "default_map_size_mb")]
    pub map_size_mb: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConfig {
    /// magic-dns-gateway endpoint, e.g. `https://gateway.corp:50051`.
    pub gateway: String,
    /// Node name presented at registration (e.g. `ns1.edge.corp`).
    pub node_name: String,
    /// Internal CA certificate used to authenticate the gateway (and NATS) before registration.
    pub ca_file: PathBuf,
    /// TLS server name of the gateway when it differs from the URL host.
    #[serde(default)]
    pub gateway_tls_name: Option<String>,
    #[serde(default = "default_nats")]
    pub nats: String,
    /// Reconciliation interval while NATS is down; with NATS up it is 6× longer.
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u64,
}

fn default_map_size_mb() -> usize {
    256
}

fn default_interval() -> u64 {
    5
}

fn default_heartbeat() -> u64 {
    10
}

fn default_nats() -> String {
    "tls://127.0.0.1:4222".into()
}

impl Config {
    /// # Errors
    /// Unreadable file or invalid TOML.
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&text)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_example_config() {
        let cfg: Config =
            toml::from_str(include_str!("../magic-dnsd.example.toml")).expect("valid example");
        assert_ne!(cfg.server.listen.len(), 0);
        assert_eq!(cfg.sync.interval_secs, 5);
        assert_eq!(cfg.sync.heartbeat_secs, 10);
    }

    #[test]
    fn parses_the_production_config() {
        let cfg: Config =
            toml::from_str(include_str!("../../magicdns-core/process/magic-dnsd.toml"))
                .expect("valid production example");
        assert!(cfg.admin.socket.is_some());
    }
}
