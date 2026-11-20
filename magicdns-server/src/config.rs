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
    /// magic-dns-gateway endpoint, e.g. `http://127.0.0.1:50051`.
    pub gateway: String,
    pub node_id: String,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
}

fn default_map_size_mb() -> usize {
    256
}

fn default_interval() -> u64 {
    5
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
        assert!(!cfg.server.listen.is_empty());
        assert_eq!(cfg.sync.interval_secs, 5);
    }
}
