//! Filter bundle as published by the Control Plane (docs/10 §3).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bundle {
    pub revision: u64,
    #[serde(default = "zero_ip")]
    pub default_block_mode: String,
    /// Answer of `custom_ip` when no address of its own is given (default mode and policies).
    #[serde(default)]
    pub default_custom_ipv4: Option<String>,
    #[serde(default)]
    pub default_custom_ipv6: Option<String>,
    #[serde(default)]
    pub blocklists: Vec<ListRef>,
    #[serde(default)]
    pub global_rules: Vec<Rule>,
    #[serde(default)]
    pub policies: Vec<Policy>,
    /// Internal-DNS rewrites for every client (docs/16 C40); a policy's own rewrites win over these.
    #[serde(default)]
    pub global_rewrites: Vec<Rewrite>,
    /// RPZ zone served by the nodes for external resolvers (docs/16 A12); absent = off.
    #[serde(default)]
    pub rpz_export: Option<RpzExport>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RpzExport {
    /// Zone name (absolute).
    pub zone: String,
    pub tsig: RpzTsig,
    /// CIDRs allowed to transfer the zone.
    #[serde(default)]
    pub allow: Vec<String>,
    /// `IP:port` / `[IPv6]:port` targets of NOTIFY on every revision.
    #[serde(default)]
    pub also_notify: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RpzTsig {
    pub name: String,
    pub algorithm: String,
    /// Base64.
    pub secret: String,
}

fn full() -> String {
    "full".into()
}

fn zero_ip() -> String {
    "zero_ip".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListRef {
    pub id: String,
    pub sha256: String,
    #[serde(default)]
    pub entries: u64,
    /// `nxdomain` | `nodata` | `redirect` | `log_only` (docs/16 C37); absent = the policy's block mode.
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rule {
    /// `allow` | `deny`
    pub action: String,
    /// `exact` | `wildcard` | `regex`
    #[serde(rename = "type")]
    pub kind: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rewrite {
    /// `name` (exact) or `*.name` (subdomains only).
    pub domain: String,
    /// Host name (answered as `CNAME`) or IPv4/IPv6 address (answered as A/AAAA).
    pub target: String,
    /// Nodes that apply it (docs/16 C40); empty = every node.
    #[serde(default)]
    pub node_ids: Vec<String>,
}

impl Bundle {
    /// Drops the rewrites scoped to other nodes. `node_id` `None` (node not registered yet): only the
    /// unscoped ones stay.
    pub fn retain_node(&mut self, node_id: Option<&str>) {
        let mine = |r: &Rewrite| {
            r.node_ids.is_empty()
                || node_id.is_some_and(|id| r.node_ids.iter().any(|n| n.eq_ignore_ascii_case(id)))
        };
        self.global_rewrites.retain(mine);
        for p in &mut self.policies {
            p.rewrites.retain(mine);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub priority: i64,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub macs: Vec<String>,
    /// `DoH` path / DoT-DoQ SNI client identifiers (docs/12 §5).
    #[serde(default)]
    pub client_ids: Vec<String>,
    #[serde(default = "zero_ip")]
    pub block_mode: String,
    #[serde(default)]
    pub custom_ipv4: Option<String>,
    #[serde(default)]
    pub custom_ipv6: Option<String>,
    #[serde(default)]
    pub blocklist_ids: Vec<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub rewrites: Vec<Rewrite>,
    /// `[start, end)` minutes of the UTC week (0 = Monday 00:00). `None` = always active.
    #[serde(default)]
    pub schedule: Option<Vec<[u16; 2]>>,
    /// Client IP in query logs (docs/11 §2): `full` | `truncate` | `none`.
    #[serde(default = "full")]
    pub log_mode: String,
}
