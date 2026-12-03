//! Filtering engine (docs/10): client policies, allow/deny rules (exact/wildcard/regex), rewrites (Safe
//! Search and internal DNS, docs/16 C40) and compiled blocklists. [`Engine::check`] is the hot path: no allocation except on a regex
//! hit (to report which pattern matched). The daemon swaps whole engines atomically (`ArcSwap`).

pub mod bundle;
pub mod cidr;
pub mod list;
pub mod name;
pub mod rpz;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use regex::RegexSet;

pub use bundle::Bundle;
pub use cidr::{Cidr, CidrSet, CidrTrie};
pub use list::{DomainList, ListMatch};
use name::{Suffixes, dotted, hash_text, to_wire};

#[derive(Debug, thiserror::Error)]
pub enum FilterError {
    #[error("invalid CIDR {0:?}")]
    Cidr(String),
    #[error("invalid bundle: {0}")]
    Bundle(String),
    #[error("blocklist {0} is not available locally")]
    MissingList(String),
}

/// How a blocked query is answered (docs/10 §1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockMode {
    ZeroIp,
    NxDomain,
    Refused,
    /// NOERROR without answers (a list's `nodata` action; not a policy mode).
    NoData,
    CustomIp {
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    },
}

impl BlockMode {
    fn parse(mode: &str, v4: Option<&str>, v6: Option<&str>) -> Result<Self, FilterError> {
        let bad = |what: &str| FilterError::Bundle(format!("{what} in block mode {mode:?}"));
        Ok(match mode {
            "zero_ip" => Self::ZeroIp,
            "nxdomain" => Self::NxDomain,
            "refused" => Self::Refused,
            "custom_ip" => Self::CustomIp {
                v4: v4
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| bad("invalid custom_ipv4"))?,
                v6: v6
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| bad("invalid custom_ipv6"))?,
            },
            _ => return Err(bad("unknown mode")),
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ZeroIp => "zero_ip",
            Self::NxDomain => "nxdomain",
            Self::Refused => "refused",
            Self::NoData => "nodata",
            Self::CustomIp { .. } => "custom_ip",
        }
    }
}

/// Action of one blocklist (docs/16 C37): `Policy` (absent) = the policy's block mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ListAction {
    #[default]
    Policy,
    NxDomain,
    NoData,
    /// The policy's `custom_ip` addresses (or the bundle defaults).
    Redirect,
    /// Answers normally; the query log flags the match (docs/10 §1 item 6).
    LogOnly,
}

impl ListAction {
    fn parse(action: Option<&str>) -> Result<Self, FilterError> {
        Ok(match action {
            None => Self::Policy,
            Some("nxdomain") => Self::NxDomain,
            Some("nodata") => Self::NoData,
            Some("redirect") => Self::Redirect,
            Some("log_only") => Self::LogOnly,
            Some(other) => {
                return Err(FilterError::Bundle(format!(
                    "unknown blocklist action {other:?}"
                )));
            }
        })
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::NxDomain => "nxdomain",
            Self::NoData => "nodata",
            Self::Redirect => "redirect",
            Self::LogOnly => "log_only",
        }
    }

    /// Answer of a list hit; `None` for `LogOnly`.
    #[must_use]
    pub fn mode(self, policy: BlockMode, redirect: BlockMode) -> Option<BlockMode> {
        match self {
            Self::Policy => Some(policy),
            Self::NxDomain => Some(BlockMode::NxDomain),
            Self::NoData => Some(BlockMode::NoData),
            Self::Redirect => Some(redirect),
            Self::LogOnly => None,
        }
    }
}

/// Action of each list of the bundle, by id (lists missing from `blocklists`: `Policy`).
fn list_actions(bundle: &Bundle) -> Result<HashMap<&str, ListAction>, FilterError> {
    bundle
        .blocklists
        .iter()
        .map(|l| Ok((l.id.as_str(), ListAction::parse(l.action.as_deref())?)))
        .collect()
}

/// Block mode of a policy (`None` = the bundle default), or `mode` with its addresses (`redirect`
/// lists). `custom_ip` addresses a policy leaves unset (absent or blank) come from
/// `default_custom_ipv4`/`default_custom_ipv6`.
fn block_mode(
    bundle: &Bundle,
    policy: Option<&bundle::Policy>,
    mode: Option<&str>,
) -> Result<BlockMode, FilterError> {
    fn set(s: Option<&String>) -> Option<&str> {
        s.map(String::as_str).filter(|s| !s.trim().is_empty())
    }
    let (default_v4, default_v6) = (
        set(bundle.default_custom_ipv4.as_ref()),
        set(bundle.default_custom_ipv6.as_ref()),
    );
    let (own, v4, v6) = match policy {
        None => (&bundle.default_block_mode, default_v4, default_v6),
        Some(p) => (
            &p.block_mode,
            set(p.custom_ipv4.as_ref()).or(default_v4),
            set(p.custom_ipv6.as_ref()).or(default_v6),
        ),
    };
    BlockMode::parse(mode.unwrap_or(own), v4, v6)
}

/// How a client's IP is kept in query logs (docs/11 §2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogMode {
    #[default]
    Full,
    /// IPv4 /24, IPv6 /48.
    Truncate,
    /// Not recorded.
    None,
}

impl LogMode {
    fn parse(mode: &str) -> Result<Self, FilterError> {
        match mode {
            "full" => Ok(Self::Full),
            "truncate" => Ok(Self::Truncate),
            "none" => Ok(Self::None),
            other => Err(FilterError::Bundle(format!("unknown log mode {other:?}"))),
        }
    }

    /// Applies the mode to a client address.
    #[must_use]
    pub fn apply(self, ip: IpAddr) -> Option<IpAddr> {
        match (self, ip.to_canonical()) {
            (Self::Full, ip) => Some(ip),
            (Self::None, _) => None,
            (Self::Truncate, IpAddr::V4(v4)) => {
                Some(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & 0xFFFF_FF00)))
            }
            (Self::Truncate, IpAddr::V6(v6)) => Some(IpAddr::V6(Ipv6Addr::from(
                u128::from(v6) & !((1u128 << 80) - 1),
            ))),
        }
    }
}

/// A set of patterns of one action (allow or deny).
#[derive(Debug, Default)]
struct Patterns {
    /// (hash, index into `text`) sorted by hash.
    exact: Vec<(u64, u32)>,
    /// Domain and subdomains.
    subtree: Vec<(u64, u32)>,
    /// Subdomains only (`*.example.com`).
    strict: Vec<(u64, u32)>,
    regex: Option<RegexSet>,
    regex_text: Vec<u32>,
    text: Vec<String>,
}

impl Patterns {
    fn build<'r>(
        rules: impl IntoIterator<Item = &'r bundle::Rule>,
        warnings: &mut Vec<String>,
    ) -> Self {
        let mut p = Self::default();
        let mut regexes = Vec::new();
        for rule in rules {
            let idx = u32::try_from(p.text.len()).unwrap_or(u32::MAX);
            let pattern = rule.pattern.trim().to_ascii_lowercase();
            match rule.kind.as_str() {
                "exact" => p.exact.push((hash_text(&pattern), idx)),
                "wildcard" => match pattern.strip_prefix("*.") {
                    Some(parent) => p.strict.push((hash_text(parent), idx)),
                    None => p.subtree.push((hash_text(&pattern), idx)),
                },
                "regex" => match regex::Regex::new(&rule.pattern) {
                    Ok(_) => {
                        regexes.push(rule.pattern.clone());
                        p.regex_text.push(idx);
                    }
                    Err(e) => {
                        warnings.push(format!("regex {:?} ignored: {e}", rule.pattern));
                        continue;
                    }
                },
                other => {
                    warnings.push(format!("rule type {other:?} ignored"));
                    continue;
                }
            }
            p.text.push(rule.pattern.clone());
        }
        for v in [&mut p.exact, &mut p.subtree, &mut p.strict] {
            v.sort_unstable();
        }
        if !regexes.is_empty() {
            match RegexSet::new(&regexes) {
                Ok(set) => p.regex = Some(set),
                Err(e) => warnings.push(format!("regex set ignored: {e}")),
            }
        }
        p
    }

    fn find(&self, name: &Suffixes, text: Option<&str>) -> Option<&str> {
        let lookup = |set: &[(u64, u32)], hashes: &[u64]| {
            hashes
                .iter()
                .find_map(|h| set.binary_search_by_key(h, |e| e.0).ok().map(|i| set[i].1))
        };
        let hit = name
            .full()
            .and_then(|full| lookup(&self.exact, &[full]))
            .or_else(|| lookup(&self.subtree, name.all()))
            .or_else(|| lookup(&self.strict, name.parents()))
            .or_else(|| {
                let (set, text) = (self.regex.as_ref()?, text?);
                // `is_match` first: only a hit pays for `matches` (which allocates).
                if !set.is_match(text) {
                    return None;
                }
                set.matches(text).iter().next().map(|i| self.regex_text[i])
            })?;
        self.text.get(hit as usize).map(String::as_str)
    }

    fn has_regex(&self) -> bool {
        self.regex.is_some()
    }

    fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

/// Where a rewrite points.
#[derive(Debug)]
enum Target {
    /// `CNAME` (wire form).
    Name(Box<[u8]>),
    /// Answered directly as A or AAAA (NODATA for the other family).
    Ip(IpAddr),
}

#[derive(Debug)]
struct RewriteEntry {
    target: Target,
    domain: String,
    text: String,
}

/// Rewrites of one scope (a policy or the global ones).
#[derive(Debug, Default)]
struct Rewrites {
    /// (hash of the name, index into `entries`) sorted by hash: exact names, and `*.name` (subdomains).
    exact: Vec<(u64, u32)>,
    strict: Vec<(u64, u32)>,
    entries: Vec<RewriteEntry>,
}

impl Rewrites {
    fn build(rewrites: &[bundle::Rewrite], warnings: &mut Vec<String>) -> Self {
        let mut out = Self::default();
        for r in rewrites {
            let text = r.target.trim().trim_end_matches('.');
            let target = if let Ok(ip) = text.parse::<IpAddr>() {
                Target::Ip(ip)
            } else if let Some(wire) = to_wire(text) {
                Target::Name(wire)
            } else {
                warnings.push(format!("rewrite target {:?} ignored", r.target));
                continue;
            };
            let idx = u32::try_from(out.entries.len()).unwrap_or(u32::MAX);
            let domain = r.domain.trim().to_ascii_lowercase();
            match domain.strip_prefix("*.") {
                Some(parent) => out.strict.push((hash_text(parent), idx)),
                None => out.exact.push((hash_text(&domain), idx)),
            }
            out.entries.push(RewriteEntry {
                target,
                domain: r.domain.clone(),
                text: text.to_owned(),
            });
        }
        // Stable: the first rewrite of a duplicated name wins.
        out.exact.sort_by_key(|e| e.0);
        out.strict.sort_by_key(|e| e.0);
        out
    }

    /// Exact name first, then the closest `*.parent`.
    fn find(&self, name: &Suffixes) -> Option<&RewriteEntry> {
        let lookup = |set: &[(u64, u32)], h: u64| {
            let i = set.partition_point(|e| e.0 < h);
            set.get(i).filter(|e| e.0 == h).map(|e| e.1)
        };
        name.full()
            .and_then(|h| lookup(&self.exact, h))
            .or_else(|| name.parents().iter().find_map(|&h| lookup(&self.strict, h)))
            .and_then(|i| self.entries.get(i as usize))
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug)]
struct CompiledPolicy {
    id: String,
    name: String,
    /// Has CIDR selectors (matched through [`Engine::policy_cidrs`]).
    has_cidrs: bool,
    macs: Vec<[u8; 6]>,
    client_ids: Vec<String>,
    mode: BlockMode,
    /// Answer of `redirect` lists: `custom_ip` with the policy's addresses.
    redirect: BlockMode,
    allow: Patterns,
    deny: Patterns,
    rewrites: Rewrites,
    lists: Vec<(String, Arc<DomainList>, ListAction)>,
    schedule: Option<Vec<[u16; 2]>>,
    log: LogMode,
}

impl CompiledPolicy {
    /// Catch-all, or targets the client by MAC or client ID (CIDRs are matched by the trie).
    fn targets(&self, client: &Client) -> bool {
        !self.has_cidrs && self.macs.is_empty() && self.client_ids.is_empty()
            || client.mac.is_some_and(|m| self.macs.contains(&m))
            || client
                .id
                .is_some_and(|id| self.client_ids.iter().any(|c| c.eq_ignore_ascii_case(id)))
    }

    fn scheduled(&self, week_minute: u16) -> bool {
        self.schedule
            .as_ref()
            .is_none_or(|w| w.iter().any(|[s, e]| (*s..*e).contains(&week_minute)))
    }
}

/// The querying client.
#[derive(Debug, Clone, Copy)]
pub struct Client<'a> {
    pub ip: IpAddr,
    /// Known only on the same L2 segment (ARP).
    pub mac: Option<[u8; 6]>,
    /// Client ID from the `DoH` path or the DoT/DoQ SNI.
    pub id: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'e> {
    Pass,
    Block(BlockMode),
    /// Answer `CNAME target` (wire form) plus the target's records.
    Rewrite(&'e [u8]),
    /// Answer this address (A or AAAA; NODATA for the other family).
    RewriteIp(IpAddr),
}

/// What decided the verdict (diagnostics, simulator, telemetry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source<'e> {
    None,
    Rule {
        allow: bool,
        pattern: &'e str,
    },
    Rewrite {
        domain: &'e str,
        target: &'e str,
    },
    /// `action`: the list's (docs/16 C37); `Policy` for exceptions.
    Blocklist {
        id: &'e str,
        exception: bool,
        action: ListAction,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict<'e> {
    pub action: Action<'e>,
    /// `(id, name)` of the policy that applied.
    pub policy: Option<(&'e str, &'e str)>,
    pub source: Source<'e>,
    /// Client IP handling in query logs (the policy's; `Full` without one).
    pub log: LogMode,
    /// A `log_only` list matched (whatever decided the answer): flagged in the query log.
    pub log_only: bool,
}

#[derive(Debug, Default)]
pub struct Engine {
    revision: u64,
    default_mode: Option<BlockMode>,
    global_allow: Patterns,
    global_deny: Patterns,
    /// Apply to every client, after the matched policy's own rewrites.
    global_rewrites: Rewrites,
    policies: Vec<CompiledPolicy>,
    /// Policy CIDR → indexes (ascending) of the policies selecting it.
    policy_cidrs: CidrTrie<Vec<u32>>,
    /// Indexes (ascending) of catch-all policies and of those with MAC or client ID selectors.
    other_policies: Vec<u32>,
    needs_text: bool,
    needs_mac: bool,
    warnings: Vec<String>,
}

fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = mac.split([':', '-']);
    for byte in &mut out {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

impl Engine {
    /// No rules at all: every query passes.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles a bundle. `lists` must hold every list the bundle references (by id).
    ///
    /// # Errors
    /// Invalid CIDR/MAC/block mode, or a referenced list missing from `lists`.
    pub fn build(
        bundle: &Bundle,
        lists: &HashMap<String, Arc<DomainList>>,
    ) -> Result<Self, FilterError> {
        let mut warnings = Vec::new();
        let actions = list_actions(bundle)?;
        let (allow, deny): (Vec<_>, Vec<_>) = bundle
            .global_rules
            .iter()
            .partition(|r| r.action == "allow");
        let mut engine = Self {
            revision: bundle.revision,
            default_mode: Some(block_mode(bundle, None, None)?),
            global_allow: Patterns::build(allow, &mut warnings),
            global_deny: Patterns::build(deny, &mut warnings),
            global_rewrites: Rewrites::build(&bundle.global_rewrites, &mut warnings),
            ..Self::default()
        };
        let mut policies: Vec<&bundle::Policy> = bundle.policies.iter().collect();
        policies.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        for p in policies {
            let (allow, deny): (Vec<_>, Vec<_>) = p.rules.iter().partition(|r| r.action == "allow");
            let rewrites = Rewrites::build(&p.rewrites, &mut warnings);
            let index = u32::try_from(engine.policies.len()).unwrap_or(u32::MAX);
            for c in &p.cidrs {
                engine
                    .policy_cidrs
                    .entry(Cidr::parse(c)?, Vec::new)
                    .push(index);
            }
            if p.cidrs.is_empty() || !p.macs.is_empty() || !p.client_ids.is_empty() {
                engine.other_policies.push(index);
            }
            let compiled = CompiledPolicy {
                id: p.id.clone(),
                name: p.name.clone(),
                has_cidrs: !p.cidrs.is_empty(),
                macs: p
                    .macs
                    .iter()
                    .map(|m| {
                        parse_mac(m)
                            .ok_or_else(|| FilterError::Bundle(format!("invalid MAC {m:?}")))
                    })
                    .collect::<Result<_, _>>()?,
                client_ids: p.client_ids.clone(),
                mode: block_mode(bundle, Some(p), None)?,
                redirect: block_mode(bundle, Some(p), Some("custom_ip"))?,
                allow: Patterns::build(allow, &mut warnings),
                deny: Patterns::build(deny, &mut warnings),
                rewrites,
                lists: p
                    .blocklist_ids
                    .iter()
                    .map(|id| {
                        let action = actions.get(id.as_str()).copied().unwrap_or_default();
                        lists
                            .get(id)
                            .map(|l| (id.clone(), Arc::clone(l), action))
                            .ok_or_else(|| FilterError::MissingList(id.clone()))
                    })
                    .collect::<Result<_, _>>()?,
                schedule: p.schedule.clone(),
                log: LogMode::parse(&p.log_mode)?,
            };
            engine.needs_text |= compiled.allow.has_regex() || compiled.deny.has_regex();
            engine.needs_mac |= !compiled.macs.is_empty();
            engine.policies.push(compiled);
        }
        engine.needs_text |= engine.global_allow.has_regex() || engine.global_deny.has_regex();
        engine.warnings = warnings;
        Ok(engine)
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Some policy targets MAC addresses (the daemon then keeps an ARP view).
    #[must_use]
    pub fn needs_mac(&self) -> bool {
        self.needs_mac
    }

    /// Rules or regexes that could not be compiled (logged by the daemon).
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Adds warnings found outside the engine (the daemon's RPZ export), reported with the others.
    pub fn add_warnings(&mut self, warnings: impl IntoIterator<Item = String>) {
        self.warnings.extend(warnings);
    }

    #[must_use]
    pub fn policies(&self) -> usize {
        self.policies.len()
    }

    fn is_empty(&self) -> bool {
        self.policies.is_empty()
            && self.global_allow.is_empty()
            && self.global_deny.is_empty()
            && self.global_rewrites.is_empty()
    }

    /// Something to filter: the hot path skips parsing entirely otherwise.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.is_empty()
    }

    /// First policy (in priority order) that targets the client and is in its schedule: the lowest
    /// index among the CIDR matches (trie) and the MAC/client-ID/catch-all policies.
    fn policy_for(&self, client: &Client, week_minute: u16) -> Option<&CompiledPolicy> {
        let mut best: Option<u32> = None;
        self.policy_cidrs.for_each_match(client.ip, |ids| {
            if let Some(&i) = ids
                .iter()
                .find(|&&i| self.policies[i as usize].scheduled(week_minute))
            {
                best = Some(best.map_or(i, |b| b.min(i)));
            }
        });
        self.other_policies
            .iter()
            .copied()
            .take_while(|&i| best.is_none_or(|b| i < b))
            .find(|&i| {
                let p = &self.policies[i as usize];
                p.targets(client) && p.scheduled(week_minute)
            })
            .or(best)
            .map(|i| &self.policies[i as usize])
    }

    /// Filters one query (`qname` in wire form). `week_minute`: see [`week_minute`].
    #[must_use]
    #[allow(clippy::too_many_lines)] // the whole precedence of docs/10 §1.2 in one place
    pub fn check(&self, qname: &[u8], client: &Client, week_minute: u16) -> Verdict<'_> {
        let pass = Verdict {
            action: Action::Pass,
            policy: None,
            source: Source::None,
            log: LogMode::Full,
            log_only: false,
        };
        if self.is_empty() {
            return pass;
        }
        let Some(name) = Suffixes::of_wire(qname) else {
            return pass;
        };
        let mut buf = [0u8; 256];
        let text = if self.needs_text {
            dotted(qname, &mut buf)
        } else {
            None
        };
        let policy = self.policy_for(client, week_minute);
        let ids = policy.map(|p| (p.id.as_str(), p.name.as_str()));
        let log = policy.map_or(LogMode::Full, |p| p.log);
        let mode = policy.map_or(self.default_mode.unwrap_or(BlockMode::ZeroIp), |p| p.mode);
        let verdict = |action, source| Verdict {
            action,
            policy: ids,
            source,
            log,
            log_only: false,
        };

        // 1. allow rules, 2. deny rules (global first, then the policy's).
        for (sets, allow) in [
            ([Some(&self.global_allow), policy.map(|p| &p.allow)], true),
            ([Some(&self.global_deny), policy.map(|p| &p.deny)], false),
        ] {
            if let Some(pattern) = sets.into_iter().flatten().find_map(|s| s.find(&name, text)) {
                let action = if allow {
                    Action::Pass
                } else {
                    Action::Block(mode)
                };
                return verdict(action, Source::Rule { allow, pattern });
            }
        }
        // 3. rewrites: the policy's (Safe Search, internal DNS), then the global ones.
        if let Some(r) = policy
            .and_then(|p| p.rewrites.find(&name))
            .or_else(|| self.global_rewrites.find(&name))
        {
            let action = match &r.target {
                Target::Name(wire) => Action::Rewrite(wire),
                Target::Ip(ip) => Action::RewriteIp(*ip),
            };
            let source = Source::Rewrite {
                domain: &r.domain,
                target: &r.text,
            };
            return verdict(action, source);
        }
        let Some(policy) = policy else {
            return Verdict {
                policy: ids,
                ..pass
            };
        };
        // 4. list exceptions, 5. list entries: the first blocking list (in order) decides; `log_only`
        // lists neither answer nor stop the evaluation, and their exceptions are ignored.
        let (mut denied, mut logged) = (None, None);
        for (id, list, action) in &policy.lists {
            let log_only = *action == ListAction::LogOnly;
            match list.matches(&name) {
                ListMatch::Allow if !log_only => {
                    return verdict(
                        Action::Pass,
                        Source::Blocklist {
                            id,
                            exception: true,
                            action: ListAction::Policy,
                        },
                    );
                }
                ListMatch::Deny => {
                    let slot = if log_only { &mut logged } else { &mut denied };
                    slot.get_or_insert((id.as_str(), *action));
                }
                _ => {}
            }
        }
        match denied.or(logged) {
            Some((id, action)) => Verdict {
                log_only: logged.is_some(),
                ..verdict(
                    action
                        .mode(mode, policy.redirect)
                        .map_or(Action::Pass, Action::Block),
                    Source::Blocklist {
                        id,
                        exception: false,
                        action,
                    },
                )
            },
            None => Verdict {
                policy: ids,
                log,
                ..pass
            },
        }
    }
}

/// Minute of the UTC week (0 = Monday 00:00) for a Unix timestamp.
#[must_use]
pub fn week_minute(unix_secs: u64) -> u16 {
    let days = unix_secs / 86_400;
    let dow = (days + 3) % 7; // 1970-01-01 was a Thursday
    u16::try_from(dow * 1440 + (unix_secs % 86_400) / 60).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(name: &str) -> Box<[u8]> {
        to_wire(name).expect("wire")
    }

    fn engine() -> Engine {
        let bundle: Bundle = serde_json::from_str(
            r#"{
              "revision": 7, "default_block_mode": "nxdomain",
              "global_rules": [
                {"action": "deny", "type": "wildcard", "pattern": "*.telemetry.corp"},
                {"action": "allow", "type": "exact", "pattern": "good.ads.com"}
              ],
              "policies": [
                {"id": "p2", "name": "Lab", "priority": 20, "cidrs": ["10.0.0.0/8"], "client_ids": ["kids"], "block_mode": "refused",
                 "blocklist_ids": ["L1"], "schedule": [[0, 60]]},
                {"id": "p1", "name": "Office", "priority": 10, "cidrs": ["192.168.0.0/16", "fd00::/8"],
                 "block_mode": "custom_ip", "custom_ipv4": "10.9.9.9",
                 "blocklist_ids": ["L1"],
                 "rules": [{"action": "deny", "type": "regex", "pattern": "^bad[0-9]+\\."},
                           {"action": "allow", "type": "wildcard", "pattern": "corp.example"}],
                 "rewrites": [{"domain": "www.google.com", "target": "forcesafesearch.google.com"}]}
              ]
            }"#,
        )
        .expect("bundle");
        let list = DomainList::compile("s", ["ads.com", "@@cdn.ads.com", "corp.example"]);
        Engine::build(
            &bundle,
            &HashMap::from([("L1".to_string(), Arc::new(list))]),
        )
        .expect("engine")
    }

    /// Default `custom_ip` addresses answer for the default mode and for `custom_ip` policies that
    /// set none of their own (per address).
    #[test]
    fn default_custom_ips_fill_unset_addresses() {
        let bundle: Bundle = serde_json::from_str(
            r#"{"revision": 1, "default_block_mode": "custom_ip",
                "default_custom_ipv4": "192.0.2.1", "default_custom_ipv6": "2001:db8::1",
                "global_rules": [{"action": "deny", "type": "exact", "pattern": "ads.com"}],
                "policies": [{"id": "p", "name": "P", "priority": 1, "cidrs": ["10.0.0.0/8"],
                              "block_mode": "custom_ip", "custom_ipv4": "10.9.9.9", "custom_ipv6": ""}]}"#,
        )
        .expect("bundle");
        let e = Engine::build(&bundle, &HashMap::new()).expect("engine");
        let at = |ip: &str| {
            let client = Client {
                ip: ip.parse().expect("ip"),
                mac: None,
                id: None,
            };
            e.check(&wire("ads.com"), &client, 0).action
        };
        let v6 = Some("2001:db8::1".parse().expect("v6"));
        assert_eq!(
            at("203.0.113.9"),
            Action::Block(BlockMode::CustomIp {
                v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
                v6
            })
        );
        assert_eq!(
            at("10.1.1.1"),
            Action::Block(BlockMode::CustomIp {
                v4: Some(Ipv4Addr::new(10, 9, 9, 9)),
                v6
            })
        );
    }

    fn office() -> Client<'static> {
        Client {
            ip: "192.168.1.5".parse().expect("ip"),
            mac: None,
            id: None,
        }
    }

    #[test]
    fn precedence_follows_the_contract() {
        let e = engine();
        let v = e.check(&wire("x.ads.com"), &office(), 0);
        assert_eq!(
            v.action,
            Action::Block(BlockMode::CustomIp {
                v4: Some(Ipv4Addr::new(10, 9, 9, 9)),
                v6: None
            })
        );
        assert_eq!(
            v.source,
            Source::Blocklist {
                id: "L1",
                exception: false,
                action: ListAction::Policy
            }
        );
        assert_eq!(v.policy, Some(("p1", "Office")));
        // List exception, global allow rule, policy allow rule beating a list entry.
        assert_eq!(
            e.check(&wire("cdn.ads.com"), &office(), 0).source,
            Source::Blocklist {
                id: "L1",
                exception: true,
                action: ListAction::Policy
            }
        );
        assert_eq!(
            e.check(&wire("good.ads.com"), &office(), 0).action,
            Action::Pass
        );
        assert_eq!(
            e.check(&wire("a.corp.example"), &office(), 0).action,
            Action::Pass
        );
        // Regex deny, wildcard deny for everyone (no policy → default mode), strict wildcard.
        assert!(matches!(
            e.check(&wire("bad42.example.org"), &office(), 0).source,
            Source::Rule { allow: false, .. }
        ));
        let stranger = Client {
            ip: "203.0.113.9".parse().expect("ip"),
            mac: None,
            id: None,
        };
        assert_eq!(
            e.check(&wire("a.telemetry.corp"), &stranger, 0).action,
            Action::Block(BlockMode::NxDomain)
        );
        assert_eq!(
            e.check(&wire("telemetry.corp"), &stranger, 0).action,
            Action::Pass
        );
        assert_eq!(
            e.check(&wire("x.ads.com"), &stranger, 0).action,
            Action::Pass,
            "lists need a policy"
        );
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert_eq!(
            LogMode::Truncate.apply(ip("192.168.7.9")),
            Some(ip("192.168.7.0"))
        );
        assert_eq!(
            LogMode::Truncate.apply(ip("2001:db8:1:2:3::9")),
            Some(ip("2001:db8:1::"))
        );
        assert_eq!(LogMode::None.apply(ip("::1")), None);
        assert_eq!(e.check(&wire("x.ads.com"), &office(), 0).log, LogMode::Full);
        // Safe Search rewrite.
        assert!(matches!(
            e.check(&wire("WWW.google.com"), &office(), 0).action,
            Action::Rewrite(_)
        ));
    }

    /// docs/16 C40: global rewrites reach every client, the policy's own win, IP targets answer
    /// directly and node-scoped ones only exist on the listed node.
    #[test]
    fn internal_dns_rewrites() {
        let json = r#"{"revision": 1,
            "global_rewrites": [
              {"domain": "intranet.corp", "target": "10.0.0.5", "node_ids": []},
              {"domain": "*.lab.corp", "target": "gw.lab.corp", "node_ids": []},
              {"domain": "only.corp", "target": "2001:db8::5", "node_ids": ["01JNODEA"]}],
            "policies": [{"id": "p", "name": "P", "cidrs": ["192.168.0.0/16"],
              "rewrites": [{"domain": "intranet.corp", "target": "office.corp"}]}]}"#;
        let mut bundle: Bundle = serde_json::from_str(json).expect("bundle");
        bundle.retain_node(Some("01jnodeb"));
        let e = Engine::build(&bundle, &HashMap::new()).expect("engine");
        let stranger = Client {
            ip: "203.0.113.9".parse().expect("ip"),
            mac: None,
            id: None,
        };
        assert_eq!(
            e.check(&wire("intranet.corp"), &stranger, 0).action,
            Action::RewriteIp("10.0.0.5".parse().expect("ip"))
        );
        assert_eq!(
            e.check(&wire("intranet.corp"), &office(), 0).action,
            Action::Rewrite(&wire("office.corp")),
            "the policy's rewrite wins"
        );
        assert_eq!(
            e.check(&wire("a.b.lab.corp"), &stranger, 0).action,
            Action::Rewrite(&wire("gw.lab.corp"))
        );
        assert_eq!(
            e.check(&wire("lab.corp"), &stranger, 0).action,
            Action::Pass
        );
        assert_eq!(
            e.check(&wire("only.corp"), &stranger, 0).action,
            Action::Pass,
            "scoped to another node"
        );
        let mut bundle: Bundle = serde_json::from_str(json).expect("bundle");
        bundle.retain_node(Some("01jnodea"));
        let e = Engine::build(&bundle, &HashMap::new()).expect("engine");
        assert_eq!(
            e.check(&wire("only.corp"), &stranger, 0).action,
            Action::RewriteIp("2001:db8::5".parse().expect("ip"))
        );
    }

    /// docs/16 C37: the first blocking list in order answers with its own action; `log_only` lists
    /// answer normally, flag the query and let a later list block.
    #[test]
    fn list_action_selects_the_answer() {
        let bundle: Bundle = serde_json::from_str(
            r#"{"revision": 1, "default_custom_ipv6": "2001:db8::1",
                "blocklists": [{"id": "O", "sha256": "o", "action": "log_only"},
                               {"id": "N", "sha256": "n", "action": "nodata"},
                               {"id": "R", "sha256": "r", "action": "redirect"},
                               {"id": "P", "sha256": "p"}],
                "policies": [{"id": "p", "name": "P", "block_mode": "nxdomain", "custom_ipv4": "10.9.9.9",
                              "blocklist_ids": ["O", "N", "R", "P"]}]}"#,
        )
        .expect("bundle");
        let lists = [
            ("O", ["watch.me", "both.test", "@@nd.test"].as_slice()),
            ("N", &["nd.test", "both.test"]),
            ("R", &["rd.test", "nd.test"]),
            ("P", &["pl.test"]),
        ]
        .map(|(id, l)| {
            (
                id.to_string(),
                Arc::new(DomainList::compile("s", l.iter().copied())),
            )
        });
        let e = Engine::build(&bundle, &HashMap::from(lists)).expect("engine");
        let check = |name: &str| {
            let v = e.check(&wire(name), &office(), 0);
            let Source::Blocklist { id, action, .. } = v.source else {
                panic!("{name}: {:?}", v.source);
            };
            (v.action, id, action, v.log_only)
        };
        assert_eq!(
            check("watch.me"),
            (Action::Pass, "O", ListAction::LogOnly, true)
        );
        assert_eq!(
            check("both.test"),
            (
                Action::Block(BlockMode::NoData),
                "N",
                ListAction::NoData,
                true
            ),
            "a later list still blocks"
        );
        assert_eq!(
            check("nd.test"),
            (
                Action::Block(BlockMode::NoData),
                "N",
                ListAction::NoData,
                false
            ),
            "first blocking list wins; log_only exceptions are ignored"
        );
        let redirect = BlockMode::CustomIp {
            v4: Some(Ipv4Addr::new(10, 9, 9, 9)),
            v6: Some("2001:db8::1".parse().expect("v6")),
        };
        assert_eq!(
            check("x.rd.test"),
            (Action::Block(redirect), "R", ListAction::Redirect, false)
        );
        assert_eq!(
            check("pl.test"),
            (
                Action::Block(BlockMode::NxDomain),
                "P",
                ListAction::Policy,
                false
            )
        );
    }

    #[test]
    fn schedules_and_ipv6_select_the_policy() {
        let e = engine();
        let lab = Client {
            ip: "10.1.2.3".parse().expect("ip"),
            mac: None,
            id: None,
        };
        assert_eq!(
            e.check(&wire("ads.com"), &lab, 30).action,
            Action::Block(BlockMode::Refused)
        );
        assert_eq!(
            e.check(&wire("ads.com"), &lab, 61).action,
            Action::Pass,
            "outside the window"
        );
        let v6 = Client {
            ip: "fd00::1".parse().expect("ip"),
            mac: None,
            id: None,
        };
        assert_eq!(
            e.check(&wire("ads.com"), &v6, 0).policy,
            Some(("p1", "Office"))
        );
        let by_id = Client {
            ip: "203.0.113.9".parse().expect("ip"),
            mac: None,
            id: Some("KIDS"),
        };
        assert_eq!(
            e.check(&wire("ads.com"), &by_id, 30).policy,
            Some(("p2", "Lab")),
            "client ID selects the policy"
        );
        // 2026-11-23 is a Monday: 10:30 UTC → minute 630.
        assert_eq!(week_minute(1_795_429_800), 630);
    }

    #[test]
    fn missing_lists_and_bad_input_are_reported() {
        let bundle: Bundle = serde_json::from_str(
            r#"{"revision": 1, "policies": [{"id": "p", "name": "p", "blocklist_ids": ["X"]}]}"#,
        )
        .expect("bundle");
        assert!(matches!(
            Engine::build(&bundle, &HashMap::new()),
            Err(FilterError::MissingList(_))
        ));
        assert_eq!(
            parse_mac("AA:bb:cc:dd:ee:0f"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])
        );
        assert_eq!(parse_mac("aa:bb"), None);
        assert_eq!(
            Engine::empty().check(&wire("x.com"), &office(), 0).action,
            Action::Pass
        );
    }

    /// `cargo test -p magic-dns-filter --release -- --ignored --nocapture`
    #[test]
    #[ignore = "benchmark"]
    fn one_million_domains() {
        let domains: Vec<String> = (0..1_000_000)
            .map(|i| format!("host{i}.blocked{}.example", i % 997))
            .collect();
        let started = std::time::Instant::now();
        let list = DomainList::compile("s", domains.iter().map(String::as_str));
        let built = started.elapsed();
        let bytes = list.to_blob().len();
        let bundle: Bundle = serde_json::from_str(
            r#"{"revision": 1, "policies": [{"id": "p", "name": "p", "blocklist_ids": ["L"],
                "rules": [{"action": "deny", "type": "regex", "pattern": "telemetry"}]}]}"#,
        )
        .expect("bundle");
        let e = Engine::build(&bundle, &HashMap::from([("L".to_string(), Arc::new(list))]))
            .expect("engine");
        let q = wire("a.b.c.host123456.blocked0.example");
        let started = std::time::Instant::now();
        let mut blocked = 0;
        for _ in 0..100_000 {
            blocked += usize::from(matches!(e.check(&q, &office(), 0).action, Action::Block(_)));
        }
        let per = started.elapsed() / 100_000;
        println!(
            "compile {built:?}, blob {} MB, check {per:?}/query",
            bytes / 1_000_000
        );
        assert_eq!(blocked, 0, "host123456 lives under blocked1, not blocked0");
        assert!(per.as_micros() < 50);
    }
}
