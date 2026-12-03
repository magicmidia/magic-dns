//! RPZ export of a bundle (docs/16 A12): the triggers and actions an RPZ consumer (BIND 9, `PowerDNS`
//! Recursor) needs to filter as the node does. Scope: global rules and the catch-all policy (no
//! client selector, no schedule); what RPZ cannot express is skipped with a warning.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::bundle::{Bundle, Policy, Rule};
use crate::name::hash_text;
use crate::{BlockMode, FilterError, ListAction, block_mode, list_actions};

/// `(list id, line sink) -> available`: feeds the normalized text of a list.
pub type ListText<'a> = dyn FnMut(&str, &mut dyn FnMut(&str)) -> bool + 'a;

/// RPZ policy of one trigger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpzAction<'a> {
    /// `CNAME rpz-passthru.`
    Passthru,
    /// `CNAME .`
    NxDomain,
    /// `CNAME *.`
    NoData,
    /// Local data: `A` and/or `AAAA`.
    Local {
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    },
    /// `CNAME target.` (rewrite to a host name).
    Cname(&'a str),
}

/// Calls `emit(trigger, action)` once per trigger (`name` or `*.name`, lowercase, no trailing dot) in
/// the node's precedence (allow rules, deny rules, rewrites, list exceptions, list entries; the first
/// action of a trigger wins). `lines(id, f)` feeds the normalized text of list `id` line by line and
/// returns `false` when that text is not available.
///
/// # Errors
/// An invalid block mode or blocklist action in the bundle.
#[allow(clippy::too_many_lines)] // mirrors the node's precedence in one place
pub fn export(
    bundle: &Bundle,
    lines: &mut ListText<'_>,
    emit: &mut dyn FnMut(&str, RpzAction<'_>),
) -> Result<Vec<String>, FilterError> {
    let mut warnings = Vec::new();
    let mut policies: Vec<&Policy> = bundle.policies.iter().collect();
    policies.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    let catch_all = policies.iter().copied().find(|p| {
        p.cidrs.is_empty() && p.macs.is_empty() && p.client_ids.is_empty() && p.schedule.is_none()
    });
    for p in &policies {
        if catch_all.is_none_or(|c| c.id != p.id) {
            warnings.push(format!(
                "RPZ: policy {:?} skipped (client selector or schedule)",
                p.name
            ));
        }
    }
    let policy_mode = block_mode(bundle, catch_all, None)?;
    let redirect = block_mode(bundle, catch_all, Some("custom_ip"))?;
    let actions = list_actions(bundle)?;
    let block = rpz_block(policy_mode, &mut warnings);

    // shortcut: one 8-byte hash per emitted trigger (not the zone itself); a hash collision would drop a
    // trigger, acceptable for 64-bit hashes.
    let mut seen = HashSet::new();
    let mut once = |trigger: &str, action: RpzAction<'_>| {
        if !trigger.is_empty() && seen.insert(hash_text(trigger)) {
            emit(trigger, action);
        }
    };
    let rules = |allow: bool| {
        bundle
            .global_rules
            .iter()
            .chain(catch_all.map_or(&[][..], |p| &p.rules))
            .filter(move |r| (r.action == "allow") == allow)
    };
    for (allow, action) in [(true, RpzAction::Passthru), (false, block.clone())] {
        for rule in rules(allow) {
            rule_triggers(rule, &mut warnings, &mut |t| once(t, action.clone()));
        }
    }
    // Rewrites: the catch-all policy's, then the global ones; node-scoped ones differ per node.
    for r in catch_all
        .map_or(&[][..], |p| &p.rewrites)
        .iter()
        .chain(&bundle.global_rewrites)
    {
        if !r.node_ids.is_empty() {
            warnings.push(format!("RPZ: rewrite {:?} skipped (per node)", r.domain));
            continue;
        }
        let target = r.target.trim().trim_end_matches('.');
        let action = match target.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => RpzAction::Local {
                v4: Some(v4),
                v6: None,
            },
            Ok(IpAddr::V6(v6)) => RpzAction::Local {
                v4: None,
                v6: Some(v6),
            },
            Err(_) => RpzAction::Cname(target),
        };
        once(&normalize(&r.domain), action);
    }
    if let Some(p) = catch_all {
        // Per-list action (docs/16 C37). `log_only` lists are left out: an RPZ passthru would stop the
        // later lists, while the node still blocks there.
        let mut lists = Vec::new();
        for id in &p.blocklist_ids {
            let action = actions.get(id.as_str()).copied().unwrap_or_default();
            let list_block = match action.mode(policy_mode, redirect) {
                None => {
                    warnings.push(format!("RPZ: blocklist {id} is log_only; skipped"));
                    continue;
                }
                Some(_) if action == ListAction::Policy => block.clone(),
                Some(mode) => rpz_block(mode, &mut warnings),
            };
            lists.push((id, list_block));
        }
        // Two passes per list: exceptions win over entries of any list.
        for exceptions in [true, false] {
            for (id, block) in &lists {
                let available = lines(id, &mut |line| {
                    let (domain, is_exception) = match line.trim().strip_prefix("@@") {
                        Some(d) => (d, true),
                        None => (line.trim(), false),
                    };
                    if is_exception == exceptions {
                        let action = if exceptions {
                            RpzAction::Passthru
                        } else {
                            block.clone()
                        };
                        let domain = normalize(domain);
                        once(&domain, action.clone());
                        once(&format!("*.{domain}"), action);
                    }
                });
                if !available && exceptions {
                    warnings.push(format!("RPZ: blocklist {id} has no local text; skipped"));
                }
            }
        }
    }
    Ok(warnings)
}

/// RPZ policy of a block mode.
fn rpz_block(mode: BlockMode, warnings: &mut Vec<String>) -> RpzAction<'static> {
    match mode {
        BlockMode::NxDomain => RpzAction::NxDomain,
        BlockMode::Refused => {
            warnings.push("RPZ: block mode refused exported as NXDOMAIN".into());
            RpzAction::NxDomain
        }
        BlockMode::ZeroIp => RpzAction::Local {
            v4: Some(Ipv4Addr::UNSPECIFIED),
            v6: Some(Ipv6Addr::UNSPECIFIED),
        },
        BlockMode::NoData | BlockMode::CustomIp { v4: None, v6: None } => RpzAction::NoData,
        BlockMode::CustomIp { v4, v6 } => RpzAction::Local { v4, v6 },
    }
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `exact d` → `d`; `wildcard *.d` → `*.d`; `wildcard d` → `d` and `*.d`; regex → skipped.
fn rule_triggers(rule: &Rule, warnings: &mut Vec<String>, f: &mut dyn FnMut(&str)) {
    let pattern = normalize(&rule.pattern);
    match rule.kind.as_str() {
        "exact" => f(&pattern),
        "wildcard" if pattern.starts_with("*.") => f(&pattern),
        "wildcard" => {
            f(&pattern);
            f(&format!("*.{pattern}"));
        }
        _ => warnings.push(format!(
            "RPZ: rule {:?} ({}) skipped",
            rule.pattern, rule.kind
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_maps_to_rpz_triggers() {
        let bundle: Bundle = serde_json::from_str(
            r#"{"revision": 3, "default_block_mode": "nxdomain", "default_custom_ipv4": "192.0.2.1",
                "blocklists": [{"id": "O", "sha256": "o", "action": "log_only"}, {"id": "L", "sha256": "l"},
                               {"id": "N", "sha256": "n", "action": "nxdomain"}, {"id": "D", "sha256": "d", "action": "nodata"},
                               {"id": "R", "sha256": "r", "action": "redirect"}],
                "global_rules": [{"action": "deny", "type": "wildcard", "pattern": "*.telemetry.corp"},
                                 {"action": "allow", "type": "exact", "pattern": "good.ads.com"},
                                 {"action": "deny", "type": "regex", "pattern": "^x"}],
                "policies": [
                  {"id": "all", "name": "All", "priority": 5, "block_mode": "zero_ip", "blocklist_ids": ["O", "L", "N", "D", "R"],
                   "rewrites": [{"domain": "www.google.com", "target": "forcesafesearch.google.com"}]},
                  {"id": "lab", "name": "Lab", "priority": 1, "cidrs": ["10.0.0.0/8"], "block_mode": "refused"}],
                "global_rewrites": [{"domain": "www.google.com", "target": "10.0.0.1", "node_ids": []},
                                    {"domain": "intranet.corp", "target": "10.0.0.5", "node_ids": []},
                                    {"domain": "*.lab.corp", "target": "2001:db8::5", "node_ids": []},
                                    {"domain": "one.corp", "target": "10.0.0.6", "node_ids": ["01JNODE"]}]}"#,
        )
        .expect("bundle");
        let mut out = Vec::new();
        let warnings = export(
            &bundle,
            &mut |id, f| {
                let text: &[&str] = match id {
                    "L" => &["ads.com", "@@cdn.ads.com", "good.ads.com"],
                    "O" => &["watch.me", "@@x.ads.com"],
                    "N" => &["nx.test"],
                    "D" => &["nd.test"],
                    _ => &["rd.test"],
                };
                for line in text {
                    f(line);
                }
                true
            },
            &mut |t, a| out.push((t.to_string(), format!("{a:?}"))),
        )
        .expect("export");
        let zero = "Local { v4: Some(0.0.0.0), v6: Some(::) }";
        let expected = [
            ("good.ads.com", "Passthru"),
            ("*.telemetry.corp", zero),
            ("www.google.com", "Cname(\"forcesafesearch.google.com\")"),
            ("intranet.corp", "Local { v4: Some(10.0.0.5), v6: None }"),
            ("*.lab.corp", "Local { v4: None, v6: Some(2001:db8::5) }"),
            ("cdn.ads.com", "Passthru"),
            ("*.cdn.ads.com", "Passthru"),
            ("ads.com", zero),
            ("*.ads.com", zero),
            ("*.good.ads.com", zero),
            ("nx.test", "NxDomain"),
            ("*.nx.test", "NxDomain"),
            ("nd.test", "NoData"),
            ("*.nd.test", "NoData"),
            ("rd.test", "Local { v4: Some(192.0.2.1), v6: None }"),
            ("*.rd.test", "Local { v4: Some(192.0.2.1), v6: None }"),
        ];
        let got: Vec<(&str, &str)> = out.iter().map(|(t, a)| (t.as_str(), a.as_str())).collect();
        assert_eq!(got, expected, "first action of a trigger wins");
        assert_eq!(
            warnings.len(),
            4,
            "regex rule, the Lab policy, the per-node rewrite and the log_only list: {warnings:?}"
        );
    }
}
