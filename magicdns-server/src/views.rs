//! Split-horizon views (docs/14 §1): the client IP picks a view (first CIDR match by priority, else
//! `default`). Lock-free on the query path: the table is swapped whole when the Control Plane changes it.
//!
//! A view is either layered over `default` (names it has no zone for fall back to `default`) or
//! `isolated` (docs/16 A5: no fallback; such names are answered as if no zone existed).
//!
//! Control Plane view ids map to the `u16` prefix of the LMDB keys. The mapping, the allocation counter
//! and the CIDR table are persisted together, so after a restart without the Control Plane clients still
//! get their view (ADR-002), and an index is never reused. Indexes are only allocated from a complete view
//! list (one that contains `default`); a snapshot with an unknown view id never invents one.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use magic_dns_core::store::{DEFAULT_VIEW, Store};
use magic_dns_proto::v1::ViewDef;
use serde::{Deserialize, Serialize};

use crate::acl::{Cidr, CidrTrie};

const STATE_KEY: &str = "views";
const DEFAULT_NAME: &str = "default";

/// Compiled view table: CIDR → position in `entries` (the lowest position wins, as in priority order).
#[derive(Debug, Default)]
struct Table {
    cidrs: CidrTrie<usize>,
    /// `(view index, isolated)` in priority order.
    entries: Vec<(u16, bool)>,
}

/// What survives a restart.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Persisted {
    /// Control Plane `view_id` → LMDB view index.
    ids: HashMap<String, u16>,
    /// Next index to hand out (never decreases: indexes of removed views are not reused).
    next: u16,
    /// `(index, cidrs)` ordered by priority, then name; the default view is not listed.
    table: Vec<(u16, Vec<String>)>,
    /// Indexes of isolated views (absent in blobs written before Onda 12 = none).
    #[serde(default)]
    isolated: Vec<u16>,
}

#[derive(Debug)]
pub struct Views {
    store: Arc<Store>,
    table: ArcSwap<Table>,
    state: Mutex<Persisted>,
}

fn compile(state: &Persisted) -> Table {
    let mut cidrs = CidrTrie::new();
    for (position, (_, specs)) in state.table.iter().enumerate() {
        for cidr in specs.iter().filter_map(|c| Cidr::parse(c).ok()) {
            cidrs.entry(cidr, || position);
        }
    }
    Table {
        cidrs,
        entries: state
            .table
            .iter()
            .map(|(index, _)| (*index, state.isolated.contains(index)))
            .collect(),
    }
}

impl Views {
    /// Loads the persisted mapping and table (the Control Plane refreshes them on the next `CheckState`).
    #[must_use]
    pub fn load(store: Arc<Store>) -> Arc<Self> {
        let state: Persisted = store
            .local_blob(STATE_KEY)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Arc::new(Self {
            store,
            table: ArcSwap::from_pointee(compile(&state)),
            state: Mutex::new(state),
        })
    }

    /// View index for a client (hot path: no allocation, no lock).
    #[must_use]
    pub fn select(&self, ip: IpAddr) -> u16 {
        self.pick(ip).0
    }

    /// View index for a client and whether names outside its zones fall back to `default`.
    #[must_use]
    pub fn pick(&self, ip: IpAddr) -> (u16, bool) {
        let table = self.table.load();
        let mut best: Option<usize> = None;
        table
            .cidrs
            .for_each_match(ip, |&p| best = Some(best.map_or(p, |b| b.min(p))));
        best.and_then(|p| table.entries.get(p))
            .map_or((DEFAULT_VIEW, true), |&(index, isolated)| {
                (index, !isolated)
            })
    }

    /// Whether the view at `index` is isolated (transfers, NOTIFY and UPDATE never use `default` then).
    #[must_use]
    pub fn isolated(&self, index: u16) -> bool {
        self.table
            .load()
            .entries
            .iter()
            .any(|&(i, isolated)| i == index && isolated)
    }

    /// LMDB index of a known Control Plane view; `None` until a complete view list mapped it.
    #[must_use]
    pub fn index_of(&self, view_id: &str) -> Option<u16> {
        self.state.lock().ok()?.ids.get(view_id).copied()
    }

    /// Applies the views of a `CheckState` answer. A list without `default` (older Control Plane, or a
    /// partial answer) changes nothing: the last known table keeps serving.
    pub fn update(&self, defs: &[ViewDef]) {
        if !defs.iter().any(|d| d.name == DEFAULT_NAME) {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let before = (
            state.ids.clone(),
            state.table.clone(),
            state.isolated.clone(),
        );
        let mut rows: Vec<(&ViewDef, u16)> = Vec::with_capacity(defs.len());
        for def in defs {
            let index = if def.name == DEFAULT_NAME {
                DEFAULT_VIEW
            } else if let Some(&i) = state.ids.get(&def.view_id).filter(|&&i| i != DEFAULT_VIEW) {
                i
            } else {
                state.next = state.next.max(1);
                let i = state.next;
                state.next = state.next.saturating_add(1);
                i
            };
            state.ids.insert(def.view_id.clone(), index);
            if index != DEFAULT_VIEW {
                rows.push((def, index));
            }
        }
        rows.sort_by(|(a, _), (b, _)| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        for (def, _) in &rows {
            for c in &def.cidrs {
                if let Err(e) = Cidr::parse(c) {
                    tracing::warn!(view = %def.name, cidr = %c, error = %e, "view CIDR ignored");
                }
            }
        }
        state.isolated = rows
            .iter()
            .filter(|(def, _)| def.isolated)
            .map(|(_, index)| *index)
            .collect();
        state.table = rows
            .into_iter()
            .map(|(def, index)| (index, def.cidrs.clone()))
            .collect();
        self.table.store(Arc::new(compile(&state)));
        if (
            state.ids.clone(),
            state.table.clone(),
            state.isolated.clone(),
        ) != before
        {
            self.persist(&state);
        }
    }

    fn persist(&self, state: &Persisted) {
        match serde_json::to_vec(state) {
            Ok(json) => {
                if let Err(e) = self.store.set_local_blob(STATE_KEY, Some(&json)) {
                    tracing::warn!(error = %e, "view state not persisted");
                }
            }
            Err(e) => tracing::warn!(error = %e, "view state not serialized"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(id: &str, name: &str, cidrs: &[&str], priority: i32) -> ViewDef {
        ViewDef {
            view_id: id.into(),
            name: name.into(),
            cidrs: cidrs.iter().map(|c| (*c).to_string()).collect(),
            priority,
            isolated: false,
        }
    }

    #[test]
    fn clients_pick_views_and_state_survives_restarts() {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        let views = Views::load(Arc::clone(&store));
        // Nothing known yet, and a list without `default` is ignored (no index invented).
        assert_eq!(views.index_of("D"), None);
        views.update(&[]);
        views.update(&[def("W", "wide", &["10.0.0.0/8"], 20)]);
        assert_eq!(views.index_of("W"), None);

        views.update(&[
            def("D", "default", &[], 1000),
            def("W", "wide", &["10.0.0.0/8"], 20),
            def("L", "lab", &["10.1.0.0/16", "fd00::/8"], 10),
        ]);
        let (lab, wide) = (
            views.index_of("L").expect("lab"),
            views.index_of("W").expect("wide"),
        );
        assert_eq!(views.index_of("D"), Some(DEFAULT_VIEW));
        assert!(lab != DEFAULT_VIEW && wide != DEFAULT_VIEW && lab != wide);
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert_eq!(views.select(ip("10.1.2.3")), lab, "lower priority wins");
        assert_eq!(views.select(ip("10.9.9.9")), wide);
        assert_eq!(views.select(ip("fd00::1")), lab);
        assert_eq!(views.select(ip("192.0.2.1")), DEFAULT_VIEW);

        // Restart without the Control Plane: the table is back; removed views never free their index.
        let reloaded = Views::load(Arc::clone(&store));
        assert_eq!(reloaded.select(ip("10.1.2.3")), lab);
        reloaded.update(&[
            def("D", "default", &[], 1000),
            def("N", "new", &["192.0.2.0/24"], 5),
        ]);
        let new = reloaded.index_of("N").expect("new");
        assert!(new > lab.max(wide), "indexes are never reused");
        assert_eq!(reloaded.select(ip("10.1.2.3")), DEFAULT_VIEW, "lab is gone");
    }

    /// docs/16 A5: an isolated view never falls back to `default`; turning `isolated` off (views delta)
    /// restores the fallback without a restart.
    #[test]
    fn isolated_views_do_not_fall_back_to_default() {
        use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RecordType};
        use magic_dns_core::resolve::{Outcome, Transport, answer_in};
        use magic_dns_core::store::{RecordData, ZoneData};

        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        store
            .replace_zone(&ZoneData {
                zone_id: "Z".into(),
                name: "corp.test.".into(),
                serial: 1,
                records: vec![RecordData {
                    name: "www.corp.test.".into(),
                    rtype: "A".into(),
                    content: "192.0.2.1".into(),
                    ttl: 60,
                    priority: None,
                }],
                ..ZoneData::default()
            })
            .expect("zone");
        let views = Views::load(Arc::clone(&store));
        let rcode = |views: &Views| {
            let (view, inherit) = views.pick("10.1.2.3".parse().expect("ip"));
            let mut q = Message::new(1, MessageType::Query, OpCode::Query);
            q.add_query(Query::query(
                Name::from_ascii("www.corp.test.").expect("name"),
                RecordType::A,
            ));
            let bytes = q.to_vec().expect("encode");
            let mut buf = [0u8; 512];
            buf[..bytes.len()].copy_from_slice(&bytes);
            let Outcome::Respond(n) = answer_in(
                &store,
                view,
                inherit,
                &mut buf,
                bytes.len(),
                Transport::Udp,
                false,
            ) else {
                panic!("local answer expected");
            };
            Message::from_vec(&buf[..n])
                .expect("decode")
                .metadata
                .response_code
        };
        let mut lab = def("L", "lab", &["10.0.0.0/8"], 10);
        lab.isolated = true;
        views.update(&[def("D", "default", &[], 1000), lab.clone()]);
        let index = views.index_of("L").expect("lab");
        assert!(views.isolated(index));
        assert_eq!(
            rcode(&views),
            ResponseCode::Refused,
            "no zone in the isolated view"
        );
        lab.isolated = false;
        views.update(&[def("D", "default", &[], 1000), lab]);
        assert_eq!(
            rcode(&views),
            ResponseCode::NoError,
            "falls back to default"
        );
        assert!(
            !Views::load(Arc::clone(&store)).isolated(index),
            "persisted"
        );
    }
}
