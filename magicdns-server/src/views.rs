//! Split-horizon views (docs/14 §1): the client IP picks a view (first CIDR match by priority, else
//! `default`). Lock-free on the query path: the table is swapped whole when the Control Plane changes it.
//! Control Plane view ids map to the `u16` prefix of the LMDB keys; the mapping is persisted so zones
//! stay addressable across restarts, and an index is never reused.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use magic_dns_core::store::{DEFAULT_VIEW, Store};
use magic_dns_proto::v1::ViewDef;

use crate::acl::Cidr;

const MAPPING_KEY: &str = "views";
const DEFAULT_NAME: &str = "default";

#[derive(Debug)]
struct Entry {
    index: u16,
    cidrs: Vec<Cidr>,
}

#[derive(Debug)]
pub struct Views {
    store: Arc<Store>,
    /// Ordered by priority, then name; the default view is not in the table (it is the fallback).
    table: ArcSwap<Vec<Entry>>,
    /// Control Plane `view_id` → LMDB view index.
    ids: Mutex<HashMap<String, u16>>,
}

impl Views {
    /// Loads the persisted id → index mapping (the table itself comes with the next `CheckState`).
    #[must_use]
    pub fn load(store: Arc<Store>) -> Arc<Self> {
        let ids = store
            .local_blob(MAPPING_KEY)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Arc::new(Self {
            store,
            table: ArcSwap::from_pointee(Vec::new()),
            ids: Mutex::new(ids),
        })
    }

    /// View index for a client (hot path: no allocation, no lock).
    #[must_use]
    pub fn select(&self, ip: IpAddr) -> u16 {
        self.table
            .load()
            .iter()
            .find(|e| e.cidrs.iter().any(|c| c.contains(ip)))
            .map_or(DEFAULT_VIEW, |e| e.index)
    }

    /// LMDB index of a Control Plane view (allocated and persisted the first time it is seen).
    pub fn index_for(&self, view_id: &str) -> u16 {
        let Ok(mut ids) = self.ids.lock() else {
            return DEFAULT_VIEW;
        };
        if let Some(&i) = ids.get(view_id) {
            return i;
        }
        let next = ids
            .values()
            .copied()
            .max()
            .unwrap_or(DEFAULT_VIEW)
            .saturating_add(1);
        ids.insert(view_id.to_owned(), next);
        self.persist(&ids);
        next
    }

    /// Replaces the table with the views of a `CheckState` answer.
    pub fn update(&self, defs: &[ViewDef]) {
        let mut entries: Vec<(&ViewDef, Entry)> = Vec::with_capacity(defs.len());
        for def in defs {
            if def.name == DEFAULT_NAME {
                // The default view always lives at index 0, whatever its id.
                if let Ok(mut ids) = self.ids.lock() {
                    if ids.insert(def.view_id.clone(), DEFAULT_VIEW) != Some(DEFAULT_VIEW) {
                        self.persist(&ids);
                    }
                }
                continue;
            }
            let cidrs: Vec<Cidr> = def
                .cidrs
                .iter()
                .filter_map(|c| match Cidr::parse(c) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        tracing::warn!(view = %def.name, cidr = %c, error = %e, "view CIDR ignored");
                        None
                    }
                })
                .collect();
            let index = self.index_for(&def.view_id);
            entries.push((def, Entry { index, cidrs }));
        }
        entries.sort_by(|(a, _), (b, _)| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        self.table
            .store(Arc::new(entries.into_iter().map(|(_, e)| e).collect()));
    }

    fn persist(&self, ids: &HashMap<String, u16>) {
        match serde_json::to_vec(ids) {
            Ok(json) => {
                if let Err(e) = self.store.set_local_blob(MAPPING_KEY, Some(&json)) {
                    tracing::warn!(error = %e, "view mapping not persisted");
                }
            }
            Err(e) => tracing::warn!(error = %e, "view mapping not serialized"),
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
        }
    }

    #[test]
    fn clients_pick_views_by_priority_and_indexes_survive_restarts() {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        let views = Views::load(Arc::clone(&store));
        views.update(&[
            def("D", "default", &[], 1000),
            def("W", "wide", &["10.0.0.0/8"], 20),
            def("L", "lab", &["10.1.0.0/16", "fd00::/8"], 10),
        ]);
        let (lab, wide) = (views.index_for("L"), views.index_for("W"));
        assert_ne!(lab, wide);
        assert_eq!(views.index_for("D"), DEFAULT_VIEW);
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert_eq!(views.select(ip("10.1.2.3")), lab, "lower priority wins");
        assert_eq!(views.select(ip("10.9.9.9")), wide);
        assert_eq!(views.select(ip("fd00::1")), lab);
        assert_eq!(views.select(ip("192.0.2.1")), DEFAULT_VIEW);

        let reloaded = Views::load(store);
        assert_eq!(reloaded.index_for("L"), lab);
        assert_eq!(
            reloaded.index_for("NEW"),
            lab.max(wide) + 1,
            "indexes are never reused"
        );
    }
}
