//! Benchmark data loader (deploy/benchmarks, docs/03 §6) — not for production.
//!
//! Writes synthetic zones and a filter bundle straight into a node's LMDB (no Control Plane needed)
//! and the `dnsperf` query files for the mandatory scenarios.
//!
//! `magic-dnsd-bench-load --dir <lmdb dir> [--zones 100000] [--records 10]
//!   [--filter-domains 1000000] [--filter-regex 500] [--out <dir for query files>]`

use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::Context;
use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData, ZoneKind};

#[derive(Debug)]
struct Args {
    dir: PathBuf,
    out: PathBuf,
    zones: usize,
    records: usize,
    filter_domains: usize,
    filter_regex: usize,
}

fn parse() -> anyhow::Result<Args> {
    let mut a = Args {
        dir: PathBuf::from("./bench-data/lmdb"),
        out: PathBuf::from("./bench-data"),
        zones: 100_000,
        records: 10,
        filter_domains: 1_000_000,
        filter_regex: 500,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().with_context(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--dir" => a.dir = value()?.into(),
            "--out" => a.out = value()?.into(),
            "--zones" => a.zones = value()?.parse()?,
            "--records" => a.records = value()?.parse()?,
            "--filter-domains" => a.filter_domains = value()?.parse()?,
            "--filter-regex" => a.filter_regex = value()?.parse()?,
            _ => anyhow::bail!("unknown flag {flag}"),
        }
    }
    Ok(a)
}

fn record(name: String, rtype: &str, content: String) -> RecordData {
    RecordData {
        name,
        rtype: rtype.into(),
        content,
        ttl: 3600,
        priority: None,
    }
}

fn main() -> anyhow::Result<()> {
    let a = parse()?;
    std::fs::create_dir_all(&a.out)?;
    // 1M records ≈ 1–2 GB of LMDB pages with headroom.
    let store = Store::open(&a.dir, 8 << 30)?;

    let mut auth = String::with_capacity(a.zones * a.records * 32);
    for z in 0..a.zones {
        let apex = format!("z{z}.bench.test.");
        let mut records = vec![record(apex.clone(), "NS", format!("ns1.{apex}"))];
        records.push(record(format!("ns1.{apex}"), "A", "192.0.2.53".into()));
        for r in 0..a.records.saturating_sub(1) {
            let host = format!("h{r}.{apex}");
            let ip = format!("10.{}.{}.{}", (z >> 8) & 0xFF, z & 0xFF, r & 0xFF);
            let _ = writeln!(auth, "{host} A");
            records.push(record(host, "A", ip));
        }
        store.replace_zone(&ZoneData {
            zone_id: format!("BENCH{z:08}"),
            name: apex.clone(),
            serial: 1,
            soa: SoaData {
                primary_ns: format!("ns1.{apex}"),
                admin_email: format!("hostmaster@{}", apex.trim_end_matches('.')),
                refresh: 3600,
                retry: 600,
                expire: 1_209_600,
                minimum: 300,
            },
            records,
            kind: ZoneKind::Native,
            ..ZoneData::default()
        })?;
        if z % 10_000 == 0 {
            eprintln!("zones: {z}/{}", a.zones);
        }
    }
    std::fs::write(a.out.join("queries-auth.txt"), auth)?;

    if a.filter_domains > 0 || a.filter_regex > 0 {
        let domains: Vec<String> = (0..a.filter_domains)
            .map(|i| format!("blocked{i}.ads.test"))
            .collect();
        let list =
            magic_dns_filter::DomainList::compile("bench", domains.iter().map(String::as_str));
        let rules: Vec<serde_json::Value> = (0..a.filter_regex)
            .map(|i| serde_json::json!({"action": "deny", "type": "regex", "pattern": format!("^r{i}x[0-9]+\\.track\\.test$")}))
            .collect();
        let bundle = serde_json::json!({
            "revision": 1,
            "default_block_mode": "nxdomain",
            "blocklists": [{"id": "BENCHLIST", "sha256": "bench", "entries": a.filter_domains}],
            "global_rules": rules,
            "policies": [{"id": "BENCHPOLICY", "name": "bench", "blocklist_ids": ["BENCHLIST"], "block_mode": "nxdomain"}]
        });
        store.update_filter_blobs(
            &[
                ("bundle".into(), serde_json::to_vec(&bundle)?),
                ("list:BENCHLIST".into(), list.to_blob()),
            ],
            &["bundle".into(), "list:BENCHLIST".into()],
        )?;
        // Half blocked, half allowed authoritative names: measures the filter's added latency.
        let mut q = String::new();
        for i in 0..100_000usize {
            if i % 2 == 0 {
                let _ = writeln!(
                    q,
                    "blocked{}.ads.test A",
                    (i * 7919) % a.filter_domains.max(1)
                );
            } else {
                let _ = writeln!(
                    q,
                    "h{}.z{}.bench.test A",
                    i % a.records.max(2).saturating_sub(1),
                    i % a.zones.max(1)
                );
            }
        }
        std::fs::write(a.out.join("queries-filter.txt"), q)?;
    }
    eprintln!(
        "done: {} zones, {} filter domains, {} regex",
        a.zones, a.filter_domains, a.filter_regex
    );
    Ok(())
}
