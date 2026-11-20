"""Veredito do soak: CSV de amostras na stdin.

Uso: python3 soak_check.py <rss_growth_max_kb> <fd_growth_max> <panics> <alive> '<json do dnsperf>' [aquecimento_s]
Crescimento = mediana das 5 últimas amostras - mediana das 5 primeiras após o aquecimento (o maior entre
10% das amostras, 3 amostras e aquecimento_s — o cache recursivo leva minutos para encher). Vazamento = crescimento acima do limite E tendência monotônica (>= 70% dos
deltas entre janelas de 5 amostras não negativos); um degrau único (ex.: cache enchendo) não reprova.
"""
import csv
import json
import statistics
import sys


def verdict(rows, growth_max, fd_max, panics, alive, load, warmup_s=0):
    # Aquecimento: 10% das amostras ou warmup_s (tempo de encher o cache), o que for maior.
    t0 = int(rows[0]["epoch"])
    skip = max(3, len(rows) // 10, sum(int(r["epoch"]) - t0 < warmup_s for r in rows))
    body = rows[skip:] if len(rows) > skip + 10 else rows
    anon = [int(r["anon_kb"]) for r in body]
    fds = [int(r["fds"]) for r in body]
    head, tail = statistics.median(anon[:5]), statistics.median(anon[-5:])
    windows = [statistics.median(anon[i:i + 5]) for i in range(0, len(anon) - 4, 5)]
    deltas = [b - a for a, b in zip(windows, windows[1:])]
    monotonic = sum(d >= 0 for d in deltas) / len(deltas) if deltas else 0.0
    growth = tail - head
    secs = int(rows[-1]["epoch"]) - int(rows[0]["epoch"]) if len(rows) > 1 else 0
    slope_kb_h = growth / ((int(body[-1]["epoch"]) - int(body[0]["epoch"])) / 3600) if len(body) > 1 and body[-1]["epoch"] != body[0]["epoch"] else 0.0
    cpu_s = (int(rows[-1]["cpu_ticks"]) - int(rows[0]["cpu_ticks"])) / 100
    lost_pct = 100 * load.get("lost", 0) / max(load.get("sent", 0) or 1, 1)
    reasons = []
    if panics:
        reasons.append(f"{panics} panics")
    if not alive:
        reasons.append("daemon saiu")
    if growth > growth_max and monotonic >= 0.7:
        reasons.append(f"RSS anon +{growth} kB monotônico ({monotonic:.0%})")
    if max(fds) - fds[0] > fd_max:
        reasons.append(f"FDs +{max(fds) - fds[0]}")
    if lost_pct > 0.1:
        reasons.append(f"perda {lost_pct:.3f}%")
    return {
        "scenario": "soak", "pass": not reasons, "reasons": reasons, "duration_s": secs, "samples": len(rows),
        "rss_kb_first": int(rows[0]["rss_kb"]), "rss_kb_last": int(rows[-1]["rss_kb"]),
        "rss_kb_max": max(int(r["rss_kb"]) for r in rows), "anon_kb_head": head, "anon_kb_tail": tail,
        "anon_growth_kb": growth, "anon_slope_kb_per_h": round(slope_kb_h, 1), "monotonic": round(monotonic, 2),
        "fds_first": fds[0], "fds_max": max(fds), "threads_max": max(int(r["threads"]) for r in rows),
        "cpu_s": cpu_s, "panics": panics, "warmup_samples": skip, "load": {k: load.get(k) for k in ("qps", "sent", "lost", "p50_ms", "p99_ms", "p99.9_ms", "max_ms", "rcodes", "version", "config", "rate")},
    }


def _selftest():
    flat = [{"epoch": i * 60, "rss_kb": 30000, "anon_kb": 10000 + (i % 3), "file_kb": 0, "fds": 40, "threads": 20, "cpu_ticks": i} for i in range(60)]
    assert verdict(flat, 20480, 64, 0, True, {"sent": 10, "lost": 0})["pass"]
    leak = [dict(r, anon_kb=10000 + 1000 * i) for i, r in enumerate(flat)]
    assert not verdict(leak, 20480, 64, 0, True, {"sent": 10, "lost": 0})["pass"]
    assert not verdict(flat, 20480, 64, 1, True, {"sent": 10, "lost": 0})["pass"]
    # Cache enchendo nos primeiros 10 min e depois estável: reprova sem aquecimento, passa com ele.
    fill = [dict(r, anon_kb=10000 + 3000 * min(i, 15)) for i, r in enumerate(flat)]
    assert not verdict(fill, 20480, 64, 0, True, {"sent": 10, "lost": 0})["pass"]
    assert verdict(fill, 20480, 64, 0, True, {"sent": 10, "lost": 0}, warmup_s=900)["pass"]


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        _selftest()
        print("ok")
        sys.exit(0)
    growth_max, fd_max, panics = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
    alive = sys.argv[4] == "true"
    try:
        load = json.loads(sys.argv[5])
    except (IndexError, ValueError):
        load = {}
    warmup_s = int(sys.argv[6]) if len(sys.argv) > 6 else 0
    rows = list(csv.DictReader(sys.stdin))
    if not rows:
        sys.exit("sem amostras")
    print(json.dumps(verdict(rows, growth_max, fd_max, panics, alive, load, warmup_s), ensure_ascii=False))
