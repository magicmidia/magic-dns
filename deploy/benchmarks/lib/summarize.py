"""Tabelas Markdown a partir das linhas JSONL de results/ (stdin): cat results/*.jsonl | python3 summarize.py"""
import json
import sys

TITLES = {
    "auth": "Cenário 1 — autoritativo (100k zonas / ~1M registros)",
    "cache": "Cenário 2 — recursivo, ~95% cache hit",
    "cache-iterative": "Cenário 2 — recursivo iterativo (raiz local), ~95% cache hit",
    "filter": "Cenário 3 — filtro (1M domínios + 500 regex)",
    "storm-baseline": "Cenário 4 — linha de base (sem escritas)",
    "storm": "Cenário 4 — write storm (escritas LMDB concorrentes)",
    "storm-real-baseline": "Cenário 4, caminho real — linha de base (stack E2E, sem publicações)",
    "storm-real": "Cenário 4, caminho real — Control Plane → gateway → NATS → nó",
}


def mb(kb):
    return f"{kb / 1024:.1f}" if kb else "–"


def fmt(v):
    return "–" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))


def main():
    rows = [json.loads(line) for line in sys.stdin if line.strip()]
    print("<!-- gerado por lib/summarize.py — não editar à mão -->")
    for sc, title in TITLES.items():
        sel = [r for r in rows if r.get("scenario") == sc]
        if not sel:
            continue
        print(f"\n### {title}\n")
        print("| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |")
        print("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
        for r in sel:
            idle, load = r.get("rss_idle", {}), r.get("rss_load", {})
            mode = r["mode"] + (f" {r['rate'] // 1000}k" if r["mode"] == "rate" else "")
            extra = []
            if "hit_ratio" in r:
                extra.append(f"hit {r['hit_ratio'] * 100:.1f}%")
            if "zone_updates_per_min" in r:
                extra.append(f"{r['zone_updates_per_min']} upd/min")
            if "writer_failures" in r:
                extra.append(f"falhas {r['writer_failures']}")
            if "prop_p50_ms" in r:
                extra.append(
                    f"propagação p50 {r['prop_p50_ms']} / p99 {r['prop_p99_ms']} / máx {r['prop_max_ms']} ms "
                    f"({r['revisions_seen']} revisões vistas); publicação p99 {r['publish_p99_ms']} ms"
                )
            if sc == "filter":
                extra.append(r["file"].rsplit("/", 1)[-1])
            rc = r.get("rcodes", {})
            if rc and set(rc) != {"NOERROR"}:
                extra.append(" ".join(f"{k} {v}" for k, v in sorted(rc.items())))
            print(
                f"| {r['target']} {r.get('version', '').split(' (')[0].replace('magic-dnsd ', '')} | {r['config']} | {r['family']} | {mode} "
                f"| {r['qps']:,} | {fmt(r.get('p50_ms'))} | {fmt(r.get('p95_ms'))} | {fmt(r.get('p99_ms'))} "
                f"| {fmt(r.get('p99.9_ms'))} | {r['lost']} | {mb(idle.get('rss_kb'))} ({mb(idle.get('anon_kb'))}) "
                f"| {mb(load.get('hwm_kb'))} ({mb(load.get('anon_kb'))}) | {'; '.join(extra)} |"
            )


if __name__ == "__main__":
    main()
