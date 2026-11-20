"""Imprime os contadores de cache do magic-dnsd (Prometheus) como JSON: python3 metrics.py <host>."""
import json
import sys
import urllib.request

WANT = ("magicdns_cache_hits_total", "magicdns_cache_misses_total", "magicdns_filter_blocked_total",
        "magicdns_queries_total", "magicdns_dropped_total")

text = urllib.request.urlopen(f"http://{sys.argv[1]}:9153/metrics", timeout=5).read().decode()
out = {}
for line in text.splitlines():
    if line.startswith("#"):
        continue
    name, _, value = line.rpartition(" ")
    base = name.split("{")[0]
    if base in WANT:
        out[base] = out.get(base, 0) + float(value)
print(json.dumps(out))
