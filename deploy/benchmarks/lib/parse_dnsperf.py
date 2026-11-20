"""Lê a saída do dnsperf (com -O latency-histogram) na stdin e imprime uma linha JSON.

Uso: dnsperf ... -O latency-histogram 2>&1 | python3 parse_dnsperf.py '<json com metadados>'
Percentis: limite superior do bucket do histograma onde a contagem acumulada atinge p.
"""
import json
import re
import sys

NUM = r"([0-9.]+)"


def percentiles(buckets, ps):
    total = sum(c for _, c in buckets)
    out = {}
    if not total:
        return {f"p{p}_ms": None for p in ps}
    for p in ps:
        need, acc = total * p / 100.0, 0
        for upper, count in buckets:
            acc += count
            if acc >= need:
                out[f"p{p}_ms"] = round(upper * 1000, 4)
                break
    return out


def parse(text):
    def grab(pattern, cast=float):
        m = re.search(pattern, text)
        return cast(m.group(1)) if m else None

    buckets = [
        (float(m.group(2)), int(m.group(3)))
        for m in re.finditer(r"^\s+" + NUM + r" - " + NUM + r":\s+(\d+)\s*$", text, re.M)
    ]
    r = {
        "sent": grab(r"Queries sent:\s+(\d+)", int),
        "completed": grab(r"Queries completed:\s+(\d+)", int),
        "lost": grab(r"Queries lost:\s+(\d+)", int),
        "qps": grab(r"Queries per second:\s+" + NUM),
        "runtime_s": grab(r"Run time \(s\):\s+" + NUM),
        "avg_ms": grab(r"Average Latency \(s\):\s+" + NUM),
        "max_ms": grab(r"Average Latency \(s\):.*max " + NUM),
        "rcodes": dict(
            (k, int(v)) for k, v in re.findall(r"([A-Z]+) (\d+) \(", grab(r"Response codes:\s+(.*)", str) or "")
        ),
    }
    for k in ("avg_ms", "max_ms"):
        if r[k] is not None:
            r[k] = round(r[k] * 1000, 4)
    if r["qps"] is not None:
        r["qps"] = round(r["qps"])
    r.update(percentiles(buckets, (50, 95, 99, 99.9)))
    return r


def _selftest():
    sample = """  Queries sent:         10
  Queries completed:    10 (100.00%)
  Queries lost:         0 (0.00%)
  Response codes:       NOERROR 9 (90.00%), NXDOMAIN 1 (10.00%)
  Run time (s):         1.0
  Queries per second:   10.0
  Average Latency (s):  0.000100 (min 0.000050, max 0.000900)
  Latency bucket (s):   answer count
  0.000050 - 0.000050:  5
  0.000100 - 0.000101:  4
  0.000800 - 0.000900:  1
"""
    r = parse(sample)
    assert r["p50_ms"] == 0.05 and r["p95_ms"] == 0.9 and r["p99_ms"] == 0.9, r
    assert r["rcodes"] == {"NOERROR": 9, "NXDOMAIN": 1} and r["lost"] == 0, r


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        _selftest()
        print("ok")
        sys.exit(0)
    meta = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
    text = sys.stdin.read()
    result = parse(text)
    if result["sent"] is None:
        sys.stderr.write(text[-4000:])
        sys.exit("dnsperf output not recognised")
    meta.update(result)
    print(json.dumps(meta, sort_keys=True))
