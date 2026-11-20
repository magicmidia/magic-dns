"""Cenário 1 para BIND/PowerDNS: as mesmas zonas que o magic-dnsd-bench-load grava no LMDB.

Uso: python3 gen_bind.py <dir> [zonas] [registros]
Gera <dir>/named-auth.conf, <dir>/zones/*.db e <dir>/queries-auth.txt (mesma ordem do loader).
Espelha magicdns-server/src/bin/magic-dnsd-bench-load.rs: NS no apex, ns1 A 192.0.2.53 e
(registros-1) hosts h{r} A 10.{z>>8&255}.{z&255}.{r&255}, TTL 3600, SOA 3600/600/1209600/300.
"""
import os
import sys

OPTIONS = """options {
    directory "/var/cache/bind";
    listen-on { any; };
    listen-on-v6 { any; };
    recursion no;
    allow-query { any; };
    allow-transfer { none; };
    notify no;
};
logging { category default { default_stderr; }; category lame-servers { null; }; };
"""


def zone_text(z: int, records: int) -> str:
    apex = f"z{z}.bench.test."
    lines = [
        f"$ORIGIN {apex}",
        "$TTL 3600",
        f"@ IN SOA ns1.{apex} hostmaster.z{z}.bench.test. 1 3600 600 1209600 300",
        f"@ IN NS ns1.{apex}",
        "ns1 IN A 192.0.2.53",
    ]
    for r in range(max(records - 1, 0)):
        lines.append(f"h{r} IN A 10.{(z >> 8) & 0xFF}.{z & 0xFF}.{r & 0xFF}")
    return "\n".join(lines) + "\n"


def main() -> None:
    out = sys.argv[1]
    zones = int(sys.argv[2]) if len(sys.argv) > 2 else 100_000
    records = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    zdir = os.path.join(out, "zones")
    os.makedirs(zdir, exist_ok=True)
    with open(os.path.join(out, "named-auth.conf"), "w") as conf, open(
        os.path.join(out, "queries-auth.txt"), "w"
    ) as q:
        conf.write(OPTIONS)
        for z in range(zones):
            path = os.path.join(zdir, f"z{z}.db")
            with open(path, "w") as f:
                f.write(zone_text(z, records))
            conf.write(f'zone "z{z}.bench.test" {{ type primary; file "{path}"; }};\n')
            for r in range(max(records - 1, 0)):
                q.write(f"h{r}.z{z}.bench.test. A\n")
    assert os.path.getsize(os.path.join(out, "queries-auth.txt")) > 0
    print(f"bind data: {zones} zones x {records} records in {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
