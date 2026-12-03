"""Cenário 2 (recursivo, ~95% cache hit): zona do autoritativo upstream e arquivos de consulta.

Uso: python3 gen_cache.py <dir> [linhas] [nomes_quentes] [fração_miss]
- cache.test.db: h0..h{N-1}.hot.cache.test A + curinga *.miss.cache.test (TTL 3600);
- queries-hot.txt: cada nome quente uma vez (aquecimento do cache);
- queries-cache-{a,b}.txt: `linhas` (a) e `linhas`/3 (b) consultas; com prob. 1-fração_miss um nome
  quente, senão um nome único (m{i}/n{i}.miss.cache.test, nunca repetido) => após o aquecimento,
  hit ratio ~= 1-fração_miss enquanto o dnsperf não der a volta no arquivo (o run.sh usa -n 1).
- named-upstream.conf / named-recursive.conf / named-iterative.conf copiados de conf/;
- modo iterativo, hierarquia raiz → TLD → autoritativo em três BIND: root.hints e root-iter.db (raiz em
  10.89.53.21, delega test.), tld.db (TLD test. em 10.89.53.22, delega cache.test para o upstream 10.89.53.20)
  e named-root.conf / named-tld.conf. `--conf` só (re)grava esses arquivos.
"""
import os
import random
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def conf(out: str) -> None:
    with open(os.path.join(out, "root.hints"), "w") as h:
        h.write(". 3600000 IN NS ns.root.\nns.root. 3600000 IN A 10.89.53.21\n")
    with open(os.path.join(out, "root-iter.db"), "w") as z:
        # ns.root. and not ns.root.test.: the test. delegation would hide it.
        z.write("$TTL 86400\n@ IN SOA ns.root. hostmaster.root. 1 3600 600 1209600 300\n")
        z.write("@ IN NS ns.root.\nns.root. IN A 10.89.53.21\n")
        z.write("test. IN NS ns.tld.test.\nns.tld.test. IN A 10.89.53.22\n")
    with open(os.path.join(out, "tld.db"), "w") as z:
        z.write("$ORIGIN test.\n$TTL 86400\n")
        z.write("@ IN SOA ns.tld hostmaster.tld 1 3600 600 1209600 300\n@ IN NS ns.tld\nns.tld IN A 10.89.53.22\n")
        z.write("cache IN NS ns1.cache\nns1.cache IN A 10.89.53.20\n")
    for name in ("named-upstream.conf", "named-recursive.conf", "named-iterative.conf", "named-root.conf", "named-tld.conf"):
        shutil.copy(os.path.join(HERE, "conf", name), os.path.join(out, name))


def main() -> None:
    out = sys.argv[1]
    if sys.argv[2:] == ["--conf"]:
        conf(out)
        return
    lines = int(sys.argv[2]) if len(sys.argv) > 2 else 10_000_000
    hot = int(sys.argv[3]) if len(sys.argv) > 3 else 10_000
    miss = float(sys.argv[4]) if len(sys.argv) > 4 else 0.05
    os.makedirs(out, exist_ok=True)
    # Raiz falsa no upstream: o refresh periódico da raiz (PowerDNS) e o secpoll recebem respostas
    # autoritativas em vez de REFUSED, que faria o recursivo "estrangular" o único servidor.
    with open(os.path.join(out, "root.db"), "w") as z:
        z.write("$TTL 86400\n@ IN SOA ns.root.test. hostmaster.root.test. 1 3600 600 1209600 300\n")
        z.write("@ IN NS ns.root.test.\nns.root.test. IN A 10.89.53.20\n")
        z.write("cache.test. IN NS ns1.cache.test.\nns1.cache.test. IN A 10.89.53.20\n")
    with open(os.path.join(out, "cache.test.db"), "w") as z:
        z.write("$ORIGIN cache.test.\n$TTL 3600\n")
        z.write("@ IN SOA ns1 hostmaster 1 3600 600 1209600 300\n@ IN NS ns1\nns1 IN A 10.89.53.20\n")
        z.write("*.miss IN A 192.0.2.1\n")
        for i in range(hot):
            z.write(f"h{i}.hot IN A 192.0.2.{i % 250 + 1}\n")
    with open(os.path.join(out, "queries-hot.txt"), "w") as f:
        f.writelines(f"h{i}.hot.cache.test. A\n" for i in range(hot))
    rng = random.Random(53)
    # Dois arquivos com prefixos de miss distintos: a rodada de vazão máxima (a) não "aquece"
    # os misses da rodada de latência a taxa fixa (b) no mesmo processo.
    for suffix, prefix, n in (("a", "m", lines), ("b", "n", max(lines // 3, 1))):
        misses = 0
        with open(os.path.join(out, f"queries-cache-{suffix}.txt"), "w") as f:
            buf = []
            for _ in range(n):
                if rng.random() < miss:
                    buf.append(f"{prefix}{misses}.miss.cache.test. A\n")
                    misses += 1
                else:
                    buf.append(f"h{rng.randrange(hot)}.hot.cache.test. A\n")
                if len(buf) >= 100_000:
                    f.writelines(buf)
                    buf.clear()
            f.writelines(buf)
        assert 0 < misses < n
        print(f"queries-cache-{suffix}: {n} queries, {misses} unique misses", file=sys.stderr)
    conf(out)


if __name__ == "__main__":
    main()
