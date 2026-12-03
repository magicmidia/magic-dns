# Resultados dos benchmarks — Onda 11

> Medido numa estação de desenvolvimento (WSL2 + podman rootless), com o servidor sob teste limitado
> por **cota CFS de 4 CPUs e 4 GiB** e o gerador de carga na mesma máquina, pela bridge do podman.
> Testes em hardware dedicado, de longa duração (72 h) e em ARM ficam fora do Roadmap (decisão do
> usuário na Onda 12); os números abaixo são a referência do projeto.

## Ambiente

| Item | Valor |
|---|---|
| Data | 2026-11-20 |
| CPU | AMD Ryzen 9 7900X (12C/24T), 24 CPUs visíveis no WSL2 |
| Memória | 15,2 GiB (VM do WSL2) |
| Kernel | 6.18.33.2-microsoft-standard-WSL2 (io_uring habilitado) |
| Containers | podman 6.1.0 rootless (podman machine `wsl`), crun, cgroups v2, rede bridge `magicdns-bench` (netavark), IPv4 + IPv6 |
| Limites do sistema sob teste | `--cpus 4 --memory 4g` (cota; o rootless não delega `cpuset`) — mesmos limites para o upstream do cenário 2 |
| Gerador | dnsperf 2.14.0 (Debian 13), 8 threads, 256 clientes, 500 consultas em voo, sem limite de CPU; flamethrower 0.11.0 |
| magic-dnsd | 0.11.0, `cargo build --release -p magic-dnsd --features io-uring` (Ubuntu 26.04 / glibc 2.43), nó não registrado (só LMDB local), telemetria ligada (padrão), DNSSEC off no recursivo |
| Comparadores | BIND 9.20.31, PowerDNS Authoritative 4.9.18 (backend bind, padrões), PowerDNS Recursor 5.4.9 (padrões) |

Duração: 30 s por rodada (10 s de aquecimento antes). `max` = vazão máxima (latência de fila,
≈ 500 em voo / QPS); `rate 50k` = latência a 50.000 QPS fixos. Uma rodada por linha: a variação
entre rodadas idênticas da vazão máxima ficou em **±15–20%** neste host (ex.: 225k–279k para a
mesma config), então diferenças menores que isso não são conclusivas. RSS ocioso medido após a
carga dos dados (e, no cenário 2, após aquecer os 10k nomes quentes); "pico" = `VmHWM` ao fim;
entre parênteses o RSS anônimo (heap) — o resto do RSS do magic-dnsd é página do LMDB mapeada.

## Resumo

| Meta (PRD/Roadmap) | Medido aqui | Situação |
|---|---|---|
| ≥ 100k QPS em cache hit (4 vCPU) | 207k–238k QPS a 95% de hit encaminhando (BIND 143k, PowerDNS Recursor 161k); 148k iterando a partir de raiz local (BIND 126k, PowerDNS 127k) | atingida |
| p99 < 1 ms | a 50k QPS: p99 0,17–0,41 ms (autoritativo, todas as configs), 0,42–0,46 ms (recursivo 95% hit); na saturação p99 2,5–3 ms (fila do gerador) e até 120 ms nos misses do recursivo | atingida fora da saturação |
| < 50 MB RAM em repouso | autoritativo 100k zonas: 11,8 MB anônimos (114 MB RSS com páginas do LMDB); recursivo com 10k nomes em cache: 58 MB anônimos | atingida só sem cache quente — ver problema 2 |
| Filtro: overhead < 50 µs | sem diferença mensurável a 50k QPS (p50 0,111 ms com e sem filtro; resolução ~2–4 µs, ruído entre rodadas ~4 µs) | atingida |
| Write storm: zero perda | caminho real (Control Plane → gateway → NATS → nó): 1.000 revisões/min com 50k QPS, 82 de 5,75M consultas sem resposta (0,0014%) contra 390 na linha de base sem publicações — ruído do host compartilhado, não do storm; propagação p50 27 ms / p99 524 ms. Aproximação LMDB: 1.009 regravações/min, 0 perdas, p99 0,179 ms (linha de base 0,175 ms) | atingida (perdas já presentes na linha de base, ver desvios) |
| 72 h sem panics/leaks | soak de 35 min: 0 panics, 0 perdas, FDs estáveis; RSS estável após o cache encher (veredito automático reprovou por aquecimento curto, aprovado com 15 min — ver Soak) | atingida na rodada de 35 min (72 h fora do Roadmap) |

**Melhor configuração do magic-dnsd** (neste host): `workers` = número de CPUs (4), `io_uring =
false` (epoll + `recvmmsg`/`sendmmsg`), `udp_batch = 32`. `cpu_pinning = true` não piorou e deu a
maior vazão IPv4 com 4 workers (279k), mas está dentro do ruído. `workers = 8` numa cota de 4 CPUs
dá mais vazão (338k IPv4) porém p99 de 13–40 ms na saturação (throttling da cota); `workers = 2`
limita a ~120k. **io_uring foi pior em todas as rodadas a taxa fixa** (p50 +25–35 µs) e não
ganhou vazão de forma consistente — ver problema 1.

## Tabelas

<!-- tabelas geradas por `./run.sh summary` (lib/summarize.py) a partir de results/*.jsonl -->

### Cenário 1 — autoritativo (100k zonas / ~1M registros)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 225,331 | 0.131 | 2.623 | 2.815 | 3.071 | 1843 | 113.8 (11.8) | 250.6 (12.2) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.155 | 0.211 | 2.751 | 0 | 113.8 (11.8) | 250.6 (12.2) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet6 | max | 270,097 | 0.847 | 2.111 | 2.559 | 3.263 | 1568 | 113.8 (11.8) | 250.7 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.111 | 0.159 | 0.187 | 0.655 | 0 | 113.8 (11.8) | 250.7 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet | max | 249,626 | 0.655 | 2.239 | 2.751 | 4.351 | 1732 | 113.9 (12.0) | 250.6 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet | rate 50k | 49,999 | 0.135 | 0.191 | 0.231 | 0.471 | 0 | 113.9 (12.0) | 250.6 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet6 | max | 211,482 | 0.335 | 2.687 | 3.135 | 5.119 | 1852 | 113.9 (12.0) | 250.7 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.143 | 0.207 | 0.247 | 1.087 | 0 | 113.9 (12.0) | 250.7 (12.4) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet | max | 127,319 | 1.919 | 2.751 | 3.007 | 3.391 | 1942 | 112.8 (11.0) | 249.5 (11.4) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.113 | 0.175 | 0.219 | 0.367 | 0 | 112.8 (11.0) | 249.8 (11.8) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet6 | max | 118,016 | 1.567 | 3.007 | 3.327 | 3.839 | 1921 | 112.8 (11.0) | 249.9 (11.8) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.121 | 0.199 | 0.251 | 0.687 | 0 | 112.8 (11.0) | 249.9 (11.8) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 337,674 | 0.199 | 1.151 | 13.311 | 40.959 | 1440 | 115.4 (13.5) | 252.3 (14.0) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.139 | 0.167 | 1.471 | 0 | 115.4 (13.5) | 252.3 (14.0) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet6 | max | 291,398 | 0.147 | 1.823 | 22.527 | 29.695 | 1555 | 115.4 (13.5) | 252.8 (14.5) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.115 | 0.151 | 0.199 | 3.519 | 0 | 115.4 (13.5) | 252.8 (14.5) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet | max | 250,705 | 0.271 | 1.631 | 37.887 | 46.079 | 1448 | 116.1 (13.8) | 252.9 (14.2) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet | rate 50k | 49,999 | 0.147 | 0.195 | 0.235 | 0.591 | 0 | 116.1 (13.8) | 252.9 (14.2) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet6 | max | 222,784 | 0.287 | 1.919 | 39.935 | 47.103 | 1475 | 116.1 (13.8) | 253.0 (14.3) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.147 | 0.219 | 0.399 | 2.943 | 0 | 116.1 (13.8) | 253.0 (14.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet | max | 278,954 | 0.251 | 2.175 | 2.495 | 4.223 | 1846 | 113.2 (11.8) | 249.9 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet | rate 50k | 49,999 | 0.113 | 0.175 | 0.407 | 3.391 | 0 | 113.2 (11.8) | 249.9 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet6 | max | 251,447 | 0.335 | 2.431 | 3.007 | 4.095 | 1856 | 113.2 (11.8) | 250.0 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet6 | rate 50k | 49,999 | 0.113 | 0.159 | 0.215 | 2.303 | 0 | 113.2 (11.8) | 250.0 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet | max | 265,523 | 0.639 | 2.111 | 2.687 | 3.455 | 1641 | 114.1 (12.0) | 250.9 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet | rate 50k | 49,999 | 0.139 | 0.195 | 0.251 | 2.431 | 0 | 114.1 (12.0) | 250.9 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet6 | max | 233,769 | 0.591 | 2.559 | 3.071 | 4.223 | 1701 | 114.1 (12.0) | 250.9 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet6 | rate 50k | 49,999 | 0.143 | 0.203 | 0.243 | 0.439 | 0 | 114.1 (12.0) | 250.9 (12.4) |  |
| bind BIND 9.20.31 | threads=4 | inet | max | 189,732 | 1.087 | 3.135 | 3.711 | 4.223 | 1541 | 1639.7 (1627.7) | 1643.7 (1631.5) |  |
| bind BIND 9.20.31 | threads=4 | inet | rate 50k | 49,999 | 0.127 | 0.191 | 0.239 | 0.527 | 0 | 1639.7 (1627.7) | 1643.7 (1631.5) |  |
| bind BIND 9.20.31 | threads=4 | inet6 | max | 162,098 | 0.303 | 3.711 | 4.095 | 4.991 | 1871 | 1639.7 (1627.7) | 1644.8 (1632.7) |  |
| bind BIND 9.20.31 | threads=4 | inet6 | rate 50k | 49,999 | 0.127 | 0.191 | 0.239 | 1.119 | 0 | 1639.7 (1627.7) | 1644.8 (1632.7) |  |
| pdns pdns | threads=4 | inet | max | 149,744 | 0.447 | 5.375 | 59.391 | 69.631 | 1485 | 424.7 (408.5) | 1118.2 (1102.0) |  |
| pdns pdns | threads=4 | inet | rate 50k | 47,748 | 0.159 | 4.863 | 40.959 | 46.079 | 1156 | 424.7 (408.5) | 1138.8 (1122.5) |  |
| pdns pdns | threads=4 | inet6 | max | 92,027 | 0.511 | 9.215 | 61.439 | 69.631 | 659 | 424.7 (408.5) | 1142.0 (1125.8) |  |
| pdns pdns | threads=4 | inet6 | rate 50k | 47,557 | 0.163 | 4.735 | 41.983 | 47.103 | 1108 | 424.7 (408.5) | 1142.3 (1126.0) |  |

### Cenário 2 — recursivo, ~95% cache hit

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 207,363 | 0.243 | 1.599 | 120.831 | 151.551 | 18 | 67.4 (58.3) | 641.9 (632.8) | hit 95.0% |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.263 | 0.463 | 1.439 | 0 | 67.4 (58.3) | 643.7 (634.6) | hit 95.0% |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 238,061 | 0.163 | 1.599 | 51.199 | 196.607 | 2 | 68.9 (59.6) | 486.5 (477.1) | hit 95.0% |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.113 | 0.263 | 0.415 | 1.471 | 0 | 68.9 (59.6) | 488.0 (478.6) | hit 95.0% |
| bind BIND 9.20.31 | threads=4 | inet | max | 142,804 | 0.327 | 4.351 | 5.631 | 7.295 | 1866 | 24.6 (12.4) | 104.1 (91.9) |  |
| bind BIND 9.20.31 | threads=4 | inet | rate 50k | 49,999 | 0.125 | 0.303 | 0.623 | 0.991 | 0 | 24.6 (12.4) | 129.0 (116.9) |  |
| pdns PowerDNS Recursor 5.4.9 | threads=4 | inet | max | 160,928 | 0.703 | 11.263 | 69.631 | 116.735 | 0 | 38.5 (17.9) | 261.8 (241.2) |  |
| pdns PowerDNS Recursor 5.4.9 | threads=4 | inet | rate 50k | 49,999 | 0.107 | 0.263 | 0.463 | 0.767 | 0 | 38.5 (17.9) | 325.9 (305.2) |  |

### Cenário 2 — recursivo iterativo (raiz local), ~95% cache hit

Onda 12 (`MODE=iterative ./run.sh cache <alvo>`): os três iteram a partir da raiz falsa do upstream, que
delega `cache.test` para si mesmo; cada miss segue a delegação em cache. Mesmo binário do magic-dnsd das
rodadas acima. Estes números são anteriores à camada de TLD (raiz → TLD → autoritativo em BIND separados,
README); a próxima rodada usa a hierarquia de três níveis.

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 148,074 | 0.391 | 2.559 | 44.031 | 49.151 | 1755 | 78.7 (68.9) | 218.4 (195.3) | hit 95.0% |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,998 | 0.123 | 0.943 | 1.951 | 7.935 | 0 | 78.7 (68.9) | 218.4 (204.0) | hit 95.0% |
| bind BIND 9.20.31 | threads=4 | inet | max | 125,860 | 1.215 | 4.863 | 6.655 | 9.215 | 1716 | 25.1 (13.0) | 95.7 (83.6) |  |
| bind BIND 9.20.31 | threads=4 | inet | rate 50k | 49,995 | 0.143 | 0.639 | 1.695 | 8.191 | 15 | 25.1 (13.0) | 121.4 (109.4) |  |
| pdns PowerDNS Recursor 5.4.9 | threads=4 | inet | max | 126,619 | 0.495 | 13.823 | 118.783 | 172.031 | 0 | 38.6 (17.9) | 214.9 (193.8) |  |
| pdns PowerDNS Recursor 5.4.9 | threads=4 | inet | rate 50k | 49,999 | 0.117 | 0.391 | 0.863 | 4.607 | 0 | 38.6 (17.9) | 279.7 (259.0) |  |

Iterando, o magic-dnsd mantém a maior vazão (148k QPS contra 126k de BIND e PowerDNS) e o hit de 95%; a 50k QPS
o p99 sobe para 1,95 ms (BIND 1,70 ms, PowerDNS 0,86 ms) — a cauda vem dos 5% de misses, que agora fazem a ida
ao autoritativo pelo caminho iterativo.

### Cenário 3 — filtro (1M domínios + 500 regex)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 260,338 | 0.327 | 2.303 | 2.687 | 3.519 | 1860 | 130.8 (20.3) | 268.6 (21.8) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.155 | 0.187 | 0.439 | 0 | 130.8 (20.3) | 268.6 (21.8) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 266,505 | 0.279 | 2.303 | 2.751 | 3.647 | 1849 | 130.8 (20.3) | 268.6 (21.8) | queries-filter.txt; NOERROR 3997756 NXDOMAIN 3997753 |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.151 | 0.183 | 0.479 | 0 | 130.8 (20.3) | 268.6 (21.8) | queries-filter.txt; NOERROR 749994 NXDOMAIN 749995 |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 274,494 | 0.175 | 1.887 | 18.943 | 44.031 | 1518 | 132.6 (22.7) | 271.5 (25.3) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.115 | 0.147 | 0.171 | 0.439 | 0 | 132.6 (22.7) | 271.5 (25.3) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 276,906 | 0.155 | 1.919 | 17.407 | 35.839 | 1439 | 132.6 (22.7) | 271.5 (25.3) | queries-filter.txt; NOERROR 4153714 NXDOMAIN 4153684 |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.113 | 0.143 | 0.167 | 0.367 | 0 | 132.6 (22.7) | 271.5 (25.3) | queries-filter.txt; NOERROR 749994 NXDOMAIN 749995 |

### Cenário 4 — linha de base (sem escritas)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 50,000 | 0.107 | 0.143 | 0.175 | 0.439 | 0 | 113.8 (11.8) | 250.9 (12.6) |  |

### Cenário 4 — write storm (escritas LMDB concorrentes)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 50,000 | 0.109 | 0.147 | 0.179 | 0.455 | 0 | 113.8 (11.8) | 250.9 (12.6) | 1009 upd/min, falhas 0 |


### Cenário 4 pelo caminho real (stack E2E, 2026-12-03)

`./run.sh storm-real node-a` contra `deploy/dev/e2e` (Control Plane FrankenPHP/Octane, PostgreSQL 18,
gateway, NATS 2.12 com auth callout, dois nós; tudo no mesmo host, sem limite de CPU por container,
nó com `workers = 4` e telemetria ligada). `magicdns:bench:storm --rate=1000` publica uma revisão da
zona `bench-storm.test.` a cada 60 ms; o dnsperf mantém 50k QPS no nó (4 nomes, 25% NXDOMAIN) e o
`storm_watch.py` consulta o TXT da revisão a cada ~2 ms. "propagação" = mudança gravada no Control
Plane → nó respondendo a revisão nova; "publicação" = transação + `PublishZoneAction` no Control Plane.

### Cenário 4, caminho real — linha de base (stack E2E, sem publicações)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.12.1 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,944 | 0.131 | 0.543 | 2.559 | 10.239 | 390 | 100.3 (86.5) | 119.7 (80.5) | NOERROR 4496189 NXDOMAIN 1498726 |

### Cenário 4, caminho real — Control Plane → gateway → NATS → nó

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.12.1 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,985 | 0.135 | 0.559 | 2.239 | 7.423 | 82 | 100.3 (86.5) | 119.7 (72.3) | 1000 upd/min; propagação p50 27.0 / p99 524.0 / máx 883.0 ms (1918 revisões vistas); publicação p99 254.6 ms; NOERROR 4312180 NXDOMAIN 1437395 |

Leitura: o nó viu 1.918 das 1.920 revisões publicadas, uma a uma (as 2 restantes saíram depois do fim
da janela do watcher), com propagação p50 27 ms e p99 524 ms — a cauda acompanha a do próprio Control
Plane (publicação p99 255 ms, com PostgreSQL, gateway e carga no mesmo host). As perdas e a cauda de
latência das consultas já existem na linha de base sem publicações (390 perdas, p99 2,6 ms: a stack
inteira e o gerador disputam as mesmas CPUs, sem a cota fixa dos cenários 1–3), e o storm não as
piora (82 perdas, p99 2,2 ms). Rodadas de 2 min; entre rodadas, a linha de base variou de 101 a 491
perdas.

### Verificação cruzada com o flamethrower (cenário 1, IPv4, 40k QPS, 32 geradores)

Um processo `flame` satura em ~41k respostas/s neste host (sem limite: 66% de "timeouts" contra
qualquer alvo, inclusive BIND), por isso a rodada é a 40k QPS.

| alvo | QPS recebidos | timeouts | latência máx. |
|---|---:|---:|---:|
| magic-dnsd (workers=4, epoll) | 38.410 | 0 (0%) | 3,98 ms |
| BIND 9.20.31 | 39.924 | 292 (0,03%) | 45,6 ms |

(Saída completa em `results/flame-*.txt`; o flamethrower 0.11 imprime `avg resp: -nan`.)

## Soak

`./soak.sh 2100` (35 min; a rodada de 72 h fica fora do Roadmap), magic-dnsd
`workers=4`, epoll, dados do cenário 3 (100k zonas + 1M domínios + 500 regex) e forwarder para o
upstream do cenário 2. Carga: dnsperf a 20k QPS sobre 300k nomes embaralhados (autoritativos,
bloqueados, cache quente e misses) + flamethrower a 500 QPS de nomes sempre novos
(`numberqname`, giro do cache de 200k entradas). Amostras a cada 60 s em
`results/soak-20261120T115439Z.csv`; vereditos em `results/soak.jsonl`.

| Métrica | Valor |
|---|---|
| Consultas | 41.999.668 enviadas, **0 perdidas**; NOERROR 35,0M, NXDOMAIN 7,0M |
| Latência (20k QPS) | p50 0,101 ms · p99 0,151 ms · p99.9 0,311 ms · máx. 99 ms |
| `panicked` no log | 0 |
| FDs / threads | 56 → 56 / 13 (estáveis) |
| CPU | 2.039 s em 2.081 s (≈ 1 núcleo para ~20,5k QPS mistos, ~48 µs de CPU por consulta fora da saturação) |
| RSS anônimo | 30 MB → 272 MB em 6 min (cache enchendo) → 280,5 MB (14 min) → 282,1 MB (34 min) |
| RSS total | 272 MB → 530 MB (inclui ~248 MB de páginas do LMDB mapeadas) |

**Veredito automático da rodada: REPROVADO** — `RSS anon +24364 kB monotônico`. O aquecimento do
verificador era de 10% das amostras (3 min), antes de o cache encher; a comparação pegou a subida
do cache. Reavaliando o **mesmo CSV** com aquecimento de 15 min (`SOAK_WARMUP=900`, agora o
padrão do `soak.sh`): **APROVADO**, +660 kB entre o min 15 e o min 35 (≈ 2 MB/h, desacelerando;
+0,5 MB nos últimos 14 min). Não dá para afirmar ausência de leak lento com 35 min: em 72 h uma
inclinação residual de 2 MB/h viraria ~140 MB, por isso o critério do soak longo continua o mesmo
(> 20 MB monotônico reprova).

## Desvios do docs/03 §6

1. **Hardware/rede**: cota CFS de 4 CPUs em vez de 4 vCPUs dedicadas; gerador na mesma máquina e
   bridge do podman em vez de gerador isolado em 10GbE. A cota provoca throttling em rajadas, que
   aparece como cauda alta (dezenas de ms) sempre que há mais threads ativas que CPUs (magic-dnsd
   com `workers = 8`, PowerDNS Auth com 4 receivers × 3 distributors).
2. **Cenário 1**: 1,1M registros (100k zonas × NS + glue + 9 A, formato do `magic-dnsd-bench-load`);
   900k nomes distintos consultados em ciclo.
3. **Cenário 2**: rodado encaminhando para um autoritativo local (BIND) e, na Onda 12, também iterando a
   partir de uma raiz local (`MODE=iterative`) em vez da raiz pública; 95% de hit garantido pela construção
   do arquivo (5% de nomes nunca repetidos) e conferido nos contadores do magic-dnsd (95,0%). DNSSEC
   desligado nos três.
4. **Cenário 3**: overhead medido como diferença de latência a 50k QPS contra o cenário 1 com a
   mesma config. A resolução do histograma (~2–4 µs) e o RTT da bridge (~100 µs) limitam a medição
   a "< 10 µs"; o microbenchmark da Onda 6 (~250 ns) é a referência fina.
5. **Cenário 4**: duas medições. O `storm-real` passa pelo caminho real (Control Plane → gateway →
   NATS → nó, com auth callout e telemetria), mas com toda a stack no mesmo host e sem limite de CPU
   por container: perdas e cauda da linha de base vêm dessa disputa de CPU, não das publicações. A
   aproximação `storm` (1.009 regravações de zona/min por `magic-dnsd-bench-load` dentro do container
   do daemon) isola a contenção leitor/escritor do LMDB, sem aplicação de deltas nem invalidação de
   cache.
6. **io_uring** só roda com `--security-opt seccomp=unconfined` (o perfil padrão do podman/Docker
   bloqueia `io_uring_setup` com ENOSYS; o daemon cai para epoll corretamente).
7. **PowerDNS Auth** com backend bind e padrões (sem ajuste de `packet-cache`/`distributor-threads`);
   não sustentou 50k QPS sem perdas neste host. **BIND** recursivo com `max-cache-size 1g` (o padrão
   de 90% da RAM física passaria do limite do container).
8. **72 h** → soak de 35 min (rodadas longas fora do Roadmap).

## Problemas encontrados no magic-dnsd (para a sessão principal)

1. **Caminho io_uring mais lento que epoll** (`magicdns-server/src/udp.rs`, módulo `uring`): cada
   resposta faz `buf[..n].to_vec()` (alocação na heap por pacote, contra a regra de zero alocação em
   cache hit) e um `send_to` por datagrama, aguardado antes do próximo `recv_from` daquele receptor —
   sem lote. Evidência: a 50k QPS, p50 0,135–0,147 ms com io_uring contra 0,111–0,113 ms com epoll em
   todas as 8 rodadas pareadas; vazão máxima sem ganho consistente (250k vs 225–279k com 4 workers;
   251k vs 338k com 8). Sugestão: registrar buffers fixos e reutilizar o buffer de envio, ou manter
   `io_uring = false` como padrão documentado.
2. **Memória do cache recursivo alta**: RSS anônimo 12 MB com LMDB carregado e cache vazio, 58 MB
   após cachear só 10k nomes (~4,6 KB/entrada) e 633 MB de pico (`workers=4`; 477 MB com 8) depois
   de ~500k misses com `cache_entries = 200000` (~3 KB/entrada). BIND com o mesmo tráfego: 117 MB;
   PowerDNS Recursor: 305 MB. No soak o RSS anônimo sobe até ~280 MB e estabiliza quando o cache
   enche. **A maior parte é retenção do alocador**: repetindo o cenário 2 (vazão máxima, 30 s,
   `workers=4`) com `MALLOC_ARENA_MAX=1`, o pico anônimo cai de **679 MB para 252 MB** com a mesma
   vazão (213k vs 212k QPS) e o mesmo número de misses (~329k). As entradas do cache são alocadas e
   liberadas em threads diferentes (workers *current-thread*, tasks dos misses) e o glibc mantém uma
   arena por thread. Sugestões: alocador global (jemalloc/mimalloc) ou `M_ARENA_MAX` no unit
   systemd/imagem; e, mesmo com arena única, ~1,2 KB por entrada (252 MB / ~200k) ainda merece um
   perfil (heaptrack). Com cache quente a meta "< 50 MB em repouso" não se sustenta; o daemon
   recém-iniciado sem dados usa 8 MB anônimos.
3. **Cauda dos misses na saturação**: no cenário 2 em vazão máxima, p99 = 121 ms e p99.9 = 152 ms
   (`workers=4`; 51/197 ms com 8), contra 5,6/7,3 ms do BIND na saturação dele. A 50k QPS está ok
   (p99.9 1,4 ms; BIND 0,99, PowerDNS 0,77). Os misses viram `tokio::spawn` no runtime
   *current-thread* do próprio worker, que fica ocupado no laço `recvmmsg` quando há tráfego
   contínuo: as respostas do upstream esperam o laço ceder. Sugestão: ceder ao runtime a cada lote
   (`tokio::task::yield_now`/budget) ou levar os misses para um runtime separado.
4. **Log enganoso**: com fallback do io_uring o daemon registra `io_uring unavailable; falling back`
   e, logo depois, `udp listening ... io_uring=true` (o campo mostra o pedido, não o efetivo).
5. **`map_size_mb = 256` (padrão e exemplo) é pequeno para a meta de 1M registros**: o LMDB do
   cenário 1 (1,1M registros) ocupa 230 MB e o do cenário 3 (com 1M domínios de filtro) 238 MB — perto
   do limite, então a próxima carga grande falharia com MDB_MAP_FULL. A suíte usa 8192 MB (igual ao
   loader). Sugestão: padrão maior (ex.: 2048) e nota de dimensionamento no docs/03.
6. **Implantação**: com o seccomp padrão de containers o io_uring fica sempre desligado (ENOSYS);
   a Helm/imagem distroless da Onda 11 precisa de um perfil seccomp que libere
   `io_uring_setup/enter/register` se a opção for oferecida.

Nenhum `panicked` nos logs do write storm e do soak (os únicos verificados automaticamente);
zero perdas a 50k QPS em todos os cenários do magic-dnsd.

## Depois das correções (2026-11-20, mesmo host e cotas)

Correções no `magic-dnsd` motivadas por esta suíte: misses do recursivo no runtime multi-thread compartilhado (antes no
runtime do worker, preso no laço `recvmmsg`), alocador `mimalloc` (antes glibc) e envio sem cópia no laço `io_uring`.

| Cenário 2 (cache ~95%), w4 epoll | Antes | Depois |
|---|---|---|
| QPS máximo | 207k | 198k (dentro do ruído de ±15–20%) |
| p99 / p99.9 na saturação | 121 / 152 ms | **24,6 / 28,2 ms** |
| A 50k QPS (p50/p95/p99, p99.9) | 0,111/0,263/0,463, 1,44 ms | 0,111/0,287/0,423, 1,34 ms; 0 perdas |
| RSS anônimo ocioso / pico | 58 / 633 MB | 66 / **202 MB** (HWM 223 MB) |

Na saturação desta rodada houve 1.758 consultas perdidas (0,03%), dentro da fila de 500 em voo do dnsperf.
