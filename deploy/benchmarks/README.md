# deploy/benchmarks

Suíte reproduzível dos 4 cenários obrigatórios de performance (docs/03_DATA_AND_SYNC_SPEC.md §6)
e do teste de estresse de 72 h (Roadmap, Onda 11). Resultados medidos: [`RESULTS.md`](RESULTS.md).

Tudo roda em containers **podman** numa rede própria (`magicdns-bench`, 10.89.53.0/24 +
fd00:53::/64), então o mesmo comando funciona num host Linux ou no Windows (Git Bash + podman
machine). O host só precisa de `sh` e `podman`; geração de dados, `dnsperf` e o parser dos
resultados ficam dentro da imagem do gerador de carga.

## Conteúdo

| Caminho | O quê |
|---|---|
| `run.sh` | um comando por cenário: `./run.sh <cenário> <alvo>` |
| `soak.sh` | estresse de longa duração (padrão 72 h) com veredito automático |
| `images/loadgen/` | Debian stable + `dnsperf`/`resperf` 2.14 + python3 (e `lib/`) |
| `images/flame/` | flamethrower 0.11 (imagem oficial `ns1labs/flame`) |
| `images/magic-dnsd/` | Ubuntu 26.04 + binário release do `magic-dnsd` e do `magic-dnsd-bench-load`; a config é gerada por variáveis de ambiente (`entrypoint.sh`) |
| `lib/gen_bind.py` | as mesmas 100k zonas do loader em arquivos de zona (BIND e PowerDNS Auth com backend bind) |
| `lib/gen_cache.py` | zona do upstream e consultas do cenário 2 (~95% de cache hit) |
| `lib/conf/` | `named.conf` do upstream autoritativo e do BIND recursivo |
| `lib/parse_dnsperf.py` | saída do dnsperf (+ histograma) → JSON com QPS, p50/p95/p99/p99.9, perdas |
| `lib/summarize.py`, `lib/soak_check.py`, `lib/metrics.py` | tabelas Markdown, veredito do soak, contadores Prometheus do daemon |
| `results/*.jsonl` | uma linha JSON por rodada; `results/env.txt` (hardware/kernel/limites) |

Comparadores (imagens oficiais, versões fixas no `run.sh`): BIND 9.20
(`internetsystemsconsortium/bind9:9.20`), PowerDNS Recursor 5.4.9 e PowerDNS Authoritative 4.9.18
(backend bind, lendo os mesmos arquivos de zona do BIND).

## Como rodar

```sh
# 1. Binário Linux do daemon (no WSL2/Linux; sem sudo)
CARGO_TARGET_DIR=~/magicdns-target cargo build --release -p magic-dnsd --features io-uring

# 2. Imagens (copia o binário de $MAGICDNS_BIN_DIR, padrão ~/magicdns-target/release)
#    No Windows/Git Bash: MAGICDNS_BIN_DIR=//wsl.localhost/Ubuntu/home/<usuário>/magicdns-target/release
cd deploy/benchmarks
./run.sh images
./run.sh env                      # registra CPU/kernel/limites em results/env.txt

# 3. Cenários (os dados são gerados na primeira vez, em volumes podman mdb-*)
./run.sh auth   magic-dnsd        # cenário 1 (também: bind, pdns)
./run.sh cache  magic-dnsd        # cenário 2 (também: bind, pdns)
MODE=iterative ./run.sh cache magic-dnsd  # cenário 2 iterando a partir da raiz local do upstream
./run.sh filter magic-dnsd        # cenário 3
./run.sh storm  magic-dnsd        # cenário 4, aproximação local (escritor LMDB)
./run.sh storm-real node-a        # cenário 4 pelo caminho real (stack deploy/dev/e2e no ar, ver abaixo)
./run.sh flame  magic-dnsd        # verificação cruzada do cenário 1 com o flamethrower
./run.sh summary                  # tabelas Markdown em results/summary.md

# Variantes do magic-dnsd ([server] do magic-dnsd.toml)
WORKERS=8 IO_URING=true ./run.sh auth magic-dnsd

# 4. Soak (72 h por padrão; o argumento é a duração em segundos)
./soak.sh 1800
```

Variáveis: `SUT_CPUS` (4) e `SUT_MEM` (4g) — limites do servidor sob teste (`--cpus`/`--memory`;
o upstream do cenário 2 recebe os mesmos); `DURATION` (30 s por rodada); `RATE` (50000, rodada de
latência); `CLIENTS` (256), `THREADS` (8), `OUTSTANDING` (500) do dnsperf; `WORKERS` (4),
`IO_URING` (false), `UDP_BATCH` (32), `CPU_PINNING` (false) do magic-dnsd; `ZONES` (100000),
`RECORDS` (10), `FILTER_DOMAINS` (1000000), `FILTER_REGEX` (500); `STORM_DURATION` (120),
`STORM_ZONES_PER_SEC` (17), `STORM_RATE` (1000 revisões/min, storm-real), `E2E_NET`/`E2E_CP`/`E2E_NODE`
(nomes do `docker compose`: `magicdns-e2e_default`, `magicdns-e2e-cp-1`, `magicdns-e2e-<nó>-1`); soak: `SOAK_RATE` (20000), `SOAK_CHURN` (500), `SOAK_SAMPLE` (60),
`SOAK_WARMUP` (900 s fora da comparação de RSS, tempo de encher o cache), `RSS_GROWTH_MAX_KB`
(20480), `FD_GROWTH_MAX` (64). `./run.sh clean` apaga contêineres e volumes.

## Metodologia

Cada rodada sobe o alvo do zero, espera responder, mede o RSS ocioso (`/proc/1/status` do
container: `VmRSS`, `RssAnon`, `RssFile`), aquece 10 s e roda o `dnsperf` por `DURATION`:

- **`max`** — vazão máxima sustentada (sem `-Q`, até `OUTSTANDING` consultas em voo). A latência
  dessa rodada é de fila (≈ `OUTSTANDING`/QPS, lei de Little) e serve só como referência.
- **`rate`** — taxa fixa (`RATE`, 50k QPS): latência p50/p95/p99/p99.9 com o servidor fora da
  saturação. É a métrica de latência que vale para as metas (p99 < 1 ms).

Percentis vêm do histograma do dnsperf (`-O latency-histogram`; limite superior do bucket).
"perdidas" = consultas sem resposta em 5 s. O RSS sob carga é o pico (`VmHWM`) e o anônimo
(`RssAnon`) ao fim; `RssFile` inclui páginas do LMDB mapeadas (cache de página, não heap).

### Cenários

1. **auth** — `magic-dnsd-bench-load` grava 100k zonas × (NS + glue + 9 A) = 1,1M registros no
   LMDB; BIND/PowerDNS Auth carregam os mesmos dados em arquivos de zona. Consultas: os 900k nomes
   `h*.z*.bench.test A` em IPv4 e em IPv6.
2. **cache** — um BIND autoritativo (upstream, mesmo limite de CPU/memória) serve `cache.test`
   (10k nomes quentes + curinga para misses) e uma raiz falsa. magic-dnsd (`forwarders`), BIND
   (`forward only`) e PowerDNS Recursor (`forward-zones-recurse=.`) encaminham tudo para ele, com
   validação DNSSEC desligada nos três. Após aquecer os 10k nomes quentes, o arquivo de consultas
   tem 95% de nomes quentes e 5% de nomes únicos nunca repetidos (rodado uma única vez, `-n 1`):
   hit ratio ≈ 95% por construção; no magic-dnsd o valor real vem dos contadores Prometheus.
   `MODE=iterative`: em vez de encaminhar, os três iteram a partir de uma raiz local
   (`root_hints` no magic-dnsd, `type hint` no BIND, `--hint-file` no PowerDNS Recursor) numa hierarquia
   de três BIND: raiz (10.89.53.21) → TLD `test.` (10.89.53.22) → autoritativo `cache.test` (o upstream)
   — cada miss segue as delegações em cache.
3. **filter** — mesmas zonas + bundle com 1M domínios bloqueados e 500 regex (política sem
   seletores, vale para todos). Duas cargas: só nomes permitidos (`queries-auth.txt`: o filtro
   inteiro roda e a consulta segue para o LMDB) — o *overhead* é a diferença para o cenário 1 com
   a mesma config — e a mistura 50% bloqueados (`queries-filter.txt`).
4. **storm** — 1.000 atualizações de zona/min enquanto o dnsperf mantém 50k QPS; mede perdas e
   latência contra uma linha de base sem escritas. Duas formas:
   - **`storm-real`** (caminho real): com a stack E2E no ar (`docker compose -f
     deploy/dev/e2e/compose.yaml up -d --build --wait`: Control Plane, PostgreSQL, gateway, NATS com
     auth callout e dois nós), o `php artisan magicdns:bench:storm --rate=1000` publica uma revisão
     da zona `bench-storm.test.` a cada 60 ms (`PublishZoneAction` → gateway → NATS → nó). O TXT
     `storm.bench-storm.test` carrega `rev-<n> <instante da mudança>`; o `lib/storm_watch.py`
     consulta o nó a cada ~2 ms e mede a **propagação** (mudança no Control Plane → resposta nova no
     nó). Antes, 1 min de aquecimento (cria a zona) e a linha de base. Containers sem limite de CPU.
   - **`storm`** (aproximação local, sem Control Plane): 17 zonas/s regravadas por um escritor LMDB
     concorrente dentro do container do daemon (ver "Desvios").

### Desvios do docs/03 §6 (e por quê)

- **Hardware**: não é o alvo (4 vCPU dedicadas, 10GbE, gerador isolado). O servidor roda com cota
  CFS de 4 CPUs (`--cpus 4`, sem `cpuset`: o podman rootless não delega esse controlador) e o
  gerador de carga na mesma máquina, pela bridge do podman (sem NIC física). A cota de CPU gera
  *throttling* em rajadas, o que infla a cauda de latência perto da saturação.
- **Cenário 4**: o `storm-real` passa pelo caminho real, mas com toda a stack (Control Plane,
  PostgreSQL, gateway, NATS, nós e gerador) na mesma máquina e sem limite de CPU por container; a
  linha de base dele já inclui a telemetria do nó (query logs para o gateway/PostgreSQL). O `storm`
  local só mede a contenção leitor/escritor do LMDB (`magic-dnsd-bench-load` regrava 17 zonas por
  segundo dentro do container do daemon — o LMDB exige o mesmo namespace de PIDs para a tabela de
  leitores), não a aplicação de deltas nem a invalidação de cache.
- **io_uring**: o perfil seccomp padrão do podman bloqueia `io_uring_setup` (ENOSYS; o daemon cai
  para epoll e avisa no log). As rodadas `IO_URING=true` usam `--security-opt seccomp=unconfined`
  só no container do daemon. Em produção, permitir `io_uring_setup/enter/register` no perfil.
- **72 h**: rodou aqui uma versão curta; rodadas longas, hardware dedicado e ARM ficam fora do Roadmap.
