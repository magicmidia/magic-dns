#!/bin/sh
# Teste de estresse (Roadmap, Onda 11: 72 h sem panics/leaks) do magic-dnsd sob carga mista.
#
#   ./soak.sh [duração_em_segundos]      padrão 259200 (72 h)
#
# Carga: dnsperf a SOAK_RATE QPS (padrão 20000) sobre uma mistura embaralhada de nomes
# autoritativos, bloqueados pelo filtro (1M domínios + 500 regex), cache hit e cache miss via
# forwarder; em paralelo o flamethrower gera misses sempre novos (SOAK_CHURN QPS, padrão 500) para
# girar o cache (evicção). A cada SOAK_SAMPLE s (60) amostra RSS/anon/CPU/FDs/threads do daemon.
# Falha (exit 1) se: algum `panicked` no log, crescimento de RSS anônimo > RSS_GROWTH_MAX_KB
# (20480) entre o início (após SOAK_WARMUP s, padrão 900, ou 10% da duração) e o fim com tendência
# monotônica, FDs crescendo
# > FD_GROWTH_MAX (64), perda de consultas > 0,1% ou o daemon sair.
set -eu
cd "$(dirname "$0")"
RUN_SH_LIB=1 . ./run.sh

D=${1:-259200}
SOAK_RATE=${SOAK_RATE:-20000} SOAK_CHURN=${SOAK_CHURN:-500} SOAK_SAMPLE=${SOAK_SAMPLE:-60}
RSS_GROWTH_MAX_KB=${RSS_GROWTH_MAX_KB:-20480} FD_GROWTH_MAX=${FD_GROWTH_MAX:-64}
# Aquecimento fora da comparação de RSS: o cache (200k entradas) enche em ~10 min com esta carga.
SOAK_WARMUP=${SOAK_WARMUP:-900}
TS=$(date -u +%Y%m%dT%H%M%SZ)
CSV=$RESULTS/soak-$TS.csv

cleanup() { $P rm -f -t 3 mdb-soak-load mdb-soak-flame >/dev/null 2>&1 || true; stop; }
trap cleanup EXIT

net
data filter
data cache
upstream
start magic-dnsd soak
wait_ready "$SUT" "h0.z$((ZONES - 1)).bench.test"
wait_ready "$SUT" h0.hot.cache.test
VERSION=$(version magic-dnsd)
log "soak: ${D}s a ${SOAK_RATE} QPS + ${SOAK_CHURN} QPS de misses únicos ($(config_label magic-dnsd))"

meta=$(printf '{"scenario":"soak","target":"magic-dnsd","version":"%s","config":"%s","family":"inet","mode":"rate","rate":%s,"file":"mixed","sut_cpus":"%s","sut_mem":"%s","ts":"%s"}' \
	"$VERSION" "$(config_label magic-dnsd)" "$SOAK_RATE" "$SUT_CPUS" "$SUT_MEM" "$TS")
# Mistura: 100k (autoritativos + bloqueados) + 200k de cache (95% quentes, 5% misses).
$P run -d --name mdb-soak-load --network "$NET" -v mdb-filter:/filter:ro -v mdb-cache:/cache:ro "$LG_IMG" sh -c "
	{ cat /filter/queries-filter.txt; head -n 200000 /cache/queries-cache-a.txt; } | shuf --random-source=/filter/queries-filter.txt > /tmp/mixed.txt
	dnsperf -s $SUT -d /tmp/mixed.txt -l $D -c 64 -T 4 -q 500 -Q $SOAK_RATE -O latency-histogram -O suppress=timeout,unexpected 2>&1 | python3 parse_dnsperf.py '$meta'" >/dev/null
$P run -d --name mdb-soak-flame --network "$NET" "$FLAME_IMG" -g numberqname -r miss.cache.test \
	-Q "$SOAK_CHURN" -l "$D" -v 0 "$SUT" low=0 high=2000000000 >/dev/null

echo "epoch,rss_kb,anon_kb,file_kb,fds,threads,cpu_ticks" >"$CSV"
while [ "$($P inspect -f '{{.State.Status}}' mdb-soak-load 2>/dev/null)" = running ]; do
	[ "$($P inspect -f '{{.State.Status}}' mdb-sut 2>/dev/null)" = running ] || { log "magic-dnsd saiu"; break; }
	$P exec mdb-sut sh -c 'awk "/^(VmRSS|RssAnon|RssFile|Threads):/ {printf \"%s \", \$2}" /proc/1/status; ls /proc/1/fd | wc -l; cut -d" " -f14,15 /proc/1/stat' |
		tr '\n' ' ' | awk -v t="$(date +%s)" '{ printf "%s,%s,%s,%s,%s,%s,%s\n", t, $1, $2, $3, $5, $4, $6 + $7 }' >>"$CSV" || true
	sleep "$SOAK_SAMPLE"
done
load=$($P logs mdb-soak-load 2>/dev/null | tail -n 1)
panics=$($P logs mdb-sut 2>&1 | grep -c panicked || true)
alive=$([ "$($P inspect -f '{{.State.Status}}' mdb-sut 2>/dev/null)" = running ] && echo true || echo false)
verdict=$(lg python3 soak_check.py "$RSS_GROWTH_MAX_KB" "$FD_GROWTH_MAX" "$panics" "$alive" "$load" "$SOAK_WARMUP" <"$CSV")
echo "$verdict" >>"$RESULTS/soak.jsonl"
echo "$verdict" >&2
log "amostras: $CSV"
echo "$verdict" | grep -q '"pass": true'
