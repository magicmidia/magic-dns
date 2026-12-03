#!/bin/sh
# Suíte de benchmarks do MagicDNS (docs/03 §6). Tudo roda em containers podman numa rede própria.
#
#   ./run.sh images                      constrói as imagens (copia o binário release do magic-dnsd)
#   ./run.sh data <auth|filter|bind|cache>  gera um conjunto de dados (volume podman, uma vez só)
#   ./run.sh auth   <magic-dnsd|bind|pdns>  cenário 1: autoritativo 100k zonas / ~1M registros, IPv4+IPv6
#   ./run.sh cache  <magic-dnsd|bind|pdns>  cenário 2: recursivo com ~95% de cache hit (MODE=iterative:
#                                           itera a partir de uma raiz local em vez de encaminhar)
#   ./run.sh filter magic-dnsd              cenário 3: filtro (1M domínios + 500 regex) sob carga
#   ./run.sh storm  magic-dnsd              cenário 4: 1.000 atualizações de zona/min com 50k QPS (escritor LMDB)
#   ./run.sh storm-real [node-a|node-b]     cenário 4 pelo caminho real Control Plane -> gateway -> NATS -> nó
#                                           (stack deploy/dev/e2e no ar; ver README)
#   ./run.sh flame  <magic-dnsd|bind|pdns>  verificação cruzada do cenário 1 com o flamethrower
#   ./run.sh env | summary | clean
#
# Variáveis (padrões entre parênteses): SUT_CPUS (4) SUT_MEM (4g) DURATION (30) RATE (50000)
# CLIENTS (256) THREADS (8) OUTSTANDING (500) MODE (forward | iterative, cenário 2) e, para o magic-dnsd, WORKERS (4) IO_URING (false)
# UDP_BATCH (32) CPU_PINNING (false). MAGICDNS_BIN_DIR: onde está o build release (images).
set -eu
cd "$(dirname "$0")"
# Git Bash (Windows) não deve reescrever caminhos de dentro dos containers.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

P=${PODMAN:-podman}
NET=magicdns-bench
SUT=10.89.53.10 SUT6=fd00:53::10 UP=10.89.53.20
# Cenário 2 iterativo: raiz e TLD locais (o upstream é o autoritativo de cache.test).
ROOT=10.89.53.21 TLD=10.89.53.22
SUT_CPUS=${SUT_CPUS:-4} SUT_MEM=${SUT_MEM:-4g}
DURATION=${DURATION:-30} RATE=${RATE:-50000} MODE=${MODE:-forward}
CLIENTS=${CLIENTS:-256} THREADS=${THREADS:-8} OUTSTANDING=${OUTSTANDING:-500}
WORKERS=${WORKERS:-4} IO_URING=${IO_URING:-false} UDP_BATCH=${UDP_BATCH:-32} CPU_PINNING=${CPU_PINNING:-false}
ZONES=${ZONES:-100000} RECORDS=${RECORDS:-10}
FILTER_DOMAINS=${FILTER_DOMAINS:-1000000} FILTER_REGEX=${FILTER_REGEX:-500}
LG_IMG=localhost/magicdns-bench-loadgen DNSD_IMG=localhost/magicdns-bench-dnsd FLAME_IMG=localhost/magicdns-bench-flame
BIND_IMG=docker.io/internetsystemsconsortium/bind9:9.20
PDNS_REC_IMG=docker.io/powerdns/pdns-recursor-54:5.4.9
PDNS_AUTH_IMG=docker.io/powerdns/pdns-auth-49:4.9.18
PDNS_PORT="--sysctl net.ipv4.ip_unprivileged_port_start=53"
RESULTS=${RESULTS:-results}
mkdir -p "$RESULTS"

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "erro: $*"; exit 1; }

net() {
	$P network exists "$NET" 2>/dev/null ||
		$P network create --ipv6 --subnet 10.89.53.0/24 --subnet fd00:53::/64 "$NET" >/dev/null
}

# Gerador de carga (sem limite de CPU: cota de CPU no cliente distorceria a latência).
lg() {
	$P run --rm -i --network "${LG_NET:-$NET}" -v mdb-auth:/auth:ro -v mdb-filter:/filter:ro \
		-v mdb-cache:/cache:ro -v mdb-bindzones:/bindz:ro "$LG_IMG" "$@"
}

images() {
	bin=${MAGICDNS_BIN_DIR:-$HOME/magicdns-target/release}
	[ -x "$bin/magic-dnsd" ] || [ -f "$bin/magic-dnsd" ] || die "binário não encontrado em $bin (build: CARGO_TARGET_DIR=~/magicdns-target cargo build --release -p magic-dnsd --features io-uring)"
	mkdir -p images/magic-dnsd/bin
	cp "$bin/magic-dnsd" "$bin/magic-dnsd-bench-load" images/magic-dnsd/bin/
	$P build -q -t "$LG_IMG" -f images/loadgen/Containerfile . >/dev/null
	$P build -q -t "$DNSD_IMG" -f images/magic-dnsd/Containerfile . >/dev/null
	$P build -q -t "$FLAME_IMG" -f images/flame/Containerfile . >/dev/null
	for img in "$BIND_IMG" "$PDNS_REC_IMG" "$PDNS_AUTH_IMG"; do $P pull -q "$img" >/dev/null; done
	lg python3 parse_dnsperf.py --selftest >/dev/null
	log "imagens prontas"
}

has_data() { $P run --rm -v "$1:/v:ro" "$LG_IMG" test -f /v/.done 2>/dev/null; }

data() {
	net
	case $1 in
	auth | filter)
		vol=mdb-$1
		has_data "$vol" && { log "$vol já existe"; return; }
		fd=0 fr=0
		[ "$1" = filter ] && fd=$FILTER_DOMAINS fr=$FILTER_REGEX
		log "gerando $vol: $ZONES zonas x $RECORDS registros, $fd domínios bloqueados, $fr regex"
		$P run --rm -v "$vol:/data" --entrypoint sh "$DNSD_IMG" -c \
			"magic-dnsd-bench-load --dir /data/lmdb --zones $ZONES --records $RECORDS --filter-domains $fd --filter-regex $fr --out /data && touch /data/.done"
		;;
	bind)
		has_data mdb-bindzones && { log "mdb-bindzones já existe"; return; }
		$P run --rm -v mdb-bindzones:/bindz "$LG_IMG" sh -c \
			"python3 gen_bind.py /bindz $ZONES $RECORDS && chmod -R a+rX /bindz && touch /bindz/.done"
		;;
	cache)
		# Confs e root.hints sempre atualizados (volumes gerados antes do modo iterativo).
		has_data mdb-cache && {
			$P run --rm -v mdb-cache:/cache "$LG_IMG" python3 gen_cache.py /cache --conf
			log "mdb-cache já existe"
			return
		}
		$P run --rm -v mdb-cache:/cache "$LG_IMG" sh -c \
			"python3 gen_cache.py /cache && chmod -R a+rX /cache && touch /cache/.done"
		;;
	*) die "conjunto desconhecido: $1" ;;
	esac
}

stop() { $P rm -f -t 3 mdb-sut mdb-upstream mdb-root mdb-tld >/dev/null 2>&1 || true; }

limits() { echo "--cpus $SUT_CPUS --memory $SUT_MEM"; }

# start <target> <role: auth|filter|cache> (o upstream do cenário 2 continua no ar)
start() {
	$P rm -f -t 3 mdb-sut >/dev/null 2>&1 || true
	common="-d --name mdb-sut --network $NET --ip $SUT --ip6 $SUT6 $(limits)"
	case $1/$2 in
	magic-dnsd/*)
		vol=""
		[ "$2" = auth ] && vol="-v mdb-auth:/data"
		[ "$2" = filter ] || [ "$2" = soak ] && vol="-v mdb-filter:/data"
		fwd=""
		[ "$2" = cache ] || [ "$2" = soak ] && fwd="-e FORWARDER=$UP"
		[ "$2" = cache ] && [ "$MODE" = iterative ] && fwd="-e ROOT_HINTS=$ROOT"
		# io_uring: o perfil seccomp padrão do podman bloqueia io_uring_setup (ENOSYS).
		sec=""
		[ "$IO_URING" = true ] && sec="--security-opt seccomp=unconfined"
		# shellcheck disable=SC2086
		$P run $common $sec $vol $fwd -e WORKERS="$WORKERS" -e IO_URING="$IO_URING" \
			-e UDP_BATCH="$UDP_BATCH" -e CPU_PINNING="$CPU_PINNING" "$DNSD_IMG" >/dev/null
		;;
	bind/auth)
		# shellcheck disable=SC2086
		$P run $common -v mdb-bindzones:/bindz:ro "$BIND_IMG" -g -n "$SUT_CPUS" -c /bindz/named-auth.conf >/dev/null
		;;
	bind/cache)
		# shellcheck disable=SC2086
		conf=named-recursive.conf
		[ "$MODE" = iterative ] && conf=named-iterative.conf
		# shellcheck disable=SC2086
		$P run $common -v mdb-cache:/cache:ro "$BIND_IMG" -g -n "$SUT_CPUS" -c "/cache/$conf" >/dev/null
		;;
	# As imagens do PowerDNS rodam como usuário `pdns`: libera a porta 53 só no namespace do container.
	pdns/auth)
		# shellcheck disable=SC2086
		$P run $common $PDNS_PORT -v mdb-bindzones:/bindz:ro --entrypoint /usr/local/sbin/pdns_server "$PDNS_AUTH_IMG" \
			--config-dir=/tmp --disable-syslog --guardian=no --daemon=no --write-pid=no --socket-dir=/tmp \
			--launch=bind --bind-config=/bindz/named-auth.conf --local-address=0.0.0.0,:: \
			--receiver-threads="$SUT_CPUS" >/dev/null
		;;
	pdns/cache)
		# shellcheck disable=SC2086
		# dont-query vazio: o upstream de teste está em 10.0.0.0/8 (bloqueado por padrão).
		$P run $common $PDNS_PORT -v mdb-cache:/cache:ro --entrypoint /usr/local/sbin/pdns_recursor "$PDNS_REC_IMG" \
			--disable-syslog --daemon=no --write-pid=no --socket-dir=/tmp --threads="$SUT_CPUS" \
			--local-address=0.0.0.0,:: --allow-from=10.89.53.0/24,fd00:53::/64 \
			$(pdns_mode) --dont-query= --dnssec=off >/dev/null
		;;
	*) die "combinação não suportada: $1 $2" ;;
	esac
}

# PowerDNS Recursor: encaminha (padrão) ou itera a partir da raiz local (MODE=iterative).
pdns_mode() {
	if [ "$MODE" = iterative ]; then
		echo "--hint-file=/cache/root.hints"
	else
		echo "--forward-zones-recurse=.=$UP"
	fi
}

upstream() {
	$P rm -f -t 3 mdb-upstream >/dev/null 2>&1 || true
	# shellcheck disable=SC2046
	$P run -d --name mdb-upstream --network "$NET" --ip "$UP" $(limits) -v mdb-cache:/cache:ro \
		"$BIND_IMG" -g -n "$SUT_CPUS" -c /cache/named-upstream.conf >/dev/null
	wait_ready "$UP" h0.hot.cache.test
	[ "$MODE" = iterative ] || return 0
	# Hierarquia raiz → TLD → autoritativo, cada nível num BIND próprio (um só serviria tudo de uma vez).
	for level in root:"$ROOT" tld:"$TLD"; do
		$P rm -f -t 3 "mdb-${level%%:*}" >/dev/null 2>&1 || true
		# shellcheck disable=SC2046
		$P run -d --name "mdb-${level%%:*}" --network "$NET" --ip "${level#*:}" $(limits) -v mdb-cache:/cache:ro \
			"$BIND_IMG" -g -n "$SUT_CPUS" -c "/cache/named-${level%%:*}.conf" >/dev/null
	done
	wait_ready "$ROOT" ns.root
	wait_ready "$TLD" ns.tld.test
}

# wait_ready <server> <qname>: até 20 min (BIND carregando 100k zonas é lento).
wait_ready() {
	i=0
	# Só um endereço conta como resposta (o dig +short também imprime ";; communications error").
	until lg dig +time=1 +tries=1 +short "@$1" "$2" A 2>/dev/null | grep -q '^[0-9]'; do
		i=$((i + 1))
		[ "$i" -lt 600 ] || die "$1 não respondeu $2"
		for c in mdb-sut mdb-upstream; do
			[ "$($P inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo none)" = exited ] && {
				$P logs "$c" 2>&1 | tail -5 >&2
				die "$c saiu"
			}
		done
		sleep 2
	done
}

# rss: VmRSS/VmHWM/RssAnon/RssFile (kB) do PID 1 do container sob teste.
rss() {
	$P exec "${SUT_CONTAINER:-mdb-sut}" cat /proc/1/status | awk '
		/^(VmRSS|VmHWM|RssAnon|RssFile):/ { gsub(":", "", $1); v[$1] = $2 }
		END { printf "{\"rss_kb\": %d, \"hwm_kb\": %d, \"anon_kb\": %d, \"file_kb\": %d}", v["VmRSS"], v["VmHWM"], v["RssAnon"], v["RssFile"] }'
}

version() {
	case $1 in
	magic-dnsd) $P exec mdb-sut /usr/local/bin/magic-dnsd --version ;;
	bind) $P exec mdb-sut named -v ;;
	pdns) $P logs mdb-sut 2>&1 | grep -m1 -o 'PowerDNS [A-Za-z]* *[0-9][0-9.]*' || echo pdns ;;
	esac | tr -d '\r"'
}

config_label() {
	case $1 in
	magic-dnsd) echo "workers=$WORKERS io_uring=$IO_URING batch=$UDP_BATCH pin=$CPU_PINNING" ;;
	*) echo "threads=$SUT_CPUS" ;;
	esac
}

# perf <scenario> <target> <file> <family> <mode: max|rate|warm> [extra dnsperf args]
perf() {
	sc=$1 tg=$2 file=$3 fam=$4 mode=$5
	shift 5
	server=$SUT
	[ "$fam" = inet6 ] && server=$SUT6
	rate=""
	[ "$mode" = rate ] && rate="-Q $RATE"
	meta=$(printf '{"scenario":"%s","target":"%s","version":"%s","config":"%s","family":"%s","mode":"%s","rate":%s,"file":"%s","sut_cpus":"%s","sut_mem":"%s","ts":"%s"}' \
		"$sc" "$tg" "$VERSION" "$(config_label "$tg")" "$fam" "$mode" "${RATE:-0}" "$file" "$SUT_CPUS" "$SUT_MEM" "$(date -u +%FT%TZ)")
	[ "$mode" = max ] && meta=$(echo "$meta" | sed 's/"rate":[0-9]*/"rate":0/')
	log "$sc/$tg $fam $mode ($(config_label "$tg"))"
	lg sh -c "dnsperf -f $fam -s $server -d $file -l $DURATION -c $CLIENTS -T $THREADS -q $OUTSTANDING $rate -O latency-histogram -O suppress=timeout,unexpected $* 2>&1 | python3 parse_dnsperf.py '$meta'"
}

# record <file> <json>: junta RSS aos resultados e grava uma linha JSONL.
record() {
	line=$(cat)
	echo "$line" | sed "s/}\$/, \"rss_idle\": $IDLE, \"rss_load\": $(rss)}/" >>"$RESULTS/$1.jsonl"
	echo "$line" | sed 's/"rcodes"[^}]*},//' >&2
}

scenario_auth() {
	tg=$1
	case $tg in magic-dnsd) data auth ;; bind | pdns) data bind ;; *) die "alvo: magic-dnsd|bind|pdns" ;; esac
	file=/auth/queries-auth.txt
	[ "$tg" = magic-dnsd ] || file=/bindz/queries-auth.txt
	start "$tg" auth
	wait_ready "$SUT" "h0.z$((ZONES - 1)).bench.test"
	VERSION=$(version "$tg")
	sleep 5
	IDLE=$(rss)
	DURATION=10 perf auth "$tg" "$file" inet warm >/dev/null
	for fam in inet inet6; do
		perf auth "$tg" "$file" "$fam" max | record auth
		perf auth "$tg" "$file" "$fam" rate | record auth
	done
	stop
}

scenario_cache() {
	sc=cache
	[ "$MODE" = iterative ] && sc=cache-iterative
	tg=$1
	data cache
	upstream
	start "$tg" cache
	wait_ready "$SUT" h0.hot.cache.test
	VERSION=$(version "$tg")
	# Aquecimento: cada nome quente uma vez.
	lg dnsperf -s "$SUT" -d /cache/queries-hot.txt -n 1 -Q 20000 >/dev/null 2>&1
	sleep 2
	IDLE=$(rss)
	before=""
	[ "$tg" = magic-dnsd ] && before=$(lg python3 metrics.py "$SUT")
	perf "$sc" "$tg" /cache/queries-cache-a.txt inet max -n 1 | hits | record "$sc"
	[ "$tg" = magic-dnsd ] && before=$(lg python3 metrics.py "$SUT")
	perf "$sc" "$tg" /cache/queries-cache-b.txt inet rate -n 1 | hits | record "$sc"
	stop
}

# hits: hit ratio medido pelo próprio magic-dnsd (delta das métricas Prometheus).
hits() {
	line=$(cat)
	if [ -n "$before" ]; then
		after=$(lg python3 metrics.py "$SUT")
		ratio=$(printf '%s\n%s\n' "$before" "$after" | lg python3 -c '
import json,sys
b,a=(json.loads(l) for l in sys.stdin)
h=a["magicdns_cache_hits_total"]-b["magicdns_cache_hits_total"]; m=a["magicdns_cache_misses_total"]-b["magicdns_cache_misses_total"]
print(round(h/(h+m),4) if h+m else 0)')
		line=$(echo "$line" | sed "s/}\$/, \"hit_ratio\": $ratio}/")
	fi
	echo "$line"
}

scenario_filter() {
	[ "$1" = magic-dnsd ] || die "cenário 3 só para magic-dnsd"
	data filter
	start magic-dnsd filter
	wait_ready "$SUT" "h0.z$((ZONES - 1)).bench.test"
	VERSION=$(version magic-dnsd)
	lg sh -c "dig +short @$SUT blocked0.ads.test A; dig @$SUT r7x123.track.test A | grep -q NXDOMAIN" ||
		die "filtro não está ativo"
	sleep 5
	IDLE=$(rss)
	DURATION=10 perf filter magic-dnsd /filter/queries-auth.txt inet warm >/dev/null
	# Só nomes permitidos (todo o custo do filtro + a resposta autoritativa) e a mistura 50% bloqueados.
	for file in /filter/queries-auth.txt /filter/queries-filter.txt; do
		perf filter magic-dnsd "$file" inet max | record filter
		perf filter magic-dnsd "$file" inet rate | record filter
	done
	stop
}

# Cenário 4, aproximação local (sem Control Plane; o caminho real é o storm-real abaixo): o "write storm"
# é aproximado por escritores LMDB concorrentes (magic-dnsd-bench-load regravando zonas existentes)
# dentro do container do daemon (mesmo namespace de PIDs, exigido pela tabela de leitores do LMDB).
STORM_ZONES_PER_SEC=${STORM_ZONES_PER_SEC:-17}
scenario_storm() {
	[ "$1" = magic-dnsd ] || die "cenário 4 só para magic-dnsd"
	data auth
	start magic-dnsd auth
	wait_ready "$SUT" "h0.z$((ZONES - 1)).bench.test"
	VERSION=$(version magic-dnsd)
	sleep 5
	IDLE=$(rss)
	DURATION=10 perf storm magic-dnsd /auth/queries-auth.txt inet warm >/dev/null
	d=${STORM_DURATION:-120}
	DURATION=$d perf storm-baseline magic-dnsd /auth/queries-auth.txt inet rate | record storm
	$P exec -d mdb-sut sh -c "
		end=\$((\$(date +%s) + $d + 5)); n=0; fail=0; t0=\$(date +%s%N); z=0
		while [ \$(date +%s) -lt \$end ]; do
			s=\$(date +%s%N)
			magic-dnsd-bench-load --dir /data/lmdb --zones $STORM_ZONES_PER_SEC --records $RECORDS \
				--filter-domains 0 --filter-regex 0 --out /tmp/storm >/dev/null 2>&1 || fail=\$((fail+1))
			n=\$((n + $STORM_ZONES_PER_SEC))
			left=\$(( 1000000000 - (\$(date +%s%N) - s) ))
			[ \$left -gt 0 ] && sleep \$(printf '0.%09d' \$left)
		done
		echo \"updates=\$n failures=\$fail ns=\$((\$(date +%s%N) - t0))\" > /tmp/storm.done"
	sleep 2
	DURATION=$d perf storm magic-dnsd /auth/queries-auth.txt inet rate | {
		line=$(cat)
		sleep 8
		w=$($P exec mdb-sut cat /tmp/storm.done 2>/dev/null || echo "updates=0 failures=-1 ns=1")
		upm=$(echo "$w" | awk '{split($1,a,"="); split($3,c,"="); printf "%d", a[2] * 60e9 / c[2]}')
		fails=$(echo "$w" | awk '{split($2,b,"="); print b[2]}')
		echo "$line" | sed "s/}\$/, \"zone_updates_per_min\": $upm, \"writer_failures\": $fails}/"
	} | record storm
	$P logs mdb-sut 2>&1 | grep -c panicked >&2 || true
	stop
}

# Cenário 4 pelo caminho real, contra a stack E2E (deploy/dev/e2e, docs/16 B13) já no ar: o
# `magicdns:bench:storm` publica STORM_RATE revisões/min no Control Plane (PublishZoneAction -> gateway ->
# NATS -> nó) enquanto o dnsperf mantém RATE QPS no nó e o storm_watch.py mede a propagação de cada revisão.
# Nomes dos containers/rede: os do `docker compose` (podman-compose usa _ no lugar de -).
E2E_NET=${E2E_NET:-magicdns-e2e_default} E2E_CP=${E2E_CP:-magicdns-e2e-cp-1}
STORM_RATE=${STORM_RATE:-1000}
scenario_storm_real() {
	node=${1:-node-a}
	SUT_CONTAINER=${E2E_NODE:-magicdns-e2e-$node-1}
	$P container exists "$SUT_CONTAINER" || die "$SUT_CONTAINER não existe: suba deploy/dev/e2e primeiro"
	$P build -q -t "$LG_IMG" -f images/loadgen/Containerfile . >/dev/null
	LG_NET=$E2E_NET
	SUT=$($P inspect -f "{{(index .NetworkSettings.Networks \"$E2E_NET\").IPAddress}}" "$SUT_CONTAINER")
	VERSION=$($P exec "$SUT_CONTAINER" magic-dnsd --version | tr -d '\r"')
	WORKERS=$(sed -n 's/^ *workers = //p' ../dev/e2e/compose.yaml | head -1)
	SUT_CPUS=- SUT_MEM=- # a stack E2E não limita os containers
	file=/bench/queries-storm.txt d=${STORM_DURATION:-120}
	# Aquecimento: cria a zona do storm e confirma o caminho (10 revisões em 1 min).
	log "storm-real: aquecimento em $SUT_CONTAINER ($SUT)"
	$P exec "$E2E_CP" php artisan magicdns:bench:storm --rate=10 --minutes=1 >/dev/null
	wait_ready_txt
	IDLE=$(rss)
	DURATION=$d perf storm-real-baseline magic-dnsd "$file" inet rate | record storm
	$P exec -d "$E2E_CP" sh -c "php artisan magicdns:bench:storm --rate=$STORM_RATE --minutes=$(((d + 59) / 60)) >/tmp/storm.out 2>&1" >/dev/null
	lg python3 storm_watch.py "$SUT" storm.bench-storm.test "$((d - 5))" >"$RESULTS/.storm-watch.json" &
	watcher=$!
	sleep 2
	line=$(DURATION=$((d - 5)) perf storm-real magic-dnsd "$file" inet rate)
	wait "$watcher"
	i=0
	until $P exec "$E2E_CP" grep -q '^| *[0-9]' /tmp/storm.out 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || die "magicdns:bench:storm não terminou: $($P exec "$E2E_CP" tail -3 /tmp/storm.out)"
		sleep 2
	done
	# Tabela do comando: | revisões | duração (s) | publicação p50 (ms) | publicação p99 (ms) |
	pub=$($P exec "$E2E_CP" cat /tmp/storm.out | awk -F'|' '/^\| *[0-9]/ {gsub(/ /, ""); printf "\"zone_updates_per_min\": %d, \"publish_p50_ms\": %s, \"publish_p99_ms\": %s", $2 * 60 / $3, $4, $5}')
	watch=$(sed 's/^{//; s/}$//' "$RESULTS/.storm-watch.json")
	rm -f "$RESULTS/.storm-watch.json"
	echo "$line" | sed "s/}\$/, $pub, $watch}/" | record storm
	$P logs "$SUT_CONTAINER" 2>&1 | grep -c panicked >&2 || true
}

wait_ready_txt() {
	i=0
	until lg dig +time=1 +tries=1 +short "@$SUT" storm.bench-storm.test TXT 2>/dev/null | grep -q rev-; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || die "$SUT não serve storm.bench-storm.test"
		sleep 2
	done
}

# Verificação cruzada com o flamethrower (cenário 1, IPv4, FLAME_QPS = 40k: um processo flame
# satura em ~40k respostas/s neste host, então sem limite as perdas seriam do próprio gerador).
scenario_flame() {
	tg=$1
	case $tg in magic-dnsd) data auth ;; *) data bind ;; esac
	file=/auth/queries-auth.txt
	[ "$tg" = magic-dnsd ] || file=/bindz/queries-auth.txt
	start "$tg" auth
	wait_ready "$SUT" "h0.z$((ZONES - 1)).bench.test"
	VERSION=$(version "$tg")
	log "flame auth/$tg"
	$P run --rm --network "$NET" -v mdb-auth:/auth:ro -v mdb-bindzones:/bindz:ro "$FLAME_IMG" \
		-f "$file" -l "$DURATION" -c "${FLAME_GENERATORS:-32}" -q "${FLAME_QCOUNT:-100}" -d 1 \
		-Q "${FLAME_QPS:-40000}" -v 1 "$SUT" 2>&1 | tail -n 40 >"$RESULTS/flame-$tg.txt"
	tail -n 12 "$RESULTS/flame-$tg.txt" >&2
	stop
}

env_info() {
	{
		echo "data: $(date -u +%FT%TZ)"
		lg sh -c 'echo "kernel: $(uname -r)"; echo "cpu: $(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2) x $(nproc) CPUs visíveis"; free -m | sed -n 2p | awk "{print \"memória: \" \$2 \" MiB\"}"; echo "dnsperf: $(dnsperf -h 2>&1 | grep -m1 Version)"'
		echo "podman: $($P version --format '{{.Server.Version}}' 2>/dev/null)"
		echo "limites do sistema sob teste: --cpus $SUT_CPUS --memory $SUT_MEM (cota CFS; sem cpuset no podman rootless)"
	} | tee "$RESULTS/env.txt" >&2
}

summary() {
	cat "$RESULTS"/*.jsonl | lg python3 summarize.py >"$RESULTS/summary.md"
	cat "$RESULTS/summary.md"
}

# `RUN_SH_LIB=1 . ./run.sh` (soak.sh) só carrega as funções.
[ "${RUN_SH_LIB:-}" = 1 ] && return 0

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
images) images ;;
data) data "${1:?conjunto}" ;;
auth | cache | filter | storm | flame) net; trap stop EXIT; "scenario_$cmd" "${1:?alvo}" ;;
storm-real) scenario_storm_real "${1:-node-a}" ;;
env) net; env_info ;;
summary) summary ;;
clean) stop; $P volume rm -f mdb-auth mdb-filter mdb-bindzones mdb-cache >/dev/null 2>&1 || true ;;
*) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
