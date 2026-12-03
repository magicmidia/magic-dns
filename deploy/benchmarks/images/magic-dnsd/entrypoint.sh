#!/bin/sh
# Gera a configuração do magic-dnsd a partir de variáveis de ambiente (uma imagem, várias variantes).
set -eu
mkdir -p /etc/magic-dns /run/magic-dns /data
FWD="" HINTS=""
[ -n "${FORWARDER:-}" ] && FWD="\"${FORWARDER}\""
# Cenário 2 iterativo: resolve a partir de uma raiz local em vez de encaminhar.
[ -n "${ROOT_HINTS:-}" ] && HINTS="\"${ROOT_HINTS}\""
cat > /etc/magic-dns/magic-dnsd.toml <<EOF
[server]
listen = ["0.0.0.0:53", "[::]:53"]
workers = ${WORKERS:-0}
cpu_pinning = ${CPU_PINNING:-false}
io_uring = ${IO_URING:-false}
udp_batch = ${UDP_BATCH:-32}

[storage]
path = "/data/lmdb"
# Igual ao mapa do magic-dnsd-bench-load (8 GiB): vários processos no mesmo ambiente LMDB.
map_size_mb = ${MAP_SIZE_MB:-8192}

[sync]
# Nó não registrado: serve só o LMDB local (ADR-002); nenhuma conexão ao Control Plane.
gateway = "https://127.0.0.1:50051"
node_name = "bench.local"
ca_file = "/etc/magic-dns/ca.pem"

[recursion]
enabled = ${RECURSION:-true}
allow = ["10.89.53.0/24", "fd00:53::/64", "127.0.0.0/8", "::1/128"]
forwarders = [${FWD}]
root_hints = [${HINTS}]
cache_entries = ${CACHE_ENTRIES:-200000}
dnssec_validation = false

[telemetry]
enabled = ${TELEMETRY:-true}

[metrics]
listen = "0.0.0.0:9153"
EOF
exec /usr/local/bin/magic-dnsd --config /etc/magic-dns/magic-dnsd.toml
