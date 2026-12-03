#!/bin/sh
# Init do nó magic-dnsd no Kubernetes (deploy/helm, docs/15 §5), executado como o usuário do daemon:
#   1. gera a configuração a partir do template trocando @NODE_NAME@ pelo nome do nó;
#   2. se o nó ainda não tem identidade no volume de dados, registra com o token de uso único
#      do arquivo $TOKENS/<nome do nó> (Secret) e sai. Com identidade, não faz nada (o token já foi usado).
set -eu

: "${NODE_NAME:?NODE_NAME é obrigatório}"
TEMPLATE="${TEMPLATE:-/etc/magic-dns-template/magic-dnsd.toml}"
CONFIG="${CONFIG:-/etc/magic-dns/magic-dnsd.toml}"
STATE="${STATE:-/var/lib/magic-dns}"
TOKENS="${TOKENS:-/var/run/magicdns/tokens}"

case "$NODE_NAME" in
    *[!a-zA-Z0-9.-]* | "") echo "nome de nó inválido: $NODE_NAME" >&2; exit 2 ;;
esac
sed "s/@NODE_NAME@/$NODE_NAME/g" "$TEMPLATE" > "$CONFIG"

if [ -f "$STATE/tls/node_id" ]; then
    echo "nó $NODE_NAME já registrado ($(cat "$STATE/tls/node_id"))"
    exit 0
fi
if [ ! -s "$TOKENS/$NODE_NAME" ]; then
    echo "nó $NODE_NAME sem identidade e sem token: gere um token em Topologia → Adicionar nó (nome $NODE_NAME)" >&2
    echo "e grave-o na chave '$NODE_NAME' do Secret de tokens de registro" >&2
    exit 1
fi
# Token pelo stdin: fora da linha de comando (ps, /proc/<pid>/cmdline).
exec /usr/bin/magic-dnsd --config "$CONFIG" --register --token-stdin < "$TOKENS/$NODE_NAME"
