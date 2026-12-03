#!/bin/sh
# MagicDNS — instala e registra um nó magic-dnsd (docs/16 C19). Linux + systemd, x86_64/aarch64, como root.
#
#   curl -fsSL https://<painel>/install/node.sh | sudo sh -s -- --token <T> --gateway <host:porta> --name <nome>
#
# Servido pelo painel em GET /install/node.sh com a URL do painel, a base de releases e a versão já preenchidas
# (nenhum token no script). Idempotente: rodar de novo reinstala binários e unit sem apagar a identidade do nó.
# O token nunca é impresso.
set -eu

PANEL_URL='__MAGICDNS_PANEL_URL__'
RELEASE_BASE_URL='__MAGICDNS_RELEASE_BASE_URL__'
VERSION='__MAGICDNS_VERSION__'

TOKEN=''
GATEWAY=''
NODE_NAME=''
NATS=''
DRY_RUN=0

CONF_DIR=/etc/magic-dns
CONF_FILE=$CONF_DIR/magic-dnsd.toml
DATA_DIR=/var/lib/magic-dns

say() { printf '%s\n' "magicdns: $*"; }
die() { printf '%s\n' "magicdns: erro: $*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Uso: install-node.sh --token <T> --gateway <host:porta> [--name <nome>] [--version <x.y.z>] [--nats <url>]
                     [--panel <https://painel>] [--release-url <url>] [--dry-run]
EOF
}

# Placeholders not replaced (script run from the repository): treat as unset.
case $PANEL_URL in __*) PANEL_URL='' ;; esac
case $RELEASE_BASE_URL in __*) RELEASE_BASE_URL='' ;; esac
case $VERSION in __*) VERSION='' ;; esac

while [ $# -gt 0 ]; do
    case $1 in
        --token) [ $# -ge 2 ] || die "--token precisa de um valor"; TOKEN=$2; shift 2 ;;
        --gateway) [ $# -ge 2 ] || die "--gateway precisa de um valor"; GATEWAY=$2; shift 2 ;;
        --name) [ $# -ge 2 ] || die "--name precisa de um valor"; NODE_NAME=$2; shift 2 ;;
        --version) [ $# -ge 2 ] || die "--version precisa de um valor"; VERSION=${2#v}; shift 2 ;;
        --nats) [ $# -ge 2 ] || die "--nats precisa de um valor"; NATS=$2; shift 2 ;;
        --panel) [ $# -ge 2 ] || die "--panel precisa de um valor"; PANEL_URL=$2; shift 2 ;;
        --release-url) [ $# -ge 2 ] || die "--release-url precisa de um valor"; RELEASE_BASE_URL=$2; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "opção desconhecida: $1" ;;
    esac
done

[ -n "$TOKEN" ] || die "--token é obrigatório (gere em Topologia → Adicionar nó)"
[ -n "$GATEWAY" ] || die "--gateway é obrigatório (host:porta do magic-dns-gateway)"
[ -n "$PANEL_URL" ] || die "--panel é obrigatório quando o script não vem do painel"
[ -n "$RELEASE_BASE_URL" ] || die "--release-url é obrigatório quando o script não vem do painel"
[ -n "$VERSION" ] || die "--version é obrigatório quando o script não vem do painel"
[ -n "$NODE_NAME" ] || NODE_NAME=$(hostname -f 2>/dev/null || hostname)

case $GATEWAY in
    *://*) die "--gateway é host:porta, sem esquema (ex.: gw.exemplo.interno:50051)" ;;
    *:[0-9]*) ;;
    *) die "--gateway precisa da porta (host:porta)" ;;
esac
# Values go into the TOML through sed: only characters that cannot break the quoting.
case $GATEWAY in
    *[!A-Za-z0-9.:\[\]-]*) die "--gateway inválido" ;;
esac
case $NATS in
    *[!A-Za-z0-9.:/\[\]-]*) die "--nats inválido (ex.: tls://nats.exemplo.interno:4222)" ;;
esac
case $NODE_NAME in
    *[!A-Za-z0-9.-]* | '') die "--name inválido: use letras, dígitos, '.' e '-'" ;;
esac
case $VERSION in
    *[!0-9A-Za-z.+-]*) die "--version inválida" ;;
esac
PANEL_URL=${PANEL_URL%/}
RELEASE_BASE_URL=${RELEASE_BASE_URL%/}

case $(uname -m) in
    x86_64 | amd64) ARCH=x86_64 ;;
    aarch64 | arm64) ARCH=aarch64 ;;
    *) die "arquitetura não suportada: $(uname -m) (x86_64 ou aarch64)" ;;
esac

PKG=magicdns-$VERSION-linux-$ARCH
URL=$RELEASE_BASE_URL/v$VERSION/$PKG.tar.gz
SUMS_URL=$RELEASE_BASE_URL/v$VERSION/SHA256SUMS

if [ "$DRY_RUN" -eq 1 ]; then
    say "simulação (nada será alterado):"
    say "  baixar $URL e verificar com $SUMS_URL"
    say "  instalar magic-dnsd, magic-dns-cli, magic-dns-tui em /usr/bin e as units systemd"
    say "  criar usuário magic-dns, $DATA_DIR, /run/magic-dns e $CONF_FILE (gateway https://$GATEWAY, nó $NODE_NAME)"
    say "  baixar a CA de $PANEL_URL/install/ca.pem para $CONF_DIR/ca.pem"
    say "  registrar o nó (token omitido) e habilitar magic-dnsd.service"
    exit 0
fi

[ "$(uname -s)" = Linux ] || die "só Linux é suportado"
[ "$(id -u)" -eq 0 ] || die "rode como root (sudo)"
command -v systemctl >/dev/null 2>&1 || die "systemd é obrigatório"
for tool in curl tar sha256sum install; do
    command -v "$tool" >/dev/null 2>&1 || die "comando ausente: $tool"
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM

say "baixando $PKG"
curl -fsSL --proto '=https' -o "$WORK/$PKG.tar.gz" "$URL" || die "download falhou: $URL"
curl -fsSL --proto '=https' -o "$WORK/SHA256SUMS" "$SUMS_URL" || die "download falhou: $SUMS_URL"
EXPECTED=$(awk -v f="$PKG.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$WORK/SHA256SUMS")
[ -n "$EXPECTED" ] || die "$PKG.tar.gz ausente em SHA256SUMS"
ACTUAL=$(sha256sum "$WORK/$PKG.tar.gz" | awk '{ print $1 }')
[ "$EXPECTED" = "$ACTUAL" ] || die "hash SHA-256 não confere para $PKG.tar.gz"
say "hash verificado"

tar -xzf "$WORK/$PKG.tar.gz" -C "$WORK"
SRC=$WORK/$PKG
[ -x "$SRC/magic-dnsd" ] || die "pacote sem magic-dnsd"

# Binaries and process/ files (magicdns-core/process/README.md).
for bin in magic-dnsd magic-dns-cli magic-dns-tui; do
    [ -f "$SRC/$bin" ] && install -m 0755 "$SRC/$bin" /usr/bin/
done
install -D -m 0644 "$SRC/process/systemd/magic-dns.sysusers.conf" /usr/lib/sysusers.d/magic-dns.conf
systemd-sysusers magic-dns.conf
install -D -m 0644 "$SRC/process/systemd/magic-dns.tmpfiles.conf" /usr/lib/tmpfiles.d/magic-dns.conf
systemd-tmpfiles --create magic-dns.conf
install -m 0644 "$SRC/process/systemd/magic-dnsd.service" /etc/systemd/system/magic-dnsd.service
install -d -m 0750 -g magic-dns "$CONF_DIR"

say "baixando a CA interna"
curl -fsSL --proto '=https' -o "$WORK/ca.pem" "$PANEL_URL/install/ca.pem" || die "download falhou: $PANEL_URL/install/ca.pem"
grep -q 'BEGIN CERTIFICATE' "$WORK/ca.pem" || die "CA inválida recebida do painel"
install -m 0644 "$WORK/ca.pem" "$CONF_DIR/ca.pem"

# The existing config is kept (operator edits); only [sync] of a fresh install comes from the flags.
if [ ! -f "$CONF_FILE" ]; then
    sed -e "s|^gateway = .*|gateway = \"https://$GATEWAY\"|" \
        -e "s|^node_name = .*|node_name = \"$NODE_NAME\"|" \
        -e "s|^ca_file = .*|ca_file = \"$CONF_DIR/ca.pem\"|" \
        "$SRC/process/magic-dnsd.toml" > "$WORK/magic-dnsd.toml"
    if [ -n "$NATS" ]; then
        sed -i "s|^nats = .*|nats = \"$NATS\"|" "$WORK/magic-dnsd.toml"
    fi
    install -m 0640 -g magic-dns "$WORK/magic-dnsd.toml" "$CONF_FILE"
    say "configuração criada em $CONF_FILE"
else
    say "configuração existente mantida: $CONF_FILE"
fi

systemctl daemon-reload
if [ -f "$DATA_DIR/tls/node_id" ]; then
    say "nó já registrado: registro ignorado"
else
    say "registrando o nó $NODE_NAME"
    # Token via environment, never argv (argv is visible in ps); runuser -u keeps the caller's environment.
    MAGICDNS_REGISTRATION_TOKEN="$TOKEN" runuser -u magic-dns -- \
        /usr/bin/magic-dnsd --config "$CONF_FILE" --register >/dev/null \
        || die "registro falhou (token expirado ou gateway inacessível?)"
fi

systemctl enable magic-dnsd.service >/dev/null 2>&1
# Restart (not just start) so a re-run picks up new binaries.
systemctl restart magic-dnsd.service
say "pronto: magic-dnsd $VERSION ativo (systemctl status magic-dnsd)"
