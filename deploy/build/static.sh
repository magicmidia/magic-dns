#!/usr/bin/env bash
# Binários estáticos (musl) do MagicDNS para Linux x86_64 e ARM64 (PRD §RNF Portabilidade).
#
#   deploy/build/static.sh                 # x86_64 + aarch64
#   deploy/build/static.sh x86_64          # só um alvo
#   MAGICDNS_BUILD_PODMAN=1 deploy/build/static.sh   # dentro de um builder (podman), sem toolchain local
#
# Requisitos locais (sem sudo): rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
#   e cargo-zigbuild + zig (ex.: `uv tool install cargo-zigbuild --with ziglang` ou `pip install --user cargo-zigbuild ziglang`).
# Saída: dist/<versão>/<arquivo>-<versão>-linux-<arch>(.tar.gz) + SHA256SUMS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
OUT="${MAGICDNS_DIST:-$ROOT/dist/$VERSION}"
ARCHES=("$@")
[[ ${#ARCHES[@]} -eq 0 ]] && ARCHES=(x86_64 aarch64)
BINS=(magic-dnsd magic-dns-gateway magic-dns-cli magic-dns-tui)
# Builder fixado por versão E digest (docs/15 §9); o toolchain Rust vem do rust-toolchain.toml via rustup.
BUILDER_IMAGE="${MAGICDNS_BUILDER_IMAGE:-ghcr.io/rust-cross/cargo-zigbuild:0.24.1@sha256:3abe26afb5537ea225c223c6790c1bf056271ef51ea52d2c4e343c569c8f129a}"

if [[ "${MAGICDNS_BUILD_PODMAN:-0}" == "1" ]]; then
    # Builder oficial do cargo-zigbuild (Rust + zig + alvos); o cache fica num volume nomeado.
    exec podman run --rm -v "$ROOT":/src:Z -v magicdns-cargo:/root/.cargo/registry -w /src \
        -e MAGICDNS_DIST=/src/dist/"$VERSION" -e CARGO_TARGET_DIR=/src/target \
        "$BUILDER_IMAGE" \
        bash -c "rustup target add ${ARCHES[*]/%/-unknown-linux-musl} && deploy/build/static.sh ${ARCHES[*]}"
fi

command -v cargo-zigbuild >/dev/null || { echo "cargo-zigbuild não encontrado (veja o cabeçalho)" >&2; exit 1; }
mkdir -p "$OUT"
cd "$ROOT"

for arch in "${ARCHES[@]}"; do
    target="$arch-unknown-linux-musl"
    echo "==> $target"
    # shortcut: io-uring fica fora por padrão — tokio-uring 0.5.0 não compila em musl (msg_controllen é u32
    # na libc musl); ligue com MAGICDNS_DNSD_FEATURES=io-uring quando houver tokio-uring corrigido/patch.
    # Sem a feature, `io_uring = true` na config só gera um aviso e o worker usa epoll + recvmmsg.
    cargo zigbuild --release --locked --target "$target" -p magic-dnsd --bin magic-dnsd \
        ${MAGICDNS_DNSD_FEATURES:+--features "$MAGICDNS_DNSD_FEATURES"}
    cargo zigbuild --release --locked --target "$target" \
        -p magic-dns-gateway -p magic-dns-cli -p magic-dns-tui
    dir="${CARGO_TARGET_DIR:-$ROOT/target}/$target/release"
    pkg="$OUT/magicdns-$VERSION-linux-$arch"
    # Layout lido pelas imagens (deploy/images/*): dist/linux-<TARGETARCH>/<binário>.
    img="$(dirname "$OUT")/linux-$([[ $arch == x86_64 ]] && echo amd64 || echo arm64)"
    mkdir -p "$pkg" "$img"
    for bin in "${BINS[@]}"; do
        install -m 0755 "$dir/$bin" "$OUT/$bin-$VERSION-linux-$arch"
        install -m 0755 "$dir/$bin" "$pkg/$bin"
        install -m 0755 "$dir/$bin" "$img/$bin"
        # Garantia: nenhum binário pode depender do loader dinâmico.
        if file "$dir/$bin" | grep -q 'dynamically linked'; then
            echo "ERRO: $bin ($arch) não é estático" >&2; exit 1
        fi
    done
    cp -r magicdns-core/process "$pkg/process"
    tar -C "$OUT" -czf "$pkg.tar.gz" "$(basename "$pkg")"
    rm -rf "$pkg"
done

(cd "$OUT" && sha256sum -- magic* > SHA256SUMS)
echo "==> artefatos em $OUT"
cat "$OUT/SHA256SUMS"
