# MagicDNS

Plataforma modular de resolução e orquestração DNS: servidor híbrido em Rust
(autoritativo + recursivo + filtragem) e Control Plane em Laravel/Vue/Inertia
capaz de gerenciar clusters próprios e servidores existentes (BIND9, PowerDNS, AdGuard Home, Pi-hole).

> Status: em desenvolvimento — veja [ROADMAP.md](ROADMAP.md) e [CHANGELOG.md](CHANGELOG.md).

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `magicdns-web/` | Control Plane (Laravel 13, Inertia v3, Vue 3, Tailwind v4, FlyonUI) |
| `magicdns-server/` | `magic-dnsd`, o daemon DNS (Rust) |
| `magicdns-core/` | Crates compartilhados, `magic-dns-cli`, `magic-dns-tui`, supervisão e scripts |
| `proto/` | Contratos gRPC/Protobuf |
| `deploy/` | Infra de desenvolvimento, benchmarks e artefatos de deploy |
| `docs/` | PRD, arquitetura, dados, interfaces, ADRs e identidade visual |

## Ambiente de desenvolvimento

Requisitos: PHP 8.4, Composer, Node 22+, Rust stable, Podman (+ podman-compose) ou Docker, WSL2 para rodar o daemon.

```bash
podman compose -f deploy/dev/compose.yaml up -d   # PostgreSQL 18 (:5433), Redis, NATS

cd magicdns-web
cp .env.example .env && php artisan key:generate   # defina REVERB_APP_KEY/SECRET
composer install && npm install
php artisan migrate
composer run dev

cd .. && cargo build --workspace
```

### Fatia vertical (Control Plane → gateway → daemon)

```bash
# Gateway gRPC (ADR-008) lendo as views contrato do PostgreSQL
MAGICDNS_GATEWAY_DATABASE_URL=postgres://magicdns:magicdns@127.0.0.1:5433/magicdns \
  cargo run -p magic-dns-gateway

# Daemon DNS (porta 1053 em dev; no Linux use 53 com CAP_NET_BIND_SERVICE)
cargo run -p magic-dnsd -- --config magicdns-server/magic-dnsd.example.toml

dig @127.0.0.1 -p 1053 www.sua-zona.test A
```

Zonas criadas na Web chegam ao daemon em até `sync.interval_secs` (5 s); o daemon continua
respondendo a partir do LMDB local com o Control Plane fora do ar.

## Licença

[MIT](LICENSE)
