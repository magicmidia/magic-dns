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
podman compose -f deploy/dev/compose.yaml up -d postgres redis   # PostgreSQL 18 (:5433), Redis

cd magicdns-web
cp .env.example .env && php artisan key:generate   # defina REVERB_APP_KEY/SECRET e MAGICDNS_INTERNAL_SECRET (≥ 32 bytes)
composer install && npm install
php artisan migrate --seed
composer run dev

cd .. && cargo build --workspace
```

### Cluster de dev (Control Plane → gateway → NATS → nós)

```bash
export MAGICDNS_GATEWAY_INTERNAL_SECRET=<mesmo valor de MAGICDNS_INTERNAL_SECRET>
export MAGICDNS_GATEWAY_CONTROL_PLANE_URL=http://127.0.0.1:8000
export MAGICDNS_GATEWAY_DATABASE_URL=postgres://magicdns:magicdns@127.0.0.1:5433/magicdns
# NATS de dev: URL, senha e chaves do auth callout (só dev; produção gera as suas — docs/15)
set -a; . deploy/dev/nats/gateway.env; set +a
# DNSSEC, TSIG e certificados TLS (docs/12 §1): mesmo valor de MAGICDNS_SECRETS_KEY do .env do Laravel
export MAGICDNS_GATEWAY_SECRETS_KEY=<mesmo valor de MAGICDNS_SECRETS_KEY>

# 1. Certificado do NATS emitido pela CA interna; depois sobe o NATS (mTLS obrigatório)
target/debug/magic-dns-gateway issue-cert nats deploy/dev/nats/certs nats localhost 127.0.0.1
podman compose -f deploy/dev/compose.yaml up -d nats

# 2. Gateway (TLS em 127.0.0.1:50051; grava o ca.pem em ./data/magic-dns-gateway/tls)
target/debug/magic-dns-gateway

# 3. Nó: gere um token em Topologia → "Adicionar nó", registre (registra e sai) e inicie
target/debug/magic-dnsd --config magicdns-server/magic-dnsd.example.toml --register <token>
target/debug/magic-dnsd --config magicdns-server/magic-dnsd.example.toml

dig @127.0.0.1 -p 1053 www.sua-zona.test A
```

Mudanças na Web chegam aos nós via NATS em milissegundos; nós desconectados recuperam por
deltas (até 50 revisões) ou snapshot, e continuam respondendo pelo LMDB local com o Control Plane fora.

### CLI e TUI

```bash
# Local (socket /run/magic-dns/daemon.sock no Linux; em dev no Windows use o loopback do [admin])
magic-dns-cli --admin 127.0.0.1:5380 status
magic-dns-cli --admin 127.0.0.1:5380 record list corp.test --type A
magic-dns-cli --admin 127.0.0.1:5380 diag trace www.corp.test AAAA
magic-dns-tui --admin 127.0.0.1:5380

# Remoto (API /api/v1 do Control Plane; token em Perfil → Tokens de API)
export MAGICDNS_REMOTE=http://127.0.0.1:8000 MAGICDNS_TOKEN=<token>
magic-dns-cli zone add corp.test --ns ns1.corp.test --email hostmaster@corp.test
magic-dns-cli record add corp.test api AAAA 2001:db8::10 --ttl 300
magic-dns-cli node list --format json
```

Exit codes: 0 sucesso · 1 erro genérico · 2 validação · 3 conectividade · 4 sincronização/estado.
Instalação como serviço: [magicdns-core/process](magicdns-core/process/README.md).

## Deploy

Guia completo em [docs/15_DEPLOY.md](docs/15_DEPLOY.md) (segredos/KEK/CA, Anycast, backup, upgrades).

| Alvo | Artefato |
|---|---|
| Binários estáticos x86_64/ARM64 | `deploy/build/static.sh` → `dist/<versão>/` (+ `SHA256SUMS`) |
| Bare metal (systemd) | [magicdns-core/process](magicdns-core/process/README.md); reinício sem downtime com `magic-dnsd@blue/green` + `magic-dnsd-reload` |
| Containers | `deploy/images/` — `magic-dnsd` e `magic-dns-gateway` (distroless, nonroot), `control-plane` (FrankenPHP + Octane: `web`, `horizon`, `reverb`, `scheduler`, `telemetry-live`) |
| Kubernetes | Helm chart `deploy/helm/magicdns` (Control Plane, gateway, NATS, nós; MetalLB/BGP Anycast) |

## Licença

[MIT](LICENSE)
