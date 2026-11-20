# MagicDNS — guia para desenvolvimento assistido por IA

Plataforma DNS modular: **Control Plane** (Laravel/Vue/Inertia) + **Data Plane** (Rust).
Especificação completa em `docs/` — leia o doc relevante antes de mudar uma área:

| Doc | Conteúdo |
|---|---|
| `docs/01_PRD_MAGIC_DNS.md` | Escopo funcional, RNFs, fora de escopo |
| `docs/02_ARCHITECTURE_AND_MODULARITY.md` | Módulos Laravel, contratos de driver, pipeline do daemon |
| `docs/03_DATA_AND_SYNC_SPEC.md` | DDL PostgreSQL, layout LMDB, replicação NATS/gRPC/AXFR |
| `docs/04_UI_UX_BLUEPRINT.md` | CLI, TUI e telas Web |
| `docs/05_ADRS.md` | Decisões arquiteturais aceitas |
| `docs/design/identity/` | Identidade visual (prevalece sobre o blueprint em estética) |

## Monorepo

```
magicdns-web/      Control Plane: Laravel 13 + Inertia v3 + Vue 3.5 + Tailwind v4 + FlyonUI
magicdns-server/   magic-dnsd (daemon DNS, Rust, Linux-only em runtime)
magicdns-core/     crates compartilhados (proto, core, filter) + CLI + TUI + process/ + scripts/
proto/             contratos gRPC/Protobuf (fonte única entre PHP e Rust)
deploy/            dev/ (Podman Compose), benchmarks/, imagens e Helm (ondas futuras)
```

Cargo workspace único na raiz (`Cargo.toml`). Cada subprojeto tem seu `CLAUDE.md`.

## Regras do projeto (inegociáveis)

1. **Nunca decida pelo usuário.** Escolha de arquitetura, biblioteca, escopo ou nome não aprovado → pergunte com a ferramenta `AskUserQuestion`.
2. **Siga o Roadmap** (`ROADMAP.md`): trabalhe só na onda corrente; nada de features fora do escopo.
3. **Versão única SemVer** no arquivo `VERSION`. Onda concluída = `0.X.0`; correção = `0.0.X`. **1.0.0 só com autorização explícita.** Toda mudança entra em `CHANGELOG.md` (Keep a Changelog).
4. **Conventional Commits**, em inglês. Código e identificadores em inglês; docs, Changelog, Roadmap e UI em pt-BR.
5. Testes enxutos: cubra lógica não trivial; não gere testes em excesso.
6. Hot path do DNS nunca depende do Control Plane (ADR-001/002).

## Perfis de modelo

- **Opus** (sessão principal): desenvolvimento e revisão de tudo que o Haiku produzir.
- **Fable** (subagente `model: fable`): gerente do projeto — propõe decisões de arquitetura/funcionalidade e faz a checagem geral ao fim de cada onda. Toda proposta vai ao usuário antes de ser aplicada.
- **Haiku** (subagente `model: haiku`): documentação, buscas, operações com arquivos, testes unitários e rotinas triviais.

## Skills do projeto (`.claude/skills/`)

- `ponytail` — menor mudança completa (modo padrão).
- `graphify` — grafo de conhecimento do código/docs (`/graphify`).
- `impeccable`, `design-taste-frontend`, `gpt-taste` — qualidade visual da Web UI.
- `laravel-expert`, `laravel-security-audit`, `php-pro` — backend PHP (+ skills do Laravel Boost em `magicdns-web/.claude/skills/`).
- `rust-pro`, `rust-async-patterns`, `network-engineer` — engine DNS.
- `tailwind-design-system`, `typescript-pro` — frontend.
- `postgres-best-practices`, `api-design-principles`, `architecture-decision-records`, `changelog-automation`.
- Plugin **superpowers** (obra/superpowers): brainstorming, planos, TDD, debugging sistemático, verificação.

## MCPs (`.mcp.json`)

`laravel-boost` (schema e consultas ao banco, rotas, logs, docs por versão), `context7` (docs de bibliotecas), `github` (autorizar via `/mcp`).

## Comandos

```bash
# Infra de dev (PostgreSQL 18 :5433, Redis :6379, NATS :4222)
podman compose -f deploy/dev/compose.yaml up -d
# Rust
cargo check --workspace && cargo clippy --workspace && cargo test --workspace
# Web (em magicdns-web/)
composer run dev          # servidor + fila + vite
composer lint && composer analyse && vendor/bin/pest
npm run typecheck && npm run build
```
