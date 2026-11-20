# Changelog

Todas as mudanças relevantes deste projeto são documentadas aqui.
Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento [SemVer](https://semver.org/lang/pt-BR/).
Ondas concluídas geram `0.X.0`; correções geram `0.0.X`; `1.0.0` somente com autorização.

## [Não lançado]

## [0.2.0] - 2026-11-20

Onda 1 — Contrato proto, Core e Zonas.

### Adicionado
- ADR-008: gateway gRPC em Rust (`magic-dns-gateway`) lendo views contrato do PostgreSQL; docs 02/03/05 atualizados.
- Contrato `proto/magicdns/v1` (`SyncService`, `NodeService`) e geração Rust em `magic-dns-proto` com `protox` (sem `protoc`).
- CI no GitHub Actions para PHP/Vue (Pint, Larastan, typecheck, build, Pest em PostgreSQL) e Rust (fmt, clippy, testes).
- Módulo Core: chaves ULID (usuários, tokens, permissões, auditoria, settings), papéis Administrador/Operador/Leitor, login com MFA TOTP, perfil, telas de Usuários e Configurações, comando `magicdns:user:create`.
- Módulo Zones: zonas nativas com SOA editável, registros A/AAAA/CNAME/NS/MX/TXT com validação RFC, serial `YYYYMMDDnn`, revisões com snapshot e diff, NS automático no apex, eventos `ZoneUpdatedEvent`/`ZoneDeletedEvent`.
- Web UI: App Shell com tema claro/escuro, telas de autenticação, lista de zonas e editor de registros com validação em tempo real; traduções pt-BR/en.

### Corrigido
- Diff de revisões contava registros inalterados como alterados (JSONB reordena chaves).
- Alternador de tema não trocava as cores (`prefersdark` do FlyonUI).

## [0.1.0] - 2026-11-19

Onda 0 — Fundação do monorepo e ferramental.

### Adicionado
- Monorepo com `magicdns-web`, `magicdns-server`, `magicdns-core`, `proto/` e `deploy/`.
- Cargo workspace (Rust edition 2024) com os crates `magic-dns-proto`, `magic-dns-core`, `magic-dns-filter`, `magic-dns-cli`, `magic-dns-tui` e `magic-dnsd` (esqueletos).
- Control Plane em Laravel 13 com Inertia v3, Vue 3.5 + TypeScript, Tailwind v4, FlyonUI (temas `magicdns` e `magicdns-dark`), Geist/Geist Mono, Lucide, ECharts, TanStack Virtual, VueUse e i18n (pt-BR/en).
- Pacotes Laravel: Sanctum, Fortify, Horizon, Reverb, nwidart/laravel-modules e Spatie (permission, activitylog, data, query-builder, model-states, settings, health, backup).
- Qualidade: Pest, Larastan (nível 6), Pint, Rector; clippy pedantic e rustfmt no Rust.
- Infra de desenvolvimento (Podman/Docker Compose): PostgreSQL 18 (porta 5433, com banco `magicdns_test`), Redis 8, NATS 2 com JetStream.
- Testes Pest rodando no PostgreSQL (`magicdns_test`), incluindo a suíte `Modules/*/tests`.
- Ferramental de IA: `CLAUDE.md` por subprojeto, `AGENTS.md`, regras em `.claude/rules/`, skills do projeto, plugin superpowers, MCPs (Laravel Boost, Context7, GitHub).

### Segurança
- Fortify sem cadastro público e sem passkeys; MFA TOTP mantido.
- Echo/Reverb só é carregado quando configurado (evita erro com chave vazia e reduz o bundle inicial).
- `ROADMAP.md` com 12 ondas, `CHANGELOG.md`, `VERSION`, licença MIT.

### Alterado
- Documentos de especificação renomeados para `docs/01..05_*.md`, alinhando as referências cruzadas.
- Identidade visual extraída para `docs/design/identity/`.
