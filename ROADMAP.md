# Roadmap — MagicDNS

Implementação em **ondas**. Cada onda concluída gera uma versão `0.X.0`; correções geram `0.0.X`.
A versão **1.0.0** só é emitida com 100% das ondas concluídas **e** autorização explícita.
Prioridade aprovada: **fatia vertical** — validar a arquitetura ponta a ponta o quanto antes.

Legenda: ✅ concluído · 🚧 em andamento · ⏳ pendente

| Onda | Versão | Tema | Status |
|---|---|---|---|
| 0 | 0.1.0 | Fundação do monorepo e ferramental | ✅ |
| 1 | 0.2.0 | Contrato proto, Core e Zonas | ✅ |
| 2 | 0.3.0 | `magic-dnsd` mínimo — fatia vertical | ✅ |
| 3 | 0.4.0 | Replicação nativa e topologia | ✅ |
| 4 | 0.5.0 | CLI, TUI e supervisão | ✅ |
| 5 | 0.6.0 | Recursão, forwarder e cache | ✅ |
| 6 | 0.7.0 | Filtragem e políticas | ✅ |
| 7 | 0.8.0 | Telemetria e Incident Center | ✅ |
| 8 | 0.9.0 | Segurança, DNSSEC e transportes cifrados | ✅ |
| 9 | 0.10.0 | Drivers externos | ✅ |
| 10 | 0.11.0 | Zonas avançadas e UX | ✅ |
| 11 | 0.12.0 | Performance e deploy | ✅ |
| — | 1.0.0 | Release estável (somente com autorização) | ⏳ |

Cada onda termina com: checagem geral (Fable), atualização deste arquivo, `CHANGELOG.md`, `VERSION`, tag `vX.Y.Z`.

---

## Onda 0 — Fundação (v0.1.0) ✅

- [x] Git (`main`), `.gitignore`, `.gitattributes`, `.editorconfig`, licença MIT, `VERSION`.
- [x] Docs renomeados (`docs/01..05_*.md`) e identidade visual extraída em `docs/design/identity/`.
- [x] Cargo workspace (edition 2024) com crates vazios: `magic-dns-proto`, `magic-dns-core`, `magic-dns-filter`, `magic-dns-cli`, `magic-dns-tui`, `magic-dnsd`.
- [x] `magicdns-web`: Laravel 13, Inertia v3 + Vue 3.5 (TS), Tailwind v4 + FlyonUI (temas Marinho & Coral claro/escuro), Geist/Geist Mono, Lucide, ECharts, TanStack Virtual, VueUse, laravel-vue-i18n (pt-BR/en).
- [x] Pacotes: Sanctum, Fortify, Horizon, Reverb, nwidart/laravel-modules, Spatie (permission, activitylog, data, query-builder, model-states, settings, health, backup); Pest, Larastan, Pint, Rector.
- [x] Infra de dev em `deploy/dev/compose.yaml` (PostgreSQL 18, Redis 8, NATS 2 + JetStream).
- [x] Ferramental de IA: `CLAUDE.md` (raiz + subprojetos), `AGENTS.md`, `.claude/rules/`, `.claude/skills/`, plugin superpowers, `.mcp.json` (Laravel Boost, Context7, PostgreSQL, GitHub).

## Onda 1 — Contrato, Core e Zonas (v0.2.0) ✅

Objetivo: o Control Plane modela, valida e publica zonas, com usuários autenticados e auditados. Escopo enxuto (fatia vertical).

- [x] **ADR-008** aceita: gateway gRPC em Rust (`magic-dns-gateway`) com views contrato no PostgreSQL.
- [x] **CI** (GitHub Actions): lint, análise estática, testes e build de PHP/Vue e Rust (roda quando o repositório for sincronizado com o GitHub).
- [x] **Proto (`proto/magicdns/v1`)**: `ZoneSnapshot`, `Soa`, `Record` (RRsets montados no daemon), `SyncService` (`CheckState`, `StreamZoneSnapshot`), `NodeService` (registro/heartbeat). Geração Rust com `protox` + `tonic-prost-build` (sem `protoc`).
- [x] **Módulo `Core`**: ULID em todas as tabelas de domínio, Spatie e `settings`, login Fortify + MFA TOTP (sem cadastro público, sem passkeys), RBAC básico (Administrador, Operador, Leitor), activitylog, `GeneralSettings`.
  - Telas de Usuários (CRUD com papéis, proteção contra autorrebaixamento/autoexclusão) e Configurações gerais.
  - Comando `magicdns:user:create`; `DevUserSeeder` só em ambiente local.
- [x] **Módulo `Zones`**: `views` (só a `default`), `zones`, `records`, `zone_revisions` conforme `03_DATA_AND_SYNC_SPEC.md` §2.1.
  - Tipos: `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`; SOA derivado da zona e editável.
  - Validação RFC: IPv4/IPv6 (forma canônica RFC 5952), exclusividade de CNAME, RRset sem duplicatas e com TTL único (RFC 2181 §5), FQDN normalizado.
  - Serial `YYYYMMDDnn`, `ZoneRevision` única por serial com snapshot e resumo de diff; NS automático no apex.
  - Actions: `CreateZoneAction`, `UpsertRecordAction`, `DeleteRecordAction`, `UpdateZoneSoaAction`, `PublishZoneAction`; eventos `ZoneUpdatedEvent` e `ZoneDeletedEvent`.
- [x] **Web UI**: App Shell (sidebar/gaveta, tema claro/escuro), login + MFA, perfil, lista de zonas, editor de registros com validação em tempo real, cartão SOA, revisões; pt-BR/en.

## Onda 2 — `magic-dnsd` mínimo / fatia vertical (v0.3.0) ✅

Objetivo: um registro criado na Web é respondido pelo daemon.

- [x] **ADR-009** aceita: wire-format híbrido (parser/writer próprios no hot path + `hickory-proto` fora dele).
- [x] `magic-dns-core`: chaves de rótulo invertido na pilha, parser zero-copy (EDNS0), `ResponseWriter` in-place com compressão por ponteiro e TC, codificação texto→wire via hickory, LMDB (`heed` 0.22) com sub-DBs `zones`, `rrsets`, `meta` e `rkyv` (unaligned); troca atômica de zona.
- [x] Views contrato `gw_v1_zone_snapshot` / `gw_v1_zone_revisions` e role `magicdns_gateway_ro` via migration Laravel, com teste de contrato.
- [x] `magic-dns-gateway` (ADR-008): `CheckState` e `StreamZoneSnapshot` (Zstd) lendo as views com `tokio-postgres`; sem TLS e em `127.0.0.1` até a Onda 3.
- [x] `magic-dnsd`: listeners UDP/TCP dual-stack, respostas autoritativas (NOERROR, NODATA, NXDOMAIN com SOA, CNAME, referral com glue, REFUSED fora das zonas), config TOML, `tracing`; convergência por polling (`CheckState` → snapshot), todas as zonas em todo nó.
- [x] Testes diferenciais (respostas decodificadas pelo hickory), casos de borda (pai/filha, TC, BADVERS, ANY, NUL) e fuzz determinístico do parser; fuzzing contínuo com `cargo-fuzz` ficou para a rodada de hardening (após a 0.12.0).
- [x] Ponta a ponta verificado manualmente: zona criada no Control Plane respondida pelo daemon em ≤ 5 s; daemon responde com o Control Plane offline e após cold start. Automatização no CI na Onda 3 (com NATS).
- [x] Correções da revisão: chaves LMDB por zona, limites/timeouts TCP, sync zona a zona, trava contra apagar todas as zonas.
- Movido para a Onda 3 (decisão do usuário): módulo `Nodes` no Laravel.

## Onda 3 — Replicação nativa e topologia (v0.4.0) ✅

- [x] **ADR-010** e contrato interno (`docs/07_CONTRATO_INTERNO.md`): NOTIFY → gateway → NATS, CA no Laravel, API interna HMAC.
- [x] Módulo `Nodes` no Laravel: clusters (com IPs anycast), nós com estados (`model-states`), `node_zone_sync`, tokens de registro, CA interna (EC P-256), API interna `/internal/v1` com HMAC e rate limit, `ReconcileNodeStateJob`.
- [x] Deltas no NATS (`magicdns.zone.delta`, ver pendências em docs/06) a partir de `pg_notify`; comandos por nó (`resync`).
- [x] Reconciliação gRPC (`CheckState`, `StreamZoneDeltas` ≤ 50 revisões, snapshot acima disso); polling de 5 s com NATS fora e 30 s com NATS no ar.
- [x] Provisionamento por token de uso único (TTL 15 min), mTLS no gRPC e no NATS, renovação automática do certificado do nó, nós isolados bloqueados no gateway.
- [x] Heartbeat a cada 10 s atualizando estado e `node_zone_sync` (substitui `PollNodeHealthJob`; sem fila `sync-high-priority`, ver docs/06).
- [x] Web: Tela 2 (Topologia & Replicação) com grafo ECharts, filtro por cluster, drawer do nó; ações forçar sync, isolar/reativar, manutenção, remover.
- [x] Meta de propagação < 500 ms: medido ~4 ms em cluster local (commit → nó).
- Pendente (hardening): E2E automatizado com gateway + NATS no CI; revogação e permissões por nó no NATS.

## Onda 4 — CLI, TUI e supervisão (v0.5.0) ✅

- [x] API pública `/api/v1` (antecipada da Onda 10, `docs/08_API_V1.md`): zonas, registros, revisões, nós e status de sincronização; tokens Sanctum com habilidades + RBAC; tela de tokens no Perfil.
- [x] `AdminService` local (`admin.proto`) em Unix socket (`/run/magic-dns/daemon.sock`, 0660, grupo `magic-dns`) ou loopback TCP em dev; contadores de consultas.
- [x] `magic-dns-cli` (clap): `status`, `zone *`, `record *`, `sync *`, `cache *`, `node *`, `diag trace`; `--format table|json|yaml|plain`; exit codes 0–4; completions; modo remoto (`--remote`, `--token`) com paginação.
- [x] `magic-dns-tui` (ratatui): abas Overview (sparkline de QPS), Zonas, Replicação, Falhas, Logs, Filtros (as três últimas como placeholder até as Ondas 6–7); F1/F5/F6; layout < 80 colunas; reconexão automática.
- [x] `process/`: unit systemd com usuário `magic-dns`, `CAP_NET_BIND_SERVICE` e hardening, `sysusers.d`, `tmpfiles.d`, config de produção; healthcheck via `magic-dns-cli status --quiet`; shutdown limpo em SIGTERM.
- Adiado (docs/06): reload sem downtime → Onda 11; flags `--verbose`/`--node`, `health check`, busca e modo remoto na TUI → hardening; `zone import/export/rollback` → Onda 10.

## Onda 5 — Recursão, forwarder e cache (v0.6.0) ✅

- [x] Forwarder condicional (UDP/TCP/DoT/DoH upstream) e zonas `forward`/`stub` (`docs/09_ZONAS_FORWARD_STUB.md`), na Web e na API v1.
- [x] Resolvedor recursivo próprio (`magic-dns-resolver`, `hickory-proto` fora do hot path) com QNAME minimization (RFC 9156), ACL de clientes (padrão só loopback), prazo por resolução e limite de resoluções simultâneas.
- [x] Cache L1 (W-TinyLFU / `moka`), negative caching (RFC 2308), serve-stale (RFC 8767), prefetch a 90% do TTL; cache hit respondido no buffer, sem alocação.
- [x] DNS64 (prefixo /96 configurável, síntese `u128`).
- [x] Web/CLI/TUI: estatísticas e flush de cache (Web via heartbeat e comando NATS `cache_flush`).
- [x] Revisão do Fable aplicada; adiados para o hardening listados em `docs/06` (Pendentes de revisão › Onda 5).

## Onda 6 — Filtragem e políticas (v0.7.0) ✅

- [x] `magic-dns-filter`: listas como hashes ordenados de rótulos (mesma semântica da trie de rótulos invertidos; ver docs/06), `RegexSet`, CIDR v4/v6, troca atômica via `ArcSwap`, snapshot no LMDB (db `filters`).
- [x] Ingestão de blocklists (hosts, domains, Adblock, RPZ) com ETag/SHA-256, agendamento, catálogo curado e proteção SSRF.
- [x] Políticas por cliente/CIDR/MAC, allow/deny/wildcard/regex, Safe Search, serviços bloqueados, agenda horária, modos de bloqueio. Client ID (DoH/DoT) vai com a Onda 8.
- [x] Módulo `Filtering` + Tela 5 (blocklists, políticas com prioridade drag-and-drop, simulador "Testar Domínio"); `filter test`/`filter stats` na CLI. Contrato em `docs/10_FILTRAGEM.md`.
- [x] Meta: 1M domínios ≈ 8 MB e ~250 ns por consulta (benchmark local; validação em hardware real pendente).

## Onda 7 — Telemetria e Incident Center (v0.8.0) ✅

- [x] Pipeline assíncrono no daemon (fila lock-free limitada, drop-oldest, lotes de 1.000/1 s via gRPC). Contrato em `docs/11_TELEMETRIA.md`.
- [x] `query_logs` particionada por dia com retenção (7 dias) e anonimização por política; interfaces plugáveis para ClickHouse/Timescale (`QueryLogRepository`, `QueryLogSink`).
- [x] Endpoint Prometheus `/metrics` (daemon e Control Plane); DNSTap (Unix/TCP, Frame Streams).
- [x] Detecção de anomalias (picos NXDOMAIN/DGA, alta entropia/tunneling, rajadas por cliente), além de heartbeat, sync e blocklists.
- [x] Módulo `Telemetry`: incidentes (open/ack/resolved), regras de alerta, notificações (Webhook, Slack, Discord, Telegram, E-mail, PagerDuty).
- [x] Web: Tela 1 (Overview com KPIs e séries temporais), Tela 6 (Incident Center), Tela 7 (Query Logs virtualizado + Live Tail via Reverb); CLI `logs tail`/`incident`; TUI com Query Logs e Filtros.

## Onda 8 — Segurança, DNSSEC e transportes (v0.9.0) ✅

- [x] DNSSEC autoritativo (ECDSAP256SHA256/ED25519, KSK/ZSK, rotação, NSEC/NSEC3, DS na UI). Contrato em `docs/12_SEGURANCA.md`.
- [x] Validação DNSSEC recursiva (AD/CD, SERVFAIL em bogus, sempre que CD=0).
- [x] DoT, DoH (HTTP/2 e HTTP/3), DoQ; certificados ACME/Let's Encrypt ou customizados.
- [x] RRL, ACLs por CIDR, TSIG; AXFR/IXFR + NOTIFY como master e slave.
- [x] Organizações/Equipes com RBAC por equipe (PRD §5) e RBAC granular completo.
- [x] Hardening do Control Plane (headers, rate limit, revisão de RBAC/auditoria).
- [x] Validação pendente em hardware real: DS publicado em registro real, Let's Encrypt real, clientes DoH/DoQ de terceiros, RRL sob ataque.
## Onda 9 — Drivers externos (v0.10.0) ✅

- [x] Módulo `Drivers`: `DriverManager`, `DriverCapabilitiesDTO`, modos `managed` / `import_only` / `monitor_only`. Contrato em `docs/13_DRIVERS.md`.
- [x] Drivers: PowerDNS Auth e Recursor (REST), BIND9 (RNDC + RFC 2136/TSIG + statistics channel, hidden master, agente SSH), AdGuard Home (REST), Pi-hole v6 (REST).
- [x] Importação de zonas existentes (`pullZones`) com preview.
- [x] Testes de contrato contra containers reais.
- [x] Web: Tela 4 (catálogo de drivers + wizard de 3 passos).
- [x] Validação pendente em hardware real: BIND secundário a partir de `magic-dnsd` real, parques grandes.
## Onda 10 — Zonas avançadas e UX (v0.11.0) ✅

- [x] Split-horizon (views por CIDR) ponta a ponta. Contrato em `docs/14_ZONAS_AVANCADAS.md`.
- [x] Histórico com diff visual estilo Git e rollback em 1 clique (`RollbackZoneAction`).
- [x] API pública `/api/v1` (zonas, registros, nós, views) com tokens Sanctum por escopo e `spatie/laravel-query-builder`; OpenAPI em `/docs/api`.
- [x] Tipos restantes: `SRV`, `CAA`, `PTR`, `ALIAS` (flattening), `NAPTR`, `DS`, `DNSKEY`, `TLSA`, `SSHFP`, `HTTPS`, `SVCB`; reverso automático `in-addr.arpa`/`ip6.arpa`.
- [x] Import/export BIND zone file (RFC 1035) e JSON/YAML com preview de diff (Web, API e CLI).
- [x] Command Palette (`Ctrl+K`), atalhos de teclado, responsividade mobile das telas críticas, auditoria e gestão de tokens na UI.
## Onda 11 — Performance e deploy (v0.12.0) ✅

- [x] `SO_REUSEPORT` shared-nothing, `recvmmsg`/`sendmmsg`, `io_uring` opcional com fallback automático, CPU pinning, buffers slab; reinício sem downtime.
- [x] Suíte de benchmarks (`dnsperf`, `flamethrower`) nos 4 cenários obrigatórios; comparação com BIND9/PowerDNS (`deploy/benchmarks/RESULTS.md`).
- [x] Binários estáticos (x86_64/ARM64), imagens distroless, Helm Chart (MetalLB/BGP Anycast). Guia em `docs/15_DEPLOY.md`.
- [x] Teste de estresse: soak de 35 min sem panics/leaks aqui; **72 h pendente em hardware real**.
- [x] Metas medidas em hardware não-alvo (cota de 4 CPUs): 225k+ QPS autoritativo, 198k+ QPS cache hit, p99 0,21–0,42 ms a 50k QPS, 8–12 MB anônimos em repouso. **Validação pendente em hardware real** (4 vCPUs dedicadas, 10GbE, aarch64, `helm install` em cluster, MetalLB/anycast).

## Rodada de hardening (0.12.x)

- [x] 0.12.1: primeira rodada (data plane, Control Plane, deploy) e fuzzing contínuo com `cargo-fuzz` — ver CHANGELOG e `docs/06` (Hardening 0.12.1).
- [ ] Próximas rodadas 0.12.x: itens ainda "Adiados"/"Pendentes" no `docs/06` (p. ex. revogação de nó no NATS, incidente de re-assinatura atrasada, ZSK por TTL, limites do cache por bytes, curingas RFC 4592). Validações em hardware/cluster real.
## Fora de escopo da v1.0

DHCP integrado, GeoDNS por ASN/latência, multi-tenancy SaaS com billing, app móvel nativo (PRD §5).
