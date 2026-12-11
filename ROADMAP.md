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
| 12 | 0.13.0 | Completude da documentação original | ✅ |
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
- [x] `magic-dnsd`: listeners UDP/TCP dual-stack, respostas autoritativas (NOERROR, NODATA, NXDOMAIN com SOA, CNAME, referral com glue, REFUSED fora das zonas), config TOML, `tracing`; convergência por polling (`CheckState` → snapshot), todas as zonas em todo nó (vínculo zona↔cluster na Onda 12).
- [x] Testes diferenciais (respostas decodificadas pelo hickory), casos de borda (pai/filha, TC, BADVERS, ANY, NUL) e fuzz determinístico do parser; fuzzing contínuo com `cargo-fuzz` entregue na 0.12.1.
- [x] Ponta a ponta verificado manualmente: zona criada no Control Plane respondida pelo daemon em ≤ 5 s; daemon responde com o Control Plane offline e após cold start. Automatização no CI na Onda 3 (com NATS).
- [x] Correções da revisão: chaves LMDB por zona, limites/timeouts TCP, sync zona a zona, trava contra apagar todas as zonas.
- Movido para a Onda 3 (decisão do usuário): módulo `Nodes` no Laravel.

## Onda 3 — Replicação nativa e topologia (v0.4.0) ✅

- [x] **ADR-010** e contrato interno (`docs/07_CONTRATO_INTERNO.md`): NOTIFY → gateway → NATS, CA no Laravel, API interna HMAC.
- [x] Módulo `Nodes` no Laravel: clusters (com IPs anycast), nós com estados (`model-states`), `node_zone_sync`, tokens de registro, CA interna (EC P-256), API interna `/internal/v1` com HMAC e rate limit, `ReconcileNodeStateJob`.
- [x] Deltas no NATS (`magicdns.zone.delta`, ver pendências em docs/06) a partir de `pg_notify`; subjects por cluster na Onda 12; comandos por nó (`resync`).
- [x] Reconciliação gRPC (`CheckState`, `StreamZoneDeltas` ≤ 50 revisões, snapshot acima disso); polling de 5 s com NATS fora e 30 s com NATS no ar.
- [x] Provisionamento por token de uso único (TTL 15 min), mTLS no gRPC e no NATS, renovação automática do certificado do nó, nós isolados bloqueados no gateway.
- [x] Heartbeat a cada 10 s atualizando estado e `node_zone_sync` (substitui `PollNodeHealthJob`; sem fila `sync-high-priority`, ver docs/06; CPU/RAM/sockets/QPS na Onda 12).
- [x] Web: Tela 2 (Topologia & Replicação) com grafo ECharts, filtro por cluster, drawer do nó; ações forçar sync, isolar/reativar, manutenção, remover.
- [x] Meta de propagação < 500 ms: medido ~4 ms em cluster local (commit → nó).
- Movido para a Onda 12: E2E automatizado com gateway + NATS no CI; revogação e permissões por nó no NATS.

## Onda 4 — CLI, TUI e supervisão (v0.5.0) ✅

- [x] API pública `/api/v1` (antecipada da Onda 10, `docs/08_API_V1.md`): zonas, registros, revisões, nós e status de sincronização; tokens Sanctum com habilidades + RBAC; tela de tokens no Perfil.
- [x] `AdminService` local (`admin.proto`) em Unix socket (`/run/magic-dns/daemon.sock`, 0660, grupo `magic-dns`) ou loopback TCP em dev; contadores de consultas.
- [x] `magic-dns-cli` (clap): `status`, `zone *`, `record *`, `sync *`, `cache *`, `node *`, `diag trace`; `--format table|json|yaml|plain`; exit codes 0–4; completions; modo remoto (`--remote`, `--token`) com paginação.
- [x] `magic-dns-tui` (ratatui): abas Overview (sparkline de QPS), Zonas, Replicação, Falhas, Logs, Filtros (as três últimas como placeholder até as Ondas 6–7); F1/F5/F6; layout < 80 colunas; reconexão automática (Overview simplificado; wireframe completo, busca e modo remoto na Onda 12).
- [x] `process/`: unit systemd com usuário `magic-dns`, `CAP_NET_BIND_SERVICE` e hardening, `sysusers.d`, `tmpfiles.d`, config de produção; healthcheck via `magic-dns-cli status --quiet`; shutdown limpo em SIGTERM.
- Adiado (docs/06): reload sem downtime → Onda 11; flags `--verbose`/`--node`, `health check`, busca e modo remoto na TUI → Onda 12; `zone import/export/rollback` → Onda 10.

## Onda 5 — Recursão, forwarder e cache (v0.6.0) ✅

- [x] Forwarder condicional (UDP/TCP/DoT/DoH upstream; DoQ e DoH/3 upstream na Onda 12) e zonas `forward`/`stub` (`docs/09_ZONAS_FORWARD_STUB.md`), na Web e na API v1.
- [x] Resolvedor recursivo próprio (root hints só IPv4; IPv6 na Onda 12) (`magic-dns-resolver`, `hickory-proto` fora do hot path) com QNAME minimization (RFC 9156), ACL de clientes (padrão só loopback), prazo por resolução e limite de resoluções simultâneas.
- [x] Cache L1 (W-TinyLFU / `moka`), negative caching (RFC 2308), serve-stale (RFC 8767), prefetch fixo a 90% do TTL e TTL negativo fixo (configuráveis na Onda 12); cache hit respondido no buffer, sem alocação.
- [x] DNS64 (prefixo /96 configurável, síntese `u128`).
- [x] Web/CLI/TUI: estatísticas e flush de cache (Web via heartbeat e comando NATS `cache_flush`).
- [x] Revisão do Fable aplicada; adiados para o hardening listados em `docs/06` (Pendentes de revisão › Onda 5).

## Onda 6 — Filtragem e políticas (v0.7.0) ✅

- [x] `magic-dns-filter`: listas como hashes ordenados de rótulos (mesma semântica da trie de rótulos invertidos; ver docs/06), `RegexSet`, CIDR v4/v6 por varredura linear (Patricia/Radix na Onda 12), troca atômica via `ArcSwap`, snapshot no LMDB (db `filters`).
- [x] Ingestão de blocklists (hosts, domains, Adblock, RPZ) com ETag/SHA-256, agendamento, catálogo curado e proteção SSRF.
- [x] Políticas por cliente/CIDR/MAC, allow/deny/wildcard/regex, Safe Search, serviços bloqueados, agenda horária, modos de bloqueio. Client ID (DoH/DoT) vai com a Onda 8.
- [x] Módulo `Filtering` + Tela 5 (blocklists, políticas com prioridade drag-and-drop, simulador "Testar Domínio"); `filter test`/`filter stats` na CLI. Contrato em `docs/10_FILTRAGEM.md`.
- [x] Meta: 1M domínios ≈ 8 MB e ~250 ns por consulta (benchmark local).

## Onda 7 — Telemetria e Incident Center (v0.8.0) ✅

- [x] Pipeline assíncrono no daemon (fila lock-free limitada, drop-oldest, lotes de 1.000/1 s via gRPC). Contrato em `docs/11_TELEMETRIA.md`.
- [x] `query_logs` particionada por dia com retenção (7 dias) e anonimização por política; interfaces plugáveis para ClickHouse/Timescale (`QueryLogRepository`, `QueryLogSink`) — só as interfaces; adaptador TimescaleDB na Onda 12.
- [x] Endpoint Prometheus `/metrics` (daemon e Control Plane); DNSTap (Unix/TCP, Frame Streams).
- [x] Detecção de anomalias (picos NXDOMAIN/DGA, alta entropia/tunneling, rajadas por cliente), além de heartbeat, sync e blocklists.
- [x] Módulo `Telemetry`: incidentes (open/ack/resolved), regras de alerta, notificações (Webhook, Slack, Discord, Telegram, E-mail, PagerDuty); expiração de chave/certificado, cache e upstream na Onda 12.
- [x] Web: Tela 1 (Overview com KPIs e séries temporais), Tela 6 (Incident Center), Tela 7 (Query Logs virtualizado + Live Tail via Reverb); CLI `logs tail`/`incident`; TUI com Query Logs e Filtros (variação de 24 h, tempo real por Reverb no Overview e IPs de resposta na Onda 12).

## Onda 8 — Segurança, DNSSEC e transportes (v0.9.0) ✅

- [x] DNSSEC autoritativo (ECDSAP256SHA256/ED25519, KSK/ZSK, rotação, NSEC/NSEC3, DS na UI). Contrato em `docs/12_SEGURANCA.md`.
- [x] Validação DNSSEC recursiva (AD/CD, SERVFAIL em bogus, sempre que CD=0).
- [x] DoT, DoH (HTTP/2 e HTTP/3), DoQ; certificados ACME/Let's Encrypt ou customizados.
- [x] RRL, ACLs por CIDR, TSIG; AXFR + NOTIFY como primário e secundário; pedido IXFR respondido com a zona inteira (IXFR incremental, tipo `master` e RFC 2136 na Onda 12).
- [x] Organizações/Equipes com RBAC por equipe (PRD §5) e RBAC granular completo.
- [x] Hardening do Control Plane (headers, rate limit, revisão de RBAC/auditoria).

## Onda 9 — Drivers externos (v0.10.0) ✅

- [x] Módulo `Drivers`: `DriverManager`, `DriverCapabilitiesDTO`, modos `managed` / `import_only` / `monitor_only`. Contrato em `docs/13_DRIVERS.md`.
- [x] Drivers: PowerDNS Auth e Recursor (REST), BIND9 (RNDC + RFC 2136/TSIG + statistics channel, hidden master, agente SSH), AdGuard Home (REST), Pi-hole v6 (REST) (RPZ em BIND9/Recursor e query logs de AdGuard/Pi-hole na Onda 12).
- [x] Importação de zonas existentes (`pullZones`) com preview.
- [x] Testes de contrato contra containers reais.
- [x] Web: Tela 4 (catálogo de drivers + wizard de 3 passos; comando de instalação do nó no passo 2 na Onda 12).

## Onda 10 — Zonas avançadas e UX (v0.11.0) ✅

- [x] Split-horizon (views por CIDR) ponta a ponta (herança da view padrão sempre ligada; opção por view na Onda 12). Contrato em `docs/14_ZONAS_AVANCADAS.md`.
- [x] Histórico com diff visual estilo Git e rollback em 1 clique (`RollbackZoneAction`).
- [x] API pública `/api/v1` (zonas, registros, nós, views) com tokens Sanctum por escopo e `spatie/laravel-query-builder`; OpenAPI em `/docs/api` (`PUT /zones/{zone}` e clusters na Onda 12).
- [x] Tipos restantes: `SRV`, `CAA`, `PTR`, `ALIAS` (flattening), `NAPTR`, `DS`, `DNSKEY`, `TLSA`, `SSHFP`, `HTTPS`, `SVCB`; reverso automático `in-addr.arpa`/`ip6.arpa` (curingas RFC 4592 na Onda 12).
- [x] Import/export BIND zone file (RFC 1035) e JSON/YAML com preview de diff (Web, API e CLI).
- [x] Command Palette (`Ctrl+K`; busca de registros por IP/FQDN e de incidentes na Onda 12), atalhos de teclado, responsividade mobile das telas críticas, auditoria e gestão de tokens na UI.
## Onda 11 — Performance e deploy (v0.12.0) ✅

- [x] `SO_REUSEPORT` shared-nothing, `recvmmsg`/`sendmmsg`, `io_uring` opcional com fallback automático, CPU pinning, buffers slab; reinício sem downtime.
- [x] Suíte de benchmarks (`dnsperf`, `flamethrower`) nos 4 cenários obrigatórios (cenário 2 via forwarders e cenário 4 sem o caminho real — refeitos na Onda 12); comparação com BIND9/PowerDNS (`deploy/benchmarks/RESULTS.md`).
- [x] Binários estáticos (x86_64/ARM64), imagens distroless, Helm Chart (MetalLB/BGP Anycast). Guia em `docs/15_DEPLOY.md`.
- [x] Teste de estresse: soak de 35 min sem panics/leaks.
- [x] Metas medidas em hardware não-alvo (cota de 4 CPUs): 225k+ QPS autoritativo, 198k+ QPS cache hit, p99 0,21–0,42 ms a 50k QPS, 8–12 MB anônimos em repouso.

## Onda 12 — Completude da documentação original (v0.13.0) ✅

Objetivo: fechar toda diferença entre o que foi entregue e os documentos originais (docs 01–05, identidade visual
e o mock). Contrato de implementação em `docs/16_COMPLETUDE.md`.

- [x] Contratos: proto aditivo (concessões de UPDATE, view isolada, `NodeConfig`, `ForwardUpdate`, respostas e EDE na telemetria, métricas e alertas no heartbeat, logs de nó, `Reload`/`ZoneDump`), views-contrato e canais novos.
- [x] Protocolo: curingas RFC 4592 (com DNSSEC), IXFR incremental como primário e secundário (journal curto, fallback AXFR), RFC 2136 com TSIG encaminhado ao Control Plane, zona `master` como apelido de nativa com transferência.
- [x] Patricia/Radix para todos os CIDRs (ACL, recursão, RRL, políticas, views); blocklists seguem em hashes ordenados; docs 02–03 ajustados.
- [x] Resolvedor: upstream DoQ (`quic://`) e DoH/3 (`h3://`) com reuso de conexão, root hints IPv6 e recursão só-IPv6, cache negativo e prefetch configuráveis, opções de EDNS/endurecimento/RRL do mock.
- [x] Views com herança opcional da view padrão; vínculo zona↔cluster com entrega e subjects NATS por cluster; escopo de equipe por cluster exato.
- [x] NATS: permissões por nó e revogação de nós isolados; E2E gateway + NATS no CI.
- [x] Configuração dos nós gerida pelo Control Plane (global → cluster → nó) distribuída pelo gateway, com fallback ao TOML.
- [x] Heartbeat com CPU/RAM/sockets/QPS e histograma p50/p99; alertas locais do nó; incidentes de upstream fora, cache esgotado, certificado TLS e chave DNSSEC a expirar, reassinatura atrasada.
- [x] Admin/CLI: `reload`, `zone dump`, `--verbose`, `--node`, `health check --all-nodes`, `zone list --view`, `zone add` completo, `filter blocklist update --all`, `filter rule add`, `cache flush` remoto, `node isolate --reason`.
- [x] TUI: Overview conforme o wireframe, busca `/` + Esc, Enter inspeciona a linha, Tab/Shift+Tab, modo remoto e Incident Center local e remoto (F2 = ACK).
- [x] Telemetria: respostas (IPs) nos query logs ponta a ponta, adaptador TimescaleDB (repositório + sink) com teste de contrato, query logs de AdGuard/Pi-hole, auditoria imutável (gatilho + cadeia de hash).
- [x] Drivers: RPZ em BIND9 e PowerDNS Recursor a partir do bundle, avisos de sync na UI/API, edição de credenciais, modo de bloqueio padrão editável, drivers Unbound e Genérico RFC, testes de contrato no CI.
- [x] API v1: `PUT /zones/{zone}`, clusters, saúde dos nós, overview, concessões de UPDATE, configuração de nós, ACLs.
- [x] Script de instalação de nó (`curl | sh` + token), usado no passo 2 da Tela 4.
- [x] Web (blueprint): sidebar colapsável, indicador de saúde e seletor global de cluster, entradas DNSSEC & Chaves e Tokens de API, gráficos em tempo real (Reverb, 1 s), paleta com registros e incidentes, variação de 24 h, drawer com CPU/RAM/QPS/uptime e arestas animadas, filtro por tipo e `N/M nós`, tabela de registros virtualizada com edição inline e comentário, TSIG na zona secundária, respostas na linha do Query Log.
- [x] Web (mock): assistente de instalação, dashboard completo (períodos, vencimentos, distribuições, segurança), DNS interno, transferências, servidores (detalhe e formulário de 7 passos), registro de acessos, usuários/perfis/permissões, logs do sistema, integrações, APIs de consulta, chaves e webhooks, configurações (11 abas: geral, zonas e SOA, DNSSEC, transporte cifrado, resolução e cache, segurança, transferências, logs e retenção, integrações com SSO SAML, notificações, backup), meu perfil, central de notificações, relato de problema.
- [x] Zonas de catálogo (RFC 9432), modelos de registros, publicação em duas etapas e aprovação, política DNSSEC por zona e rotação manual.
- [x] Benchmarks: cenário 4 pelo caminho real (Control Plane → gateway → NATS) e cenário 2 iterativo com hierarquia raiz → TLD → zona (números da rodada longa fora do Roadmap; ver `deploy/benchmarks/RESULTS.md`).
- [x] Multi-banco: PostgreSQL (padrão), MySQL e SQLite no Control Plane e no gateway (`sqlx`, polling no lugar de `pg_notify`); recursos só-PostgreSQL com aviso.
- [x] SSO SAML, WebAuthn como 2º fator, papéis `zone_manager`/`auditor`, backup local/S3/SFTP, HSM PKCS#11 e KSK offline, cliente EPP para DS, GeoIP local (DB-IP Lite), telemetria anônima opt-in, relato de problema como issue.
- [x] Provider Terraform e coleção Ansible (`integrations/`).
- [x] Checagem do Fable e correções.

## Rodada de hardening (0.12.x)

- [x] 0.12.1: primeira rodada (data plane, Control Plane, deploy) e fuzzing contínuo com `cargo-fuzz` — ver CHANGELOG e `docs/06` (Hardening 0.12.1).
- [x] ZSK aposentada pelo maior TTL e limite do cache por bytes (`cache_max_mb`), entregues na 0.13.0 com a Onda 12.
- [x] 0.13.1: provider Terraform e coleção Ansible validados contra um Control Plane real (em contêiner); `ansible-test sanity` no CI.
- [x] 0.13.2: repositório publicado em `github.com/magicmidia/magic-dns`, com tags e GitHub Releases de todas as versões; download dos binários dos nós aponta para ele.

## Fora de escopo da v1.0

DHCP integrado, GeoDNS por ASN/latência, multi-tenancy SaaS com billing, app móvel nativo (PRD §5). Testes em hardware real, de longa duração (72 h) e em ARM físico não fazem parte do Roadmap.
