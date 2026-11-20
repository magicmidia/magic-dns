# Changelog

Todas as mudanças relevantes deste projeto são documentadas aqui.
Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento [SemVer](https://semver.org/lang/pt-BR/).
Ondas concluídas geram `0.X.0`; correções geram `0.0.X`; `1.0.0` somente com autorização.

## [Não lançado]

## [0.12.1] - 2026-11-20

Rodada de hardening pós-0.12.0 (sem funcionalidade nova).

### Notas de upgrade
- Helm: `networkPolicy.enabled` existe e vem **desligado** na série 0.12.x; antes de ligar, ajuste o seletor do ingress, o namespace do Prometheus e as saídas extras dos nós (docs/15 §5.1).
- Secundárias com NSEC3 acima de 150 iterações continuam assinadas, mas as respostas negativas saem sem prova NSEC3 (aviso no log).
- `DELETE /api/v1/zones/{zone}` pode responder 200 com `meta.warnings` (PTR mantido sem permissão na zona reversa); sem aviso continua 204.
- O RNDC (driver BIND9) recusa respostas com relógio do BIND mais de 300 s fora.

### Adicionado
- Fuzzing contínuo (`fuzz/`, cargo-fuzz) para o parser, o caminho autoritativo, o encoder de RDATA e o mapeamento de snapshots.
- Views na administração local: `zone list` mostra a view, `record list --view`, `diag --client` responde pela view do cliente.
- Helm: NetworkPolicies opcionais, modo `nodes.unprivilegedPorts`, PDBs, checksum/Reloader de segredos; DS de drivers externos na página da zona.

### Alterado
- Imagens fixadas por versão e digest; seccomp `RuntimeDefault`, sem token de service account, root somente leitura no Control Plane; Ingress bloqueia `/internal` e `/metrics`; monitor do NATS só no loopback.
- Reverb do navegador configurado em runtime (meta `reverb-config`, só com endpoint público).

### Corrigido
- Falha de TLS na partida não derruba mais o DNS comum (só desliga DoT/DoH/DoQ); certificado RSA < 2048 recusado no upload e no nó; par chave×certificado inconsistente nunca é aplicado.
- ALIAS: NODATA com SOA e TTL do registro ALIAS respeitado; zonas sem ALIAS sem leituras extras; cache negativo curto para bogus e falhas de alvo.
- RRL atômico e truncamento só com cabeçalho; AXFR de entrada limitado a 512 MiB; `[acl] deny` vale para AXFR/IXFR; NSEC em delegação insegura com bit RRSIG; provas NSEC3 com opt-out.
- Gateway entrega a mesma assinatura a todos os nós por serial e prefere certificado TLS válido.
- Activity log sem entradas vazias de estado; certificado com validade distante; PTR removido com a zona; import/rollback preservam comentário e vínculo PTR; validação de SvcParam (`\`, `mandatory`).
- Control Plane não subia no Kubernetes com `drop: [ALL]` (capability do `frankenphp`).

### Segurança
- Ações de nó a partir de incidentes autorizadas pelo nó (escopo de equipe); RNDC com anti-replay e teto de 1 MiB; contagem de zonas por view respeita o escopo; segredos marcados `#[SensitiveParameter]`.
## [0.12.0] - 2026-11-20

Onda 11 — Performance e deploy.

### Adicionado
- Data path UDP shared-nothing: workers `SO_REUSEPORT` com runtime próprio, `recvmmsg`/`sendmmsg` em lote, pinning de CPU e `io_uring` opcional com fallback automático.
- Reinício sem downtime (listeners `SO_REUSEPORT`, dreno de 2 s, units blue/green e `magic-dnsd-reload`).
- Binários estáticos x86_64/aarch64, imagens distroless, Control Plane em FrankenPHP/Octane, Helm chart completo (MetalLB/BGP Anycast) e `docs/15_DEPLOY.md`.
- Suíte de benchmarks dos 4 cenários (`deploy/benchmarks`) contra BIND9 e PowerDNS, carregador de dados e soak test.

### Alterado
- `magic-dnsd` usa o alocador `mimalloc`; `map_size_mb` padrão 4096.

### Corrigido
- Misses recursivos não ficam mais sem CPU atrás do laço de recepção na saturação.
- Contador de incidentes compartilhado pelo Inertia não some mais sob Octane; gateway encerra limpo com SIGTERM; URLs `https://` atrás de proxy (`TRUSTED_PROXIES`).
- Worker UDP parado encerra o nó para o supervisor reiniciar (nunca fica surdo em UDP); erros persistentes de socket com backoff.
- `magic-dnsd-reload` seguro contra interrupção.

### Segurança
- Helm: `trustedProxies` vazio por padrão (evita `X-Forwarded-For` forjado burlando limites de login); `existingSecret` obrigatório em GitOps documentado.

## [0.11.0] - 2026-11-20

Onda 10 — Zonas avançadas e UX.

### Adicionado
- Contrato `docs/14_ZONAS_AVANCADAS.md`.
- Split-horizon ponta a ponta: views por CIDR com prioridade (Web/API), contrato `gw_v1_views`, seleção da view no nó pelo IP do cliente (sobreposta à `default`), AXFR/NOTIFY por view.
- Histórico com diff estilo Git e rollback em 1 clique (Web, API e `magic-dns-cli zone rollback`).
- Tipos SRV, CAA, PTR, NAPTR, DS, DNSKEY, TLSA, SSHFP, SVCB, HTTPS e ALIAS (flattening no nó); PTR automático em zonas reversas.
- Importação BIND/JSON/YAML com preview do diff e exportação nos três formatos (Web, API e `magic-dns-cli zone import/export`).
- OpenAPI em `/docs/api`, filtros/ordenação nos índices da API, Command Palette (Ctrl+K), atalhos de teclado, página de Auditoria (`GET /api/v1/audit`) e layout mobile das telas críticas.

### Alterado
- API v1 responde 400 para filtro ou ordenação desconhecidos.

### Corrigido
- Drivers PowerDNS/BIND enviam SRV com a prioridade; só zonas da view `default` podem ser vinculadas a nós externos.
- Nó não perde zonas quando a sincronização chega sem views e mantém o split-horizon após reinício sem Control Plane; zonas forward/stub de views não-default não compartilham cache; ALIAS com alvo local responde do próprio nó e tem limite próprio de concorrência.
- Importação BIND não trunca arquivos grandes em silêncio e recusa arquivo de outra zona ou 100% inválido.

### Segurança
- Escrita de views exige permissão global; PTR automático respeita a permissão na zona reversa; rollback/importação exigem permissão de registros.

## [0.10.0] - 2026-11-20

Onda 9 — Drivers externos.

### Adicionado
- Contrato `docs/13_DRIVERS.md` e módulo `Drivers` (contratos, capabilities, `DriverManager`, modos `managed`/`import_only`/`monitor_only`).
- Nós externos com zonas vinculadas, sincronização em fila com retry e incidente `driver_sync`, poll de saúde e importação de zonas com preview.
- Drivers PowerDNS Auth (diferença de RRsets, DNSSEC, importação) e PowerDNS Recursor (zonas forward/stub); testes de contrato contra containers reais.
- Driver BIND9: RFC 2136 com TSIG (modo dinâmico) ou secundário de um nó MagicDNS (hidden master), RNDC nativo, statistics-channel e agente SSH que mantém um include de zonas com validação e rollback.
- Drivers AdGuard Home e Pi-hole v6: registros locais das zonas vinculadas, blocklists, regras, clientes/grupos e Safe Search, preservando o que não é gerido pelo MagicDNS.

### Segurança
- Endpoints de driver sem redirecionamento, sem userinfo e sem link-local/metadados (conexão fixada no IP verificado); erros não ecoam o corpo remoto; credenciais nunca vão para a sessão.
- Vincular zona a nó externo exige permissão de escrita na zona.

### Corrigido
- Importar + vincular não apaga mais no servidor os registros que a importação não trouxe (zonas com avisos não são vinculadas).
- Escritas no mesmo nó externo serializadas; push antigo não sobrescreve o novo; exclusão atrasada não remove zona revinculada.
- Tela 4 "Drivers & Integrações" (catálogo e wizard em 3 passos), ações de driver na página do nó, API v1 de nós externos e `magic-dns-cli node test-driver`.

## [0.9.0] - 2026-11-20

Onda 8 — Segurança, DNSSEC e transportes cifrados.

### Adicionado
- Contrato `docs/12_SEGURANCA.md` (KEK, DNSSEC, validação, TSIG/transferências, DoT/DoH/DoQ, ACME, Client ID, ACL e RRL).
- DNSSEC autoritativo: chaves KSK/ZSK (ECDSAP256SHA256 e ED25519) cifradas no PostgreSQL, rotação automática da ZSK (90 dias), troca manual da KSK, NSEC/NSEC3, re-assinatura periódica e DS na Web/API; assinatura central no gateway e respostas com RRSIG/NSEC(3) no nó (bit DO).
- Validação DNSSEC no resolvedor recursivo (`dnssec_validation`) em toda consulta com CD=0: AD em respostas seguras, SERVFAIL em bogus, CD respeitado; limites de trabalho contra KeyTrap.
- Chaves TSIG, AXFR/IXFR como master (ACL por CIDR + TSIG, NOTIFY para `also_notify`) e zonas slave puxadas por cada nó (refresh/retry/expire, NOTIFY dos masters).
- DoT (853/TCP), DoH (HTTP/2 e HTTP/3 na mesma porta) e DoQ (853/UDP) no `magic-dnsd`, com certificado local ou do Control Plane (ACME DNS-01 com Let's Encrypt ou upload customizado), trocado sem reinício.
- Client ID nas políticas de filtragem (`/dns-query/<id>` no DoH, primeiro rótulo do SNI no DoT/DoQ); query logs e DNSTap registram `dot`/`doh`/`doq`.
- `[acl]` (allow/deny por CIDR) e `[rrl]` (Response Rate Limiting em UDP com slip TC=1) no nó; métricas `magicdns_rrl_dropped_total`/`magicdns_rrl_slipped_total`.
- Web: cards DNSSEC e Transferência na zona, páginas Chaves TSIG e Certificados TLS; permissão `security.manage`.
- Equipes com papéis e escopo por cluster/zona (policies em zonas, nós e clusters; listas e API v1 filtradas pelo escopo); usuários podem ter só acesso por equipe.

### Segurança
- Cabeçalhos de segurança (CSP com nonce, HSTS em HTTPS, nosniff, Referrer-Policy, Permissions-Policy), limite de taxa em ações sensíveis, cookie de sessão seguro em HTTPS e teste que garante autorização em todas as rotas.
- Auditoria de troca de papel, rotação de KSK, emissão de token de registro e renovação de certificado.

### Corrigido
- Prova de negação DNSSEC (NXDOMAIN com NSEC3/NSEC) não repete mais o mesmo registro.
- AXFR com TSIG em zonas com várias mensagens (2ª em diante assinada pela RFC 8945 §5.3.1) e mensagens limitadas por tamanho.
- Desligar DNSSEC remove do nó DNSKEY/RRSIG/NSEC3 (força snapshot); job de re-assinatura não para numa zona com erro.
- QUIC pede Retry sob carga (Initials forjados não esgotam conexões) e HTTP/2 do DoH limita streams por conexão.
## [0.8.0] - 2026-11-20

Onda 7 — Telemetria e Incident Center.

### Adicionado
- Contrato `docs/11_TELEMETRIA.md`; `log_mode` por política (IP completo, truncado /24 e /48, ou não registrado).
- `magic-dnsd`: query logs assíncronos (fila lock-free com descarte do mais antigo, lotes de 1 s / 1.000 eventos), sinal de alta entropia (tunneling), endpoint Prometheus `/metrics`, DNSTap (Frame Streams, Unix/TCP) e live tail local (`magic-dns-cli logs tail`, aba Query Logs da TUI).
- Gateway: `TelemetryService.PushQueryLogs` com `COPY` em `query_logs` e aviso `magicdns_query_logs`; armazenamento plugável.
- Módulo `Telemetry` (Control Plane): `query_logs` particionada por dia com retenção (7 dias), Overview com KPIs, séries e top 10, Query Logs virtualizado com Live Tail via Reverb, Incident Center (ACK, resolução, linha do tempo, trace, ações no nó), detectores (heartbeat, sync, NXDOMAIN/DGA, tunneling, rajadas, blocklists), notificações (Webhook com HMAC, Slack, Discord, Telegram, E-mail, PagerDuty) e `/metrics` com token.
- API v1: `/logs`, `/incidents` (+ ack/resolve); CLI `incident list|ack|resolve`; aba Filtros na TUI.

### Segurança
- Segredos de canais de notificação fora de logs e de `failed_jobs`; DNSTap respeita a anonimização da política; `trace_logs` segue a retenção; guarda SSRF recusa 6to4/Teredo/IPv4-compatível.

### Corrigido
- Live Tail da Web não congela mais com tráfego alto (o evento do Reverb leva só um sinal) e não perde linhas que chegam fora de ordem.
- Limites de alerta iguais a zero (abriam um incidente por cliente) recusados; cursor com deslocamento limitado.
- Gateway corrige horários de nós com relógio adiantado/atrasado; stream local de logs encerra com o cliente.

## [0.7.0] - 2026-11-20

Onda 6 — Filtragem e políticas.

### Adicionado
- Contrato de filtragem `docs/10_FILTRAGEM.md` (semântica, lista normalizada, bundle, views, NATS e simulador).
- Crate `magic-dns-filter`: listas compiladas em hashes ordenados (1M domínios ≈ 8 MB, ~250 ns por consulta), regras allow/deny exatas, curinga e regex (`RegexSet`), políticas por CIDR IPv4/IPv6, MAC e agenda semanal, Safe Search e modos de bloqueio.
- `magic-dnsd`: filtragem antes do cache e das zonas locais, troca atômica do motor (`ArcSwap`), bundle e listas persistidos no LMDB (boot sem Control Plane), download só de listas alteradas com conferência de SHA-256, MAC via tabela ARP (Linux).
- Gateway: `GetFilterBundle`, `StreamBlocklist`, revisão de filtragem no `CheckState` e `magicdns_filter_changed` → NATS `magicdns.filter.updated`.
- Módulo `Filtering` (Control Plane): blocklists (hosts, domains, Adblock, RPZ) com ETag/SHA-256, agendamento e catálogo curado; políticas com prioridade por arrastar; regras globais e por política; serviços bloqueados; Safe Search; agenda com fuso; simulador "Testar domínio"; API v1 `/filtering/*`.
- CLI `filter test` (local ou `--remote`) e `filter stats`; contadores de bloqueio/Safe Search no `status` e na TUI; `diag trace` com a etapa de filtro real.

### Segurança
- Download de blocklists só para endereços públicos, com IP fixado (sem DNS rebinding), redirecionamentos reverificados, limite de tamanho sobre os bytes descompactados e erros de rede sem detalhes internos.

### Corrigido
- Política não salvava com listas vazias (MACs, serviços) pelo formulário.
- Regex aceitas pela Web mas ignoradas pelos nós (sintaxe só do PCRE) agora são recusadas na validação.
- Empate de prioridade entre políticas resolvido igual no simulador e nos nós.
- Nó não regrava as listas a cada revisão; compilação fora das threads assíncronas.
- `diag trace` mostra a resposta real das reescritas de Safe Search.
## [0.6.0] - 2026-11-20

Onda 5 — Recursão, forwarder e cache.

> Atualize os nós com o Control Plane acessível: o formato do LMDB mudou e o nó ressincroniza todas as zonas no primeiro start.

### Adicionado
- Crate `magic-dns-resolver`: resolvedor iterativo próprio sobre `hickory-proto` (QNAME minimization, referências com glue, CNAME, NXDOMAIN RFC 8020), encaminhamento UDP/TCP/DoT/DoH, cache L1 W-TinyLFU (`moka`) com negative caching, serve-stale e prefetch, e DNS64.
- `magic-dnsd`: seção `[recursion]` (ACL de clientes, forwarders globais, tamanho do cache, serve-stale, DNS64, limite de resoluções simultâneas); cache hit respondido no próprio buffer, miss resolvido fora do hot path.
- Zonas `forward` e `stub` (`docs/09_ZONAS_FORWARD_STUB.md`) na Web e na API v1, replicadas aos nós com tipo e destinos.
- Estatísticas de cache (entradas, hits, misses) no `status`, `cache stats` da CLI, TUI e na Web (via heartbeat); limpeza de cache por domínio ou total pela CLI/TUI e pela Web/API (comando NATS `cache_flush`).
- `diag trace` mostra as etapas reais: autoritativo → cache → recursão.

### Alterado
- Formato do LMDB versão 3 (tipo de zona e destinos): o nó recria a base local e ressincroniza no upgrade.
- Dependências Rust centralizadas em `[workspace.dependencies]`.
- Consultas com RD=0 e ANY/AXFR/IXFR não disparam recursão (REFUSED fora das zonas locais).

### Segurança
- Recursão só para clientes em `[recursion] allow` (padrão: apenas loopback); fora dela o nó continua só-autoritativo.
- Cada resolução tem prazo total de 6 s e há limite de resoluções e prefetches simultâneos (sem fan-out ilimitado).

### Corrigido
- Zonas stub: porta dos masters preservada, referências abaixo do apex seguidas e nunca recorre à Internet quando não há master utilizável.
- Edição de SOA bloqueada em zonas forward/stub; esquema dos destinos normalizado (`TLS://` → `tls://`).
- Cache: expiração reiniciada após prefetch, TTL negativo limitado a 3 h e limpeza do cache quando uma zona muda no nó.
## [0.5.0] - 2026-11-20

Onda 4 — API pública, CLI, TUI e supervisão.

### Adicionado
- API pública `/api/v1` (`docs/08_API_V1.md`) com tokens Sanctum (habilidades + RBAC) e gestão de tokens no Perfil.
- `AdminService` local no `magic-dnsd` (Unix socket 0660 ou loopback TCP) com status, contadores, zonas/registros locais, sync forçado, diagnóstico e stream de estatísticas.
- `magic-dns-cli`: modos local e remoto, saídas table/json/yaml/plain, exit codes 0–4 e completions.
- `magic-dns-tui`: visão geral com QPS em tempo real, zonas e registros, replicação.
- Supervisão: unit systemd com hardening, `sysusers.d`, `tmpfiles.d` e configuração de produção.

### Alterado
- `magic-dnsd --register` apenas registra o nó e sai.
- Encerramento limpo em SIGTERM; falha do socket de administração não derruba o DNS.

### Corrigido
- Tokens de API falhavam ao serem criados (chave ULID sem gerador no modelo do Sanctum).
- Lint `assert_is_empty` do Rust 1.100 (CI com toolchain estável mais nova).

## [0.4.0] - 2026-11-20

Onda 3 — Replicação nativa e topologia.

### Adicionado
- ADR-010 e contrato interno (`docs/07_CONTRATO_INTERNO.md`).
- Módulo Nodes: clusters, nós com estados, `node_zone_sync`, tokens de registro, CA interna e API interna `/internal/v1` autenticada por HMAC.
- Tela de Topologia & Replicação (grafo ECharts, filtro por cluster, drawer com zonas e ações: ressincronizar, isolar/reativar, manutenção, remover).
- Gateway com TLS e mTLS, registro/heartbeat/renovação de nós, `StreamZoneDeltas` e publicação de deltas e comandos no NATS a partir de `LISTEN/NOTIFY`.
- `magic-dnsd`: registro por token (`--register`), mTLS, heartbeat, renovação de certificado, assinatura NATS e aplicação incremental de deltas no LMDB.
- NATS de desenvolvimento com mTLS obrigatório; subcomando `magic-dns-gateway issue-cert`.

### Segurança
- Gateway só atende RPCs de dados de nós cadastrados e não isolados.
- Rate limit na API interna (registro: 10/min).
- Identidade do nó gravada de forma atômica; certificados de servidor de 365 dias e de nó de 30 dias com renovação automática.

## [0.3.0] - 2026-11-20

Onda 2 — `magic-dnsd` mínimo e fatia vertical (Control Plane → gateway → daemon).

### Adicionado
- ADR-009: tratamento híbrido do wire-format (parser e writer próprios no hot path, `hickory-proto` fora dele).
- `magic-dns-core`: parser de consultas zero-copy (EDNS0), `ResponseWriter` in-place com compressão por ponteiro e truncamento, codificação texto→wire, armazenamento LMDB (heed + rkyv) com chaves por zona e resolução autoritativa (NOERROR, NODATA, NXDOMAIN com SOA, CNAME, referral com glue, ANY via HINFO RFC 8482, BADVERS).
- `magic-dns-gateway`: `CheckState` e `StreamZoneSnapshot` com Zstd, lendo as views contrato `gw_v1_*` do PostgreSQL.
- `magic-dnsd`: listeners UDP/TCP dual-stack, configuração TOML e sincronização por polling, com resposta a partir do LMDB local mesmo com o Control Plane fora do ar.
- Views contrato `gw_v1_zone_snapshot`/`gw_v1_zone_revisions` e role `magicdns_gateway_ro` com testes de contrato.
- Testes diferenciais contra o hickory, casos de borda e fuzz determinístico do parser.
- `docs/06_DECISOES_DAS_ONDAS.md` com as decisões aprovadas para as ondas 2 a 11.

### Segurança
- TCP com limite de 512 conexões, timeouts de leitura/escrita e accept resiliente.
- Trava: o nó recusa apagar 100% das zonas locais por um `CheckState`.
- Sincronização zona a zona: uma zona inválida não bloqueia as demais.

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
