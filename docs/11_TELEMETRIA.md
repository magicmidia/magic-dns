# Telemetria, Query Logs e Incident Center (Onda 7) — contrato

Base: ADR-007 (pipeline assíncrono, drop-oldest, batches, PostgreSQL particionado, DNSTap, Prometheus) e
decisões da Onda 7 em docs/06 (IP completo por padrão com anonimização opcional por política; retenção
de 7 dias; notificações Webhook, E-mail, Slack, Discord, Telegram e PagerDuty).

## 1. Evento de consulta (nó)

Capturado depois de a resposta ser escrita, fora do caminho crítico: o hot path só copia um registro de
tamanho fixo para uma fila lock-free limitada (`ArrayQueue`, **drop-oldest**: na saturação o mais antigo
é descartado e contado). Uma tarefa dedicada esvazia a fila a cada **1 s ou 1.000 eventos**.

| Campo | Tipo | Observação |
|---|---|---|
| `logged_at` | µs Unix | instante da recepção |
| `client_ip` | IPv4/IPv6 ou nulo | conforme `log_mode` da política (§2) |
| `qname` | texto | minúsculo, FQDN com ponto final |
| `qtype` | texto | `A`, `AAAA`, … (`TYPE65` para desconhecidos) |
| `rcode` | texto | `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `FORMERR`, `NOTIMP`, `RCODE11` … |
| `protocol` | texto | `udp` \| `tcp` (`dot`/`doh`/`doq` na Onda 8) |
| `source` | texto | `auth` (zona local/recusa local), `cache`, `upstream` (recursão/forward/stub, inclusive SERVFAIL), `blocked`, `rewrite` (Safe Search) |
| `latency_us` | inteiro | da recepção ao envio |
| `matched_rule` | texto ou nulo | bloqueio/reescrita: `rule:<padrão>`, `list:<id>`, `rewrite:<alvo>` (até 96 bytes no nó; a coluna aceita 255) |
| `flags` | smallint | bit 0 = rótulo de alta entropia (possível tunneling: rótulo ≥ 24 caracteres com entropia de Shannon ≥ 3,8 bits) |

Consultas descartadas (pacotes inválidos sem resposta) não geram evento.

## 2. Anonimização por política (bundle de filtragem, docs/10)

Cada política ganha `"log_mode": "full" | "truncate" | "none"` (padrão `full`):
- `full`: IP completo; `truncate`: IPv4 /24, IPv6 /48; `none`: `client_ip` nulo.
- Clientes sem política (ou com o motor de filtragem vazio) → `full`.

## 3. Nó → gateway → PostgreSQL

- gRPC `TelemetryService.PushQueryLogs(QueryLogBatch) → {accepted}` (mTLS, mesmo `authorize` do `SyncService`).
  `QueryLogBatch { repeated QueryLog logs; uint64 dropped }` (`dropped` = descartes do nó desde o lote anterior).
- O gateway grava com `COPY query_logs (...) FROM STDIN` e, após cada lote, `pg_notify('magicdns_query_logs',
  '{"node_id": "...", "count": N, "until": "<ISO-8601 do maior logged_at>"}')`. Colunas da Onda 12: `answers`
  (até 8 respostas em texto, 512 bytes cada; `text[]` no PostgreSQL, JSON no MySQL/SQLite) e `ede_code`
  (EDE RFC 8914 ou nulo).
- Sinks (`MAGICDNS_GATEWAY_QUERY_LOG_SINK`): `postgres` (padrão, `COPY`) ou `timescale` (`COPY` na hypertable de
  `MAGICDNS_GATEWAY_TIMESCALE_URL`, criada por `magicdns:timescale:install`; o `pg_notify` continua no banco do
  Control Plane). Com MySQL/SQLite o gateway usa `INSERT` em lotes de 500 (timestamps `YYYY-MM-DD HH:MM:SS.ffffff`
  UTC); `timescale` exige PostgreSQL como banco principal.
- Logs de sistema (Onda 12): `PushNodeLogs` e os logs INFO+ do gateway vão para `system_logs` (`COPY` e
  `pg_notify('magicdns_system_logs', {"count", "max_level"})` no PostgreSQL; `INSERT` nos demais); entradas de
  transferência (`target = xfr`) também viram linha em `zone_transfers`.
- Gateway fora do ar (ou mais de 5 s para aceitar o lote): o nó descarta o lote (contador `telemetry_dropped`);
  telemetria nunca bloqueia DNS.
- O gateway não confia no relógio do nó: `logged_at` a mais de 5 min do horário de recepção é trocado pelo horário
  de recepção (e logado).
- Permissões da role `magicdns_gateway_ro`: `INSERT` em `query_logs`, `system_logs` e `zone_transfers` (únicas escritas, docs/03 §2.2).

### Tabela `query_logs` (Laravel cria)

Colunas do §1 + `node_id char(26) NOT NULL`, `PARTITION BY RANGE (logged_at)`, **partições diárias** (UTC)
nomeadas `query_logs_YYYYMMDD`. Um job diário cria as partições de hoje + 2 dias e remove (`DROP TABLE`)
as mais antigas que a retenção (padrão **7 dias**, configurável). Partição `query_logs_default` evita perda
se um job atrasar. Índices por partição: `(logged_at DESC)`, `(client_ip, logged_at)`, `(qname text_pattern_ops)`,
`(node_id, logged_at)`.

## 4. Live Tail

- Web: um processo `php artisan telemetry:live` faz `LISTEN magicdns_query_logs`, lê as linhas novas
  e transmite via Reverb, no canal privado `telemetry.query-logs`, no máximo 1 sinal/s `{count, until}` (sem linhas
  nem IPs no socket); a página busca as linhas novas com os próprios filtros, olhando 5 s para trás e descartando
  repetidas (lotes de nós diferentes chegam fora de ordem).
- CLI/TUI no nó: `AdminService.StreamQueryLogs` (filtros: rcode, cliente CIDR, só bloqueadas) direto do nó,
  sem Control Plane.

## 5. Incidentes

`incidents` conforme docs/03 §2.1 + `fingerprint` (deduplicação: um incidente aberto/ack por fingerprint),
`last_seen_at`, `occurrences`; `incident_events` (linha do tempo: `opened`, `escalated`, `notified`, `acked`,
`resolved`, `auto_resolved`, `comment`, com usuário e horário).

Detectores (job a cada minuto; limites editáveis em `alert_rules`):
| Categoria | Condição padrão | Severidade | Auto-resolve |
|---|---|---|---|
| `heartbeat_lost` | nó ativo sem heartbeat há > 60 s | crit | heartbeat volta |
| `sync_failed` | zona em `failed` ou lag > 300 s num nó online | warn | sincronizou |
| `anomaly_nxdomain` | cliente com ≥ 100 NXDOMAIN e ≥ 50% NXDOMAIN em 5 min (DGA) | warn | 15 min sem condição |
| `anomaly_tunneling` | cliente com ≥ 20 consultas `flags & 1` em 5 min | warn | idem |
| `anomaly_burst` | cliente com ≥ 3.000 consultas em 1 min | info | idem |
| `blocklist_failed` | blocklist com `last_error` | warn | download ok |

`trace_logs`: snapshot das últimas consultas do nó/cliente envolvido (até 5 min / 200 linhas) no momento da abertura.

## 6. Notificações

`notification_channels` (tipo `webhook|slack|discord|telegram|email|pagerduty`, config criptografada,
severidade mínima, ativo). Envio por job enfileirado (tries/backoff) na abertura, escalonamento e resolução;
cada envio vira evento `notified` (ou `notify_failed`) na linha do tempo.
- Webhook: POST JSON `{event, incident:{id, severity, category, title, status, node, zone, created_at, url}}`
  com cabeçalho `X-MagicDNS-Signature: sha256=<HMAC do corpo>` (segredo do canal).
- Slack/Discord: webhook de entrada com texto; Telegram: Bot API `sendMessage` (token + chat_id);
  E-mail: Mailable; PagerDuty: Events API v2 (`routing_key`, `trigger`/`resolve` com `dedup_key` = id).
- Mesma proteção SSRF das blocklists para URLs de webhook.

## 7. Métricas Prometheus

- Nó: `[metrics] listen` (ex.: `127.0.0.1:9153`) → `GET /metrics` (texto, versão 0.0.4): `magicdns_queries_total{transport}`, `magicdns_responses_total{rcode}`, `magicdns_dropped_total`,
  `magicdns_cache_hits_total`, `magicdns_cache_misses_total`, `magicdns_cache_entries`, `magicdns_filter_blocked_total`,
  `magicdns_filter_rewritten_total`, `magicdns_telemetry_dropped_total`, `magicdns_zones`, `magicdns_uptime_seconds`, `magicdns_build_info{version}`.
- Control Plane: `GET /metrics` com `Authorization: Bearer <TELEMETRY_METRICS_TOKEN>` (sem token configurado → 404):
  incidentes abertos por severidade, nós por estado, consultas registradas nos últimos 5 min por origem/rcode.

## 8. DNSTap (nó)

`[dnstap] socket = "/run/magic-dns/dnstap.sock"` ou `tcp = "host:porta"` (desligado por padrão). Frame Streams
bidirecional (READY/ACCEPT/START), tipo `protobuf:dnstap.Dnstap`, uma mensagem `CLIENT_RESPONSE` por consulta
(`response_message`, que contém a pergunta; a consulta original é reescrita no próprio buffer). O endereço do cliente
segue o `log_mode` da política (`truncate` trunca; `none` omite endereço e porta). Fila própria, limitada e drop-oldest; desconectado → reconexão
com backoff, sem afetar o DNS. Habilitado, copia os pacotes por consulta (custo aceito, opt-in).

## 9. Leitura plugável

O Control Plane lê query logs por um contrato `QueryLogRepository` (consulta paginada por cursor, agregações
de Overview, top-N, tail). Implementação padrão: PostgreSQL. ClickHouse/Timescale = novas implementações
(e um sink correspondente no gateway, trait `QueryLogSink`), sem mudar Web/API.
