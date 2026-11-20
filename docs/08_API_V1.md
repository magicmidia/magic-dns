# API pública v1 do Control Plane (Onda 4; telemetria e incidentes na Onda 7)

Base `/api/v1`, JSON. Autenticação `Authorization: Bearer <token>` (Laravel Sanctum, token pessoal).
Cada rota exige **a habilidade do token** e **a permissão RBAC do usuário** dono do token.
Consumida pela `magic-dns-cli`/`magic-dns-tui` em modo remoto, Terraform e CI/CD.

## Habilidades (abilities)

| Habilidade | Permissão RBAC equivalente |
|---|---|
| `zones:read` | `zones.view` |
| `zones:write` | `zones.manage` |
| `records:write` | `records.manage` |
| `nodes:read` | `nodes.view` |
| `nodes:write` | `nodes.manage` |
| `filtering:read` | `filtering.view` |
| `filtering:write` | `filtering.manage` |
| `logs:read` | `telemetry.view` |
| `incidents:read` | `telemetry.view` |
| `incidents:write` | `incidents.manage` |

## Identificadores

- `{zone}` aceita o ULID **ou** o nome da zona (com ou sem ponto final, case-insensitive).
- `{node}` aceita o ULID **ou** o nome do nó.
- Datas em ISO-8601 UTC. Nomes de domínio sempre FQDN minúsculo com ponto final nas respostas.

## Rotas

| Método e rota | Habilidade | Corpo / filtros | Resposta |
|---|---|---|---|
| `GET /zones` | zones:read | `filter[name]`, `page`, `per_page` (≤ 200) | lista paginada de Zone |
| `POST /zones` | zones:write | nativa: `{name, soa_primary_ns, soa_admin_email}` · `{name, type: "forward", forwarders: [...]}` · `{name, type: "stub", masters: [...]}` (1–8 destinos, formatos em docs/09) | 201 Zone |
| `GET /zones/{zone}` | zones:read | — | Zone (com `soa`) |
| `DELETE /zones/{zone}` | zones:write | — | 204 |
| `GET /zones/{zone}/records` | zones:read | `filter[type]`, `filter[name]` | `{data: [Record]}` (sem paginação) |
| `POST /zones/{zone}/records` | records:write | `{type, name, content, ttl?, priority?, disabled?, comment?}` | 201 Record |
| `PUT /zones/{zone}/records/{record}` | records:write | idem | 200 Record |
| `DELETE /zones/{zone}/records/{record}` | records:write | — | 204 |
| `GET /zones/{zone}/revisions` | zones:read | — | `{data: [{serial, diff_summary, created_at}]}` (10 mais recentes) |
| `GET /nodes` | nodes:read | `filter[cluster]`, `filter[status]` | `{data: [Node]}` |
| `GET /nodes/{node}` | nodes:read | — | Node + `zones: [{zone_id, zone, synced_serial, zone_serial, status, lag_ms}]` |
| `POST /nodes/{node}/resync` | nodes:write | — | 202 |
| `POST /nodes/{node}/cache/flush` | nodes:write | `{domain?}` (omitido/`null` limpa todo o cache) | 202 · 422 domínio inválido |
| `POST /nodes/{node}/isolate` · `POST /nodes/{node}/reactivate` | nodes:write | — | 200 Node · 409 transição inválida |
| `GET /sync/status` | nodes:read | `filter[zone]` | `{data: [{zone, zone_serial, nodes: [{node, synced_serial, status}]}]}` |
| `GET /filtering/blocklists` · `GET /filtering/blocklists/{id}` | filtering:read | — | `{data: [Blocklist]}` · Blocklist |
| `POST /filtering/blocklists` | filtering:write | `{name, source_url, format, enabled?, refresh_interval_minutes?}` (URL só http/https; formato `hosts`\|`domains`\|`adblock`\|`rpz`; intervalo 30–10080 min) | 201 Blocklist (habilitada → download enfileirado) |
| `PUT /filtering/blocklists/{id}` | filtering:write | idem | 200 Blocklist (URL/formato novos → novo download sem ETag) |
| `DELETE /filtering/blocklists/{id}` | filtering:write | — | 204 (removida também das políticas) |
| `POST /filtering/blocklists/{id}/refresh` | filtering:write | — | 202 |
| `GET /filtering/policies` · `GET /filtering/policies/{id}` | filtering:read | — | `{data: [Policy]}` em ordem de avaliação · Policy |
| `POST /filtering/policies` · `PUT /filtering/policies/{id}` | filtering:write | Policy sem `id`/`updated_at` (`priority` opcional: nova política vai para o fim) | 201/200 Policy |
| `PUT /filtering/policies/order` | filtering:write | `{ids: [...]}` (todas as políticas, uma vez cada) | 200 `{data: [Policy]}` com prioridades 10, 20, 30… |
| `DELETE /filtering/policies/{id}` | filtering:write | — | 204 (regras da política também) |
| `GET /filtering/rules` | filtering:read | `filter[policy_id]`, `filter[action]`, `filter[pattern]` | `{data: [Rule]}` |
| `POST /filtering/rules` · `PUT /filtering/rules/{id}` | filtering:write | `{action, match_type, pattern, policy_id?, comment?, enabled?}` | 201/200 Rule |
| `DELETE /filtering/rules/{id}` | filtering:write | — | 204 |
| `POST /filtering/test` | filtering:read | `{domain, client, mac?}` | `{action, policy, source: {kind, detail, blocklist?}, block_mode}` (docs/10 §5) |
| `GET /logs` | logs:read | `domain` (exato ou `*.sufixo` = só subdomínios), `client` (IP ou CIDR IPv4/IPv6), `node` (ULID), `qtype`, `rcode`, `source` (`auth`\|`cache`\|`upstream`\|`blocked`\|`rewrite`), `protocol`, `from`/`to` (ISO-8601), `limit` (1–1000, padrão 100), `cursor` | `{data: [QueryLog], meta: {next_cursor}}` — mais recentes primeiro; `next_cursor` null = fim |
| `GET /incidents` | incidents:read | `filter[status]` (`open`\|`acknowledged`\|`resolved`), `filter[severity]`, `filter[category]`, `page`, `per_page` (≤ 200) | lista paginada de Incident (mais recentes primeiro) |
| `GET /incidents/{id}` | incidents:read | — | Incident + `events` e `trace_logs` |
| `POST /incidents/{id}/ack` | incidents:write | — | 200 Incident · 409 se não estiver `open` |
| `POST /incidents/{id}/resolve` | incidents:write | `{note?}` (até 2000) | 200 Incident · 409 se já resolvido |

## Recursos

```json
// Zone
// `forwarders`: destinos de zonas forward/stub (masters do stub também aparecem aqui); [] em zonas nativas.
// Zonas forward/stub não aceitam registros (422 em `type`).
{"id": "01…", "name": "corp.test.", "type": "native", "serial": 2026112001, "records_count": 4,
 "dnssec": false, "forwarders": [], "soa": {"primary_ns": "ns1.corp.test.", "admin_email": "hostmaster@corp.test",
 "refresh": 3600, "retry": 600, "expire": 1209600, "minimum": 300}, "updated_at": "…"}
// Record
{"id": "01…", "name": "www.corp.test.", "type": "A", "content": "192.0.2.10", "ttl": 300,
 "priority": null, "disabled": false, "comment": null}
// Node
// `cache`: último heartbeat (contadores acumulados desde o início do daemon); null se o nó não reporta cache.
// `hit_ratio` = hits / (hits + misses), null sem consultas.
{"id": "01…", "name": "ns1.edge.corp", "status": "online", "cluster": {"id": "01…", "name": "edge"},
 "driver": "magic-dns", "version": "0.4.0", "last_heartbeat_at": "…", "zones_synced": 3, "zones_total": 3,
 "cache": {"recursion_enabled": true, "entries": 1520, "hits": 9800, "misses": 200, "hit_ratio": 0.98}}
// Blocklist — `sha256` do texto normalizado (docs/10 §2), null antes do primeiro download; `last_error` do último download.
{"id": "01…", "name": "OISD Small", "source_url": "https://small.oisd.nl/", "format": "adblock", "enabled": true,
 "rules_count": 54321, "sha256": "…", "refresh_interval_minutes": 720, "last_fetched_at": "…", "last_error": null,
 "catalog_key": "oisd_small", "updated_at": "…"}
// Policy — CIDRs normalizados (bits de host zerados), MACs `aa:bb:cc:dd:ee:ff`; `custom_block_ipv4/6` só em `custom_ip`.
// `schedule`: null (sempre ativa) ou horário local {timezone, days: {mon..sun: [["HH:MM","HH:MM"]]}}; fim "00:00" ou "24:00" = fim do dia.
// `blocked_services`: chaves de Modules/Filtering/config/services.php (youtube, tiktok, facebook…).
{"id": "01…", "name": "Escritório", "priority": 10, "target_cidrs_v4": ["192.168.10.0/24"], "target_cidrs_v6": [],
 "target_macs": [], "block_mode": "zero_ip", "custom_block_ipv4": null, "custom_block_ipv6": null,
 "safe_search_enabled": true, "blocked_services": ["tiktok"], "blocklist_ids": ["01…"],
 "schedule": {"timezone": "America/Sao_Paulo", "days": {"mon": [["08:00", "18:00"]], "tue": [], …}}, "enabled": true, "log_mode": "full", "updated_at": "…"}
// Policy — `log_mode` (Onda 7, docs/11 §2): `full` (padrão) | `truncate` (IPv4 /24, IPv6 /48) | `none` (sem IP nos query logs).
// QueryLog (docs/11 §1) — `logged_at` com microssegundos; `client_ip` null com `log_mode` none; `flags` bit 0 = rótulo de alta entropia.
{"logged_at": "2026-11-20T10:00:00.123456Z", "node_id": "01…", "client_ip": "192.168.10.5", "qname": "example.com.", "qtype": "A",
 "rcode": "NOERROR", "protocol": "udp", "source": "cache", "latency_us": 120, "matched_rule": null, "flags": 0}
// Incident (docs/11 §5) — `severity` info|warn|crit; `category` heartbeat_lost|sync_failed|anomaly_nxdomain|anomaly_tunneling|anomaly_burst|blocklist_failed;
// `occurrences` = passagens do detector que viram a condição; `events`/`trace_logs` só em GET /incidents/{id}, ack e resolve.
{"id": "01…", "severity": "crit", "category": "heartbeat_lost", "title": "Heartbeat perdido: ns1.edge.corp", "details": "…",
 "status": "open", "node": {"id": "01…", "name": "ns1.edge.corp"}, "zone": null, "occurrences": 3, "created_at": "…",
 "last_seen_at": "…", "ack_by": null, "ack_at": null, "resolved_at": null, "trace_logs": "…",
 "events": [{"id": "01…", "type": "opened", "message": "…", "user": null, "created_at": "…"}]}
// Rule — `policy_id` null = regra global. `exact`/`wildcard` normalizados (minúsculas, punycode, sem ponto final);
// `wildcard`: "example.com" (domínio e subdomínios) ou "*.example.com" (só subdomínios); `regex` sem lookaround/retrorreferências.
{"id": "01…", "policy_id": null, "action": "deny", "match_type": "wildcard", "pattern": "*.telemetry.corp", "comment": null, "enabled": true}
```

## Erros

`401` sem token/inválido · `403` sem habilidade ou permissão · `404` não encontrado ·
`409` transição de estado inválida · `422` `{message, errors: {campo: [..]}}` (mesmas regras RFC da Web UI).
Rate limit: 600 req/min por token (`429`).

## Métricas Prometheus (fora de /api/v1)

`GET /metrics` com `Authorization: Bearer <TELEMETRY_METRICS_TOKEN>` (sem token configurado → `404`; token errado → `401`).
Texto 0.0.4: `magicdns_incidents_open{severity}`, `magicdns_nodes{state}`, `magicdns_logged_queries_5m{source,rcode}` (docs/11 §7).

## Gestão de tokens

Na Web UI (Perfil → Tokens de API): criar token com nome, habilidades e expiração opcional;
o valor é exibido uma única vez; listar e revogar.
