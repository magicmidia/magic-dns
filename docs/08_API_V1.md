# API pública v1 do Control Plane (Onda 4)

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
```

## Erros

`401` sem token/inválido · `403` sem habilidade ou permissão · `404` não encontrado ·
`409` transição de estado inválida · `422` `{message, errors: {campo: [..]}}` (mesmas regras RFC da Web UI).
Rate limit: 600 req/min por token (`429`).

## Gestão de tokens

Na Web UI (Perfil → Tokens de API): criar token com nome, habilidades e expiração opcional;
o valor é exibido uma única vez; listar e revogar.
