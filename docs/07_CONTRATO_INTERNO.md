# Contrato interno Control Plane ↔ gateway ↔ nós (Onda 3)

Complementa ADR-004/ADR-008 e `docs/06_DECISOES_DAS_ONDAS.md`. Fonte única para as partes PHP e Rust.

## 1. HTTP interno (gateway → Laravel)

Base: `MAGICDNS_GATEWAY_CONTROL_PLANE_URL` (ex.: `http://127.0.0.1:8000`). Todas as rotas sob `/internal/v1`, JSON.

**Autenticação HMAC** (segredo compartilhado `MAGICDNS_INTERNAL_SECRET` no Laravel, `MAGICDNS_GATEWAY_INTERNAL_SECRET` no gateway, ≥ 32 bytes):

```
X-MagicDNS-Timestamp: <unix seconds>
X-MagicDNS-Signature: hex(HMAC-SHA256(secret, "<timestamp>\n<METHOD>\n<path>\n<raw body>"))
```

`path` sem host nem query (ex.: `/internal/v1/nodes/register`). Rejeitar (401) se a assinatura não confere ou `|agora − timestamp| > 60 s`. Comparação em tempo constante.

| Método e rota | Corpo | Resposta 200 | Erros |
|---|---|---|---|
| `POST /internal/v1/certificates/gateway` | `{csr_pem, hostnames: [..]}` | `{certificate_pem, ca_pem}` | 422 |
| `POST /internal/v1/nodes/register` | `{token, name, csr_pem, version}` | `{node_id, cluster_id, certificate_pem, ca_pem}` | 401 token inválido/expirado/usado, 422 |
| `POST /internal/v1/nodes/{node_id}/renew` | `{csr_pem}` | `{certificate_pem, ca_pem}` | 404, 409 nó isolado |
| `POST /internal/v1/nodes/{node_id}/heartbeat` | `{version, uptime_seconds, zones: [{zone_id, serial}], cache?: {recursion_enabled, entries, hits, misses}}` | `{status, cluster_id}` | 404, 422 |

- Token de registro: uso único, TTL 15 min, guardado como SHA-256; gerado na Web UI.
- Certificados: CA EC P-256 (validade 10 anos), chave privada criptografada no banco. Certificado de nó: CN = `node_id` (ULID), SAN DNS = nome do nó, `extendedKeyUsage = clientAuth`, validade 30 dias. Certificado do gateway: CN = `magic-dns-gateway`, SANs = `hostnames` + `localhost`/`127.0.0.1`, `serverAuth, clientAuth`.
- Heartbeat: atualiza `nodes.last_heartbeat_at`, `version`, estado `online` e `node_zone_sync` (`synced_serial`, `status`, `lag_ms` aproximado, `synced_at`).
- `cache` (opcional; daemons sem cache recursivo omitem): `recursion_enabled` (bool), `entries`, `hits`, `misses` (inteiros ≥ 0; `hits`/`misses` acumulados desde o início do daemon). Gravado em `nodes.cache_stats` a cada heartbeat; ausente ou `null` limpa o valor. Chaves faltando ou de tipo errado → 422.

## 2. Views contrato adicionais

`gw_v1_nodes (node_id, cluster_id, name, status)` — somente leitura para `magicdns_gateway_ro`.

## 3. PostgreSQL LISTEN/NOTIFY (Laravel → gateway)

| Canal | Payload (JSON) | Quando |
|---|---|---|
| `magicdns_zone_changed` | `{"zone_id": "...", "serial": 2026112001}` | após o commit de cada revisão publicada |
| `magicdns_zone_changed` | `{"zone_id": "...", "deleted": true}` | após excluir uma zona |
| `magicdns_node_command` | `{"node_id": "...", "command": "resync"}` | ação "Forçar ressincronização" na UI |
| `magicdns_node_command` | `{"node_id": "...", "command": "cache_flush", "domain": "example.com." \| null}` | ação "Limpar cache" (UI ou API); `domain` em FQDN absoluto minúsculo, `null` limpa tudo |
| `magicdns_filter_changed` | `{"revision": 42}` | novo bundle de filtragem publicado (docs/10) |

## 4. NATS (gateway → nós)

- TLS obrigatório com a CA interna; nós conectam com o certificado de nó (mTLS). O gateway também usa usuário/senha (`MAGICDNS_GATEWAY_NATS_USER`/`_PASSWORD`) para obter permissão de publicação; nós entram como `no_auth_user` somente-assinatura.
- Subjects:
  - `magicdns.zone.delta` — `magicdns.v1.ZoneDelta` (todas as zonas vão a todos os nós nesta onda).
  - `magicdns.node.{node_id}.command` — `magicdns.v1.NodeCommand`.
  - `magicdns.filter.updated` — `magicdns.v1.FilterUpdated` (o nó então busca o bundle pela reconciliação).
- Perda de mensagens é tolerada: o nó reconcilia por `CheckState` a cada `sync.interval_secs` (30 s com NATS conectado, 5 s sem).

## 5. gRPC (nós → gateway)

- TLS no gateway; `RegisterNode` aceita conexão sem certificado de cliente (autenticada pelo token). Demais RPCs exigem certificado de cliente; o `node_id` vem do CN.
- `StreamZoneDeltas(zone_id, from_serial)`: deltas encadeados até o serial atual, se `from_serial` ainda está no histórico e a distância é ≤ 50 revisões; senão `FAILED_PRECONDITION` e o nó pede snapshot.
- Filtragem (docs/10 §4): `CheckStateResponse.filter_revision`, `GetFilterBundle` e `StreamBlocklist` (blocos de 50.000 linhas; o nó confere o SHA-256 do texto normalizado antes de compilar).
