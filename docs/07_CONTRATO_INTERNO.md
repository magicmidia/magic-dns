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
| `POST /internal/v1/zones/{zone_id}/update` | UPDATE RFC 2136 repassado pelo nó (docs/16 §2.2) | resultado do UPDATE | 4xx/5xx → o nó responde SERVFAIL |
| `POST /internal/v1/nodes/{node_id}/heartbeat` | `{version, uptime_seconds, zones: [{zone_id, serial}], cache?: {recursion_enabled, entries, hits, misses}}` | `{status, cluster_id}` | 404, 422 |

- Token de registro: uso único, TTL 15 min, guardado como SHA-256; gerado na Web UI.
- Certificados: CA EC P-256 (validade 10 anos), chave privada criptografada no banco. Certificado de nó: CN = `node_id` (ULID), SAN DNS = nome do nó, `extendedKeyUsage = clientAuth`, validade 30 dias. Certificado do gateway: CN = `magic-dns-gateway`, SANs = `hostnames` + `localhost`/`127.0.0.1`, `serverAuth, clientAuth`.
- `ForwardUpdate` (Onda 12): o gateway confere a visibilidade da zona para o cluster do nó e repassa o UPDATE com prazo de **4 s**, sem retry; qualquer erro (prazo, HTTP, corpo inválido) vira SERVFAIL para o cliente.
- Heartbeat: atualiza `nodes.last_heartbeat_at`, `version`, estado `online` e `node_zone_sync` (`synced_serial`, `status`, `lag_ms` aproximado, `synced_at`).
- `cache` (opcional; daemons sem cache recursivo omitem): `recursion_enabled` (bool), `entries`, `hits`, `misses` (inteiros ≥ 0; `hits`/`misses` acumulados desde o início do daemon). Gravado em `nodes.cache_stats` a cada heartbeat; ausente ou `null` limpa o valor. Chaves faltando ou de tipo errado → 422.

## 2. Views contrato adicionais

`gw_v1_nodes (node_id, cluster_id, name, status)` — somente leitura para `magicdns_gateway_ro`.

Onda 12 (docs/16 §2.7), lidas pelo gateway; view ausente = comportamento anterior (sem restrição/padrões):

| View | Colunas lidas | Uso |
|---|---|---|
| `gw_v1_zone_clusters` | `zone_id, cluster_id` | zona sem linha = todos os clusters |
| `gw_v1_zone_update_grants` | `zone_id, key_name, types, name_suffix` | `ZoneSnapshot/ZoneDelta.update` (segredo TSIG via `key_name`) |
| `gw_v1_node_config` | `node_id, revision, config` | `GetNodeConfig`, `CheckState.config_revision` |
| `gw_v1_zone_dnssec_policy` | `zone_id, key_model, denial, nsec3_iterations, signature_validity_days, resign_before_days, dnskey_ttl, publish_cds` | política de assinatura |
| `gw_v1_dnssec_keys` | `+ storage` (`database`, `pkcs11` ou `offline`; em `pkcs11`, `private_key` = CKA_LABEL) | chaves no HSM e KSK offline |
| `gw_v1_dnssec_offline_signatures` | `zone_id, rrsig` (RDATA em base64) | RRSIG do DNSKEY assinado fora (decisão 8-5) |
| `gw_v1_node_command_outbox` | `id, node_id` (nulo = todos), `command, payload` | comandos de nó em MySQL/SQLite (sem `NOTIFY`) |

Escritas do gateway: `INSERT`/`COPY` em `query_logs`, `system_logs` e `zone_transfers` (`id` ULID gerado pelo gateway).

## 3. PostgreSQL LISTEN/NOTIFY (Laravel → gateway)

| Canal | Payload (JSON) | Quando |
|---|---|---|
| `magicdns_zone_changed` | `{"zone_id": "...", "serial": 2026112001}` | após o commit de cada revisão publicada |
| `magicdns_zone_changed` | `{"zone_id": "...", "deleted": true}` | após excluir uma zona |
| `magicdns_node_command` | `{"node_id": "...", "command": "resync"}` | ação "Forçar ressincronização" na UI |
| `magicdns_node_command` | `{"node_id": "...", "command": "cache_flush", "domain": "example.com." \| null}` | ação "Limpar cache" (UI ou API); `domain` em FQDN absoluto minúsculo, `null` limpa tudo |
| `magicdns_filter_changed` | `{"revision": 42}` | novo bundle de filtragem publicado (docs/10) |
| `magicdns_zone_changed` | `+ "removed_clusters": ["<cluster_id>", ...]` | zona deixou de ser entregue a esses clusters (Onda 12) |
| `magicdns_views_changed` | `{}` | views mudaram (docs/14) |
| `magicdns_node_config_changed` | `{"revision": 7}` | configuração de nó publicada (Onda 12) |

**MySQL/SQLite** (decisão 8-7b): sem `LISTEN/NOTIFY`; a cada ~1 s o gateway compara os seriais de `gw_v1_zone_snapshot`,
as ligações de `gw_v1_zone_clusters`, a revisão do bundle, as views e as revisões de `gw_v1_node_config`, e lê
`gw_v1_node_command_outbox` por `id` crescente (comandos anteriores ao start do gateway não são repetidos).

## 4. NATS (gateway → nós)

- TLS obrigatório com a CA interna; todo cliente apresenta certificado (mTLS). O gateway entra com usuário/senha
  (`MAGICDNS_GATEWAY_NATS_USER`/`_PASSWORD`, conta `MAGICDNS`) e publica.
- **Auth callout** (NATS ≥ 2.10, decisão 8-1): o nó conecta só com o certificado; o servidor pergunta ao gateway em
  `$SYS.REQ.USER.AUTH`. O gateway lê o CN (`node_id`) do certificado, confere `gw_v1_nodes` (ausente ou `isolated` →
  recusa) e responde com um JWT de usuário assinado pela chave do emissor (`MAGICDNS_GATEWAY_NATS_ISSUER_SEED`;
  `magic-dns-gateway nats-issuer` gera o par): validade **300 s**, publicação negada e assinatura só de
  `magicdns.zone.delta`, `magicdns.filter.updated`, `magicdns.views.updated`, `magicdns.config.updated`,
  `magicdns.cluster.{cluster_id}.>` e `magicdns.node.{node_id}.>`. A cada 5 s o gateway confere os nós conectados e
  derruba (`$SYS.REQ.SERVER.{id}.KICK`, usuário de sistema `MAGICDNS_GATEWAY_NATS_SYS_USER`/`_PASSWORD`) a conexão
  de quem foi isolado ou removido; sem usuário de sistema, o JWT expira em até 300 s.
- Subjects:
  - `magicdns.zone.delta` — `magicdns.v1.ZoneDelta` das zonas sem cluster (vão a todos os nós) e exclusões de zona.
  - `magicdns.cluster.{cluster_id}.zone.delta` — deltas das zonas ligadas a clusters (uma publicação por cluster);
    os `removed_clusters` recebem `ZoneDelta{deleted: true}`.
  - `magicdns.node.{node_id}.command` — `magicdns.v1.NodeCommand`.
  - `magicdns.filter.updated` — `magicdns.v1.FilterUpdated` (o nó então busca o bundle pela reconciliação).
  - `magicdns.views.updated` — vazio; o nó roda `CheckState`.
  - `magicdns.config.updated` — `magicdns.v1.ConfigUpdated{revision}`; o nó compara e chama `GetNodeConfig`.
- Perda de mensagens é tolerada: o nó reconcilia por `CheckState` a cada `sync.interval_secs` (30 s com NATS conectado, 5 s sem).

## 5. gRPC (nós → gateway)

- TLS no gateway; `RegisterNode` aceita conexão sem certificado de cliente (autenticada pelo token). Demais RPCs exigem certificado de cliente; o `node_id` vem do CN.
- `StreamZoneDeltas(zone_id, from_serial)`: deltas encadeados até o serial atual, se `from_serial` ainda está no histórico e a distância é ≤ 50 revisões; senão `FAILED_PRECONDITION` e o nó pede snapshot.
- Filtragem (docs/10 §4): `CheckStateResponse.filter_revision`, `GetFilterBundle` e `StreamBlocklist` (blocos de 50.000 linhas; o nó confere o SHA-256 do texto normalizado antes de compilar).
- Visibilidade por cluster (Onda 12): `CheckState` e `StreamZoneSnapshot` só listam zonas visíveis ao cluster do nó;
  pedir explicitamente uma zona invisível em `StreamZoneSnapshot`, `StreamZoneDeltas` ou `ForwardUpdate` → `PERMISSION_DENIED`.
- `GetNodeConfig` devolve a configuração do próprio nó (`gw_v1_node_config`); `CheckStateResponse.config_revision` traz a revisão.
- `PushNodeLogs` grava em `system_logs` (origem `node`) e as entradas `xfr` também em `zone_transfers`; os logs
  INFO+ do próprio gateway entram em `system_logs` com origem `gateway`.
- Banco do gateway: `MAGICDNS_GATEWAY_DATABASE_URL` com `postgres://`, `mysql://` ou `sqlite:` (decisão 8-7b).
