# API pública v1 do Control Plane (Onda 4; telemetria e incidentes na Onda 7; segurança na Onda 8; nós externos na Onda 9; OpenAPI, filtros/ordenação e auditoria na Onda 10)

Base `/api/v1`, JSON. Autenticação `Authorization: Bearer <token>` (Laravel Sanctum, token pessoal).
Cada rota exige **a habilidade do token** e **a permissão RBAC do usuário** dono do token.
Consumida pela `magic-dns-cli`/`magic-dns-tui` em modo remoto, Terraform e CI/CD.

### OpenAPI (Onda 10)

Especificação gerada pelo `dedoc/scramble` a partir das rotas `/api/v1` (rotas `internal/*` e da Web UI ficam de fora):
UI em `/docs/api` e JSON (OpenAPI 3.1) em `/docs/api.json`. Exige **sessão da Web UI** (qualquer usuário autenticado,
sem permissão extra). O documento declara o esquema HTTP Bearer e a descrição de cada operação cita as habilidades
de token exigidas. `php artisan scramble:export` grava o JSON para uso offline.

### Filtros e ordenação (Onda 10)

Listas com `spatie/laravel-query-builder`: `filter[campo]=valor` (vários valores separados por vírgula nos filtros
exatos; booleanos `true`/`false`) e `sort=campo` (`-campo` = decrescente; vários separados por vírgula).
Filtro ou ordenação fora da lista permitida → `400`. Os filtros e ordenações de cada rota estão na tabela abaixo.

### Equipes e escopo (Onda 8)

O papel global do usuário vale para tudo. Membros de equipe recebem as permissões do papel da equipe
(`zones.view`, `zones.manage`, `records.manage`, `nodes.view`, `nodes.manage`) **só** dentro do escopo da equipe:
zonas listadas diretamente, zonas restritas a clusters (docs/16 C2) cujos clusters estão **todos** no escopo e nós desses
clusters. Zona sem restrição ("todos os clusters") só entra pelo escopo de zona ou pela permissão global.
As demais permissões (filtragem, telemetria, incidentes, segurança) continuam só globais. O token nunca excede o usuário.

- `GET /zones`, `GET /nodes` e `GET /sync/status` retornam **apenas** o que está no escopo do usuário.
- Rotas sobre `{zone}`/`{node}` fora do escopo respondem `403`. `POST /zones` exige `zones.manage` **global**
  (zona nova ainda não pertence a nenhum escopo).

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
| `security:read` | `security.manage` (só Admin) |
| `security:write` | `security.manage` (só Admin) |
| `audit:read` | `audit.view` (Admin e Auditor; Onda 12) |
| `tokens:manage` | — (só os próprios tokens; Onda 12, C28) |

## Identificadores

- `{zone}` aceita o ULID **ou** o nome da zona (com ou sem ponto final, case-insensitive).
- `{node}` aceita o ULID **ou** o nome do nó.
- Datas em ISO-8601 UTC. Nomes de domínio sempre FQDN minúsculo com ponto final nas respostas.

## Rotas

| Método e rota | Habilidade | Corpo / filtros | Resposta |
|---|---|---|---|
| `GET /zones` | zones:read | `filter[name]` (parcial), `filter[type]` (`native` = todas as nativas, `master` = nativas com transferência ligada, `slave`, `forward`, `stub`; vírgula = qualquer um; a zona de catálogo nunca aparece), `filter[dnssec]` (`true`\|`false`), `filter[view]` (nome ou ULID; vírgula = qualquer um), `sort` (`name`, `serial`, `type`, `updated_at`; `-` = desc; padrão `name`), `page`, `per_page` (≤ 200) | lista paginada de Zone |
| `POST /zones` | zones:write | nativa: `{name, soa_primary_ns, soa_admin_email}` · `{name, type: "forward", forwarders: [...]}` · `{name, type: "stub", masters: [...]}` · `{name, type: "slave", masters: [...], tsig_key_id?}` (1–8 destinos, formatos em docs/09; stub/slave só `IP[:porta]`); todos aceitam `view?` (nome ou ULID; padrão `default`, fixa após a criação, docs/14 §1). docs/16 C1/C16: `type: "master"` = nativa com transferência (exige `transfer_allow` com ≥ 1 CIDR; grava `native`); nativa aceita `transfer_allow?`, `dnssec?: bool` (gera KSK+ZSK antes da primeira revisão), `tsig_key?` (ULID ou nome; em slave é a chave para os masters, em nativa a exigida no AXFR); `cluster_ids?: [ULID]` (`[]`/omitido = todos os clusters), `in_catalog?: bool` (padrão true); masters de slave aceitam também `tls://IP[:porta]@nome` (XoT) e destinos de forward aceitam `quic://IP[:porta]@nome` e `h3://host/caminho`. docs/16 C26/C34: nativa aceita `template?` (ULID ou nome de um modelo de registros; os registros entram na primeira revisão), `publish_mode?: "auto"\|"manual"` (padrão vem de Configurações › Zonas), `critical?: bool` (força publicação manual; com `require_approval` ligado, exige aprovação de outro usuário), `visibility?: "external"\|"internal"`; `dnssec` omitido/null segue `sign_new_zones` | 201 Zone (uma única revisão) · 422 `view` desconhecida, `transfer_allow` ausente em `master`, cluster desconhecido |
| `POST /zones/import` | zones:write + records:write (e `zones.manage` global) | `{format: "bind"\|"json"\|"yaml", content, dry_run?: bool (padrão true), name? (padrão: `$ORIGIN`/dono do SOA/`name` do arquivo), view?}` (docs/14 §4) | `{data: {zone_id, name, dry_run, added, removed, changed, warnings, serial}}` (200 no dry run com `zone_id`/`serial` null; 201 ao aplicar) |
| `GET /zones/{zone}` | zones:read | — | Zone (com `soa`) |
| `PUT /zones/{zone}` | zones:write | parcial (docs/16 C16): `soa_refresh?`, `soa_retry?`, `soa_expire?`, `soa_minimum?`, `soa_primary_ns?`, `soa_admin_email?` (só zonas com SOA próprio), `forwarders?` (forward) / `masters?` (stub/slave), `cluster_ids?: [ULID]` (`[]` = todos os clusters; reduzir remove a zona dos nós de fora — o evento leva `removed_clusters`), `in_catalog?`, `publish_mode?`, `critical?`, `visibility?` (docs/16 C34; voltar para `auto` com rascunho pendente → 422 "publique ou descarte antes"; mudar só esses três não gera revisão). O modelo só vale na criação | 200 Zone (uma única revisão para todas as mudanças) · 422 campo incompatível com o tipo, cluster desconhecido, nó externo vinculado fora dos clusters escolhidos · 403 zona de catálogo |
| `GET /zones/{zone}/update-grants` | zones:read | — | `{data: [{id, tsig_key_id, tsig_key, types, default_types, name_suffix}], meta: {dynamic_update_enabled}}` |
| `PUT /zones/{zone}/update-grants` | zones:write | `{grants: [{tsig_key (ULID ou nome), types?: [tipo] (padrão A, AAAA, CNAME, PTR, TXT, SRV), name_suffix?: nome relativo ou FQDN dentro da zona (vazio = zona toda)}]}` = conjunto completo (≤ 32; só zonas nativas). Concessões para UPDATE dinâmico RFC 2136 (docs/12 §11); mudar publica revisão | 200 igual ao GET · 422 zona não nativa, chave/tipo/sufixo inválido |
| `DELETE /zones/{zone}` | zones:write | — | 204 (remove também os PTRs que os A/AAAA dela criaram) · 200 `{meta: {warnings}}` quando algum PTR ficou (sem permissão na zona reversa; desvinculado) |
| `GET /zones/{zone}/records` | zones:read | `filter[type]`, `filter[name]` (parcial), `filter[content]` (parcial), `filter[disabled]`, `sort` (`name`, `type`, `ttl`, `content`, `created_at`; padrão `name,type`) | `{data: [Record]}` (sem paginação) |
| `POST /zones/{zone}/records` | records:write | `{type, name, content, ttl?, priority?, disabled?, comment?, ptr?}` — tipos e formatos de `content` em docs/14 §3 (`priority` só MX/SRV); `ptr: true` em A/AAAA cria/atualiza o PTR na zona reversa da mesma view, `false` remove o PTR vinculado; o PTR só muda se o usuário tem `records.manage` na zona reversa | 201 Record (+ `meta.warnings` quando não há zona reversa, falta permissão nela ou já há outro PTR para o IP) |
| `PUT /zones/{zone}/records/{record}` | records:write | idem | 200 Record |
| `DELETE /zones/{zone}/records/{record}` | records:write | — | 204 · 200 `{meta: {warnings}}` quando o PTR vinculado não pôde ser removido (sem permissão na zona reversa; ele fica, desvinculado) |
| `GET /zones/{zone}/revisions` | zones:read | — | `{data: [{serial, diff_summary, created_at}]}` (10 mais recentes) |
| `GET /zones/{zone}/revisions/{serial}/diff` | zones:read | `against?` (serial; padrão = revisão mais recente) | `{data: {serial, against, added, removed, changed, soa, settings}}` = o que muda de `against` para `{serial}` (docs/14 §2) · 404 serial desconhecido |
| `POST /zones/{zone}/rollback` | zones:write + records:write | `{serial}` | `{data: {serial: <novo serial>, restored_from: N}}` — nova revisão com registros, SOA, destinos e ACL/notify de transferência de N (DNSSEC e TSIG não revertem) · 422 serial desconhecido ou registro do snapshot inválido hoje |
| `POST /zones/{zone}/import` | zones:write + records:write | `{format: "bind"\|"json"\|"yaml", content (≤ 5 MB, ≤ 50 000 registros, campos ≤ 4 096 caracteres), dry_run?: bool (padrão true)}` — substitui os registros habilitados (docs/14 §4) | `{data: {dry_run, added, removed, changed, warnings, serial}}` (`serial` null no dry run) · 422 arquivo BIND de outra zona (`$ORIGIN`/dono do SOA fora dela) ou nenhum registro válido (no dry run vira aviso) |
| `GET /zones/{zone}/export` | zones:read | `format?` (`bind` padrão \| `json` \| `yaml`) | `{data: {format, content}}` |
| `GET /views` · `GET /views/{view}` | zones:read | `filter[name]`, `sort` (`priority`, `name`, `created_at`; padrão `priority,name`) | `{data: [View]}` · View (`{view}` = ULID ou nome) |
| `POST /views` · `PUT /views/{view}` | zones:write (e `zones.manage` **global**; escopo de time não basta) | `{name ([a-z0-9][a-z0-9_-]{0,79}), match_cidrs: [CIDR] (≥ 1; IPv4/IPv6, normalizados), priority?: 0–65535 (padrão 100), inherit_default?: bool (padrão true)}`; `default` não muda de nome nem tem CIDRs | 201/200 View · 422 |
| `DELETE /views/{view}` | zones:write (e `zones.manage` global) | — | 204 · 422 view `default` ou com zonas |
| `POST /zones/{zone}/dnssec` | zones:write | `{enabled, algorithm?: 13\|15, denial?: "nsec3"\|"nsec"}` (só zonas nativas; trocar o algoritmo exige desabilitar antes) | 200 Zone · 422 |
| `PUT /zones/{zone}/transfer` | zones:write | nativa: `{transfer_allow?: [CIDR], also_notify?: ["IP[:porta]"], tsig_key_id?}` · slave: `{tsig_key_id?}` (docs/12 §4) | 200 Zone · 422 |
| `GET /zones/{zone}/dnssec` | zones:read | — (docs/16 C35, docs/12 §13) | `{data: {enabled, policy: {algorithm, key_model, denial, nsec3_iterations, signature_validity_days, resign_before_days, dnskey_ttl, publish_cds, key_storage}, ds, ds_sha384, ds_submitted_at, keys: [{id, zone_id, role, algorithm, key_tag, state, storage, label (CKA_LABEL só em pkcs11), published_at, activated_at, inactive_at}]}}` |
| `PUT /zones/{zone}/dnssec/policy` | zones:write | parcial: `algorithm` (8, 13, 15), `key_model: ksk_zsk\|csk`, `denial: nsec\|nsec3\|nsec3_optout`, `nsec3_iterations` (0–500), `signature_validity_days` (1–365), `resign_before_days` (< validade), `dnskey_ttl`, `publish_cds`, `key_storage: database\|pkcs11\|offline` | 200 igual ao GET (publica revisão) · 422 |
| `POST /zones/{zone}/dnssec/rotate` | zones:write | `{role: "ksk"\|"zsk"}` — gera a nova chave e mantém a antiga publicada até o TTL máximo da zona (rollover pré-publicado) | 201 igual ao GET |
| `POST /zones/{zone}/dnssec/keys` | zones:write | `{role, storage: "pkcs11"\|"offline", dnskey (RDATA da DNSKEY), label?}` (`label` = CKA_LABEL no HSM; o PIN fica no gateway) | 201 chave · 422 algoritmo diferente da política, RSA < 2048 |
| `POST /zones/{zone}/dnssec/offline-signatures` | zones:write | `{rrsig}` (RDATA de um RRSIG feito fora, em texto) | 201 igual ao GET · 422 |
| `POST /zones/{zone}/dnssec/submit-ds` | zones:write | — (envia o DS ao registro EPP cujo sufixo cobre a zona) | `{data: {ds}}` · 422 sem registro EPP / falha do registro |
| `GET /zones/{zone}/pending` | zones:read | — (docs/16 C34, docs/14 §7) | `{data: {publish_mode, critical, manual, pending: {added, removed, changed}\|null, change_request: {id, status, requested_by, comment, diff, decided_by, decided_at, created_at}\|null}}` |
| `POST /zones/{zone}/publish` | records:write | `{comment?}` | 200 `{data: {serial}}` · 202 `{data: {change_request}}` em zona crítica com `require_approval` (aguarda aprovação) · 422 nada pendente |
| `POST /zones/{zone}/discard` | records:write | — (volta os registros para a última revisão) | 200 igual ao `pending` |
| `POST /zones/{zone}/change-requests/{id}/approve` · `…/reject` | zones:write | reject: `{comment?}`; quem pediu não pode aprovar | approve: `{data: {serial}}` · reject: pedido · 403 autor aprovando o próprio pedido · 422 pedido não pendente ou zona publicada depois dele |
| `GET /tsig-keys` | security:read | — | `{data: [TsigKey]}` (sem segredo) |
| `POST /tsig-keys` | security:write | `{name (FQDN), algorithm?: "hmac-sha256"\|"hmac-sha512", secret?: base64 ≥ 16 bytes}` (sem `secret` = 32 bytes gerados) | 201 `{data: TsigKey + secret}` — **único momento em que o segredo aparece** |
| `DELETE /tsig-keys/{id}` | security:write | — | 204 · 422 se alguma zona usa a chave (transferência ou concessão de UPDATE) |
| `GET /record-templates` · `GET /record-templates/{id}` | zones:read | — (docs/16 C26) | `{data: [RecordTemplate]}` · `{data: RecordTemplate}` |
| `POST /record-templates` · `PUT /record-templates/{id}` | zones:write (e `settings.manage`) | `{name (único), description?, records: [{name (relativo, "@" = apex, ou absoluto), type, content, ttl?, priority?}] (≤ 100)}` | 201/200 `{data: RecordTemplate}` · 422 |
| `DELETE /record-templates/{id}` | zones:write (e `settings.manage`) | — | 204 (zonas criadas com ele não mudam) |
| `GET /replications` | zones:read | `kind` (`axfr`\|`ixfr`\|`notify`\|`sync`\|`nats`), `status` (`ok`\|`running`\|`refused`\|`failed`\|`noop`), `zone` (parcial) — docs/16 C31 | `{data: [{id, zone_id, zone_name, kind, node_id, node, peer, from_serial, to_serial, duration_ms, status, message, created_at}]}` (200 mais recentes das zonas visíveis) |
| `GET /clusters` · `GET /clusters/{cluster}` | nodes:read | — | `{data: [Cluster]}` (só clusters visíveis) · Cluster |
| `POST /clusters` · `PUT /clusters/{cluster}` | nodes:write (e `nodes.manage` **global**) | `{name, description?, default_ttl?, anycast_ipv4?, anycast_ipv6?}` | 201/200 Cluster · 422 |
| `DELETE /clusters/{cluster}` | nodes:write (e `nodes.manage` global) | — | 204 (nós do cluster ficam sem cluster) · 422 `cluster` com zonas restritas a ele (lista as zonas) |
| `GET /nodes` | nodes:read | `filter[cluster]` (ULID ou nome), `filter[status]`, `filter[name]` (parcial), `filter[driver]`; `sort`: `name` (padrão), `status`, `last_heartbeat_at`, `created_at` | `{data: [Node]}` |
| `GET /nodes/{node}` | nodes:read | — | Node + `zones: [{zone_id, zone, synced_serial, zone_serial, status, lag_ms, warnings, ds}]` (`warnings`/`ds` como em `GET /nodes/{node}/zones`) |
| `POST /nodes/{node}/resync` | nodes:write | — | 202 |
| `POST /nodes/{node}/cache/flush` | nodes:write | `{domain?}` (omitido/`null` limpa todo o cache) | 202 · 422 domínio inválido |
| `POST /nodes/{node}/isolate` · `POST /nodes/{node}/reactivate` | nodes:write | isolate: `{reason?}` (até 255; vai para a auditoria e para a linha do tempo dos incidentes abertos do nó) | 200 Node (`isolation: {reason, isolated_at, isolated_by}` ou null) · 409 transição inválida |
| `GET /sync/status` | nodes:read | `filter[zone]` | `{data: [{zone, zone_serial, nodes: [{node, synced_serial, status, lag_ms}]}]}` |
| `POST /nodes` | nodes:write | nó externo (docs/13): `{name, cluster_id?, driver_type, sync_mode: managed\|import_only\|monitor_only, endpoint, credentials: {…}}` — campos de `credentials` declarados pelo driver; `magic-dns` e drivers ainda indisponíveis → 422 (nativo entra por token de registro) | 201 Node · 422 |
| `POST /nodes/{node}/test` | nodes:write | — | `{data: {ok, version, message, latency_ms, capabilities}}` (falha de conexão = `ok: false`, não erro HTTP) |
| `GET /nodes/{node}/zones` | nodes:read | — | `{data: [{zone_id, zone, type, zone_serial, synced_serial, status, last_error, synced_at, ds, warnings}]}` (`ds`: DS publicados pelo servidor externo; `warnings`: o que o engine não aplicou — registros sem mapeamento, DNSSEC não ativado) |
| `PUT /nodes/{node}/zones` | nodes:write | `{zones: [ULID ou FQDN]}` = conjunto completo de zonas vinculadas (só nós externos `managed`; zonas no escopo `zones.view` do usuário). Vincular **ou** desvincular exige `zones.manage` na zona (global ou por escopo de time); vínculos com zonas fora do escopo `zones.view` do usuário são mantidos | 200 igual ao GET · 422 zona desconhecida/incompatível com o driver/sem `zones.manage` |
| `POST /nodes/{node}/import` | nodes:write + zones:write (e `zones.manage` global) | `{zones?: [FQDN] (padrão: todas), link?: bool (só `managed`), dry_run?: bool}` | `dry_run`: `{data: [{name, type, serial, records, warnings, exists}]}`; senão `{data: {created: [{name, imported, warnings, linked, not_linked_reason}], skipped: [{name, reason}]}}`. Com `link: true`, zona importada com avisos (do engine ou da importação nativa) é criada mas **não vinculada** (`linked: false`, `not_linked_reason` diz quantos registros do servidor o push excluiria); só zonas sem avisos são vinculadas e enviadas · 502 servidor inacessível |
| `PUT /nodes/{node}` | nodes:write | nó externo (docs/16 C13): `{name?, cluster_id?, sync_mode?, endpoint?, credentials?: {…}, force?: bool}` — segredo em branco mantém o valor salvo; `testConnection` antes de salvar | 200 Node (credenciais nunca retornam) · 422 `endpoint` se o teste falhar e `force` não for `true` · 422 nó `magic-dns` |
| `GET /health/nodes` | nodes:read | `filter[cluster]` | `{data: [{id, name, cluster, status, last_heartbeat_at, max_lag_ms, zones_pending, alerts, config_state}]}` (docs/16 C16) |
| `GET /nodes/{node}/config` | nodes:read | — | `{data: {node_id, applicable, revision, applied_revision, state: not_applicable\|local\|applied\|pending, sections: {<seção>: {source: node\|cluster\|global\|toml, config}}}}` (docs/16 C6) |
| `GET /settings/node-config/{section}` | nodes:read | `scope=global\|cluster:{id}\|node:{id}` (padrão `global`); seções `acl`, `rrl`, `recursion`, `listen`, `hardening`, `edns`, `logging`, `transfer` | `{data: {section, scope, config (null = herdado), updated_at}}` |
| `PUT /settings/node-config/{section}` · `DELETE …` | nodes:write | `scope` como acima + `{config}` (todos os campos da seção, faixas do proto; listas de CIDR aceitam `acl:<nome>`). Escrita global exige `settings.manage`; cluster/nó exigem `nodes.manage` nele | `{message, changed_nodes}` — nova revisão só para nós cuja configuração resolvida mudou · 422 valor inválido/ACL inexistente/nó externo |
| `GET /acls` · `POST /acls` · `PUT /acls/{id}` · `DELETE /acls/{id}` | nodes:read / nodes:write + `settings.manage` | `{name (a-z0-9_-), cidrs: [CIDR], description?}` (nome imutável) | lista com `used_by` · 201/200 ACL · 422 ACL em uso (mensagem lista onde) |
| `GET /filtering/blocklists` · `GET /filtering/blocklists/{id}` | filtering:read | lista: `filter[name]` (parcial), `filter[format]`, `filter[enabled]`; `sort`: `name` (padrão), `rules_count`, `last_fetched_at`, `updated_at` | `{data: [Blocklist]}` · Blocklist |
| `POST /filtering/blocklists` | filtering:write | `{name, source_url, format, enabled?, refresh_interval_minutes?}` (URL só http/https; formato `hosts`\|`domains`\|`adblock`\|`rpz`; intervalo 30–10080 min). docs/16 C37: `source?: "url"\|"axfr"` (padrão `url`); com `axfr`: `{axfr_server ("host", "host:porta" ou "[IPv6]:porta"), axfr_zone, axfr_tsig_key_id?}` — a zona RPZ é transferida por AXFR (formato vira `rpz`, `source_url` null); `action?: nxdomain\|nodata\|redirect\|log_only` (null = ação da política) | 201 Blocklist (habilitada → download enfileirado) |
| `PUT /filtering/blocklists/{id}` | filtering:write | idem | 200 Blocklist (URL/formato novos → novo download sem ETag) |
| `DELETE /filtering/blocklists/{id}` | filtering:write | — | 204 (removida também das políticas) |
| `POST /filtering/blocklists/{id}/refresh` | filtering:write | — | 202 |
| `GET /filtering/policies` · `GET /filtering/policies/{id}` | filtering:read | lista: `filter[name]` (parcial), `filter[enabled]`; `sort`: `priority` (padrão, depois `name`), `name`, `updated_at` | `{data: [Policy]}` em ordem de avaliação · Policy |
| `POST /filtering/policies` · `PUT /filtering/policies/{id}` | filtering:write | Policy sem `id`/`updated_at` (`priority` opcional: nova política vai para o fim) | 201/200 Policy |
| `PUT /filtering/policies/order` | filtering:write | `{ids: [...]}` (todas as políticas, uma vez cada) | 200 `{data: [Policy]}` com prioridades 10, 20, 30… |
| `DELETE /filtering/policies/{id}` | filtering:write | — | 204 (regras da política também) |
| `GET /filtering/rules` | filtering:read | `filter[policy_id]`, `filter[action]`, `filter[match_type]`, `filter[pattern]` (parcial), `filter[enabled]`; `sort`: `id` (padrão = ordem de criação), `pattern`, `action`, `updated_at` | `{data: [Rule]}` |
| `POST /filtering/rules` · `PUT /filtering/rules/{id}` | filtering:write | `{action, match_type, pattern, policy_id?, comment?, enabled?}` | 201/200 Rule |
| `DELETE /filtering/rules/{id}` | filtering:write | — | 204 |
| `GET /filtering/rewrites` | filtering:read | — (docs/16 C40, DNS interno) | `{data: [Rewrite]}` por domínio |
| `POST /filtering/rewrites` · `PUT /filtering/rewrites/{id}` | filtering:write | `{domain (FQDN ou "*.sufixo"), answer (IPv4/IPv6 ou nome de host), policy_id? (null = global; senão só os clientes da política), node_ids: [ULID] ([] = todos os nós), enabled?, comment?}` | 201/200 Rewrite (recompila o bundle) · 422 domínio/resposta inválida, nó desconhecido |
| `DELETE /filtering/rewrites/{id}` | filtering:write | — | 204 (recompila o bundle) |
| `POST /filtering/test` | filtering:read | `{domain, client, mac?, client_id?}` | `{action, policy, source: {kind, detail, blocklist?}, block_mode}` (docs/10 §5) |
| `GET /filtering/settings` · `PUT /filtering/settings` | filtering:read / filtering:write | `{default_block_mode: zero_ip\|nxdomain\|refused\|custom_ip, default_block_ipv4?, default_block_ipv6?}` (IPv4 obrigatório em `custom_ip`) | `{data: {…, bundle_revision}}` — publica nova revisão do bundle (docs/16 C13) |
| `GET /filtering/status` | filtering:read | — | `{data: {bundle: {revision, created_at}, nodes: [{node_id, node, driver, revision, warnings, sync}]}}` — revisão aplicada, regras ignoradas e último sync dos drivers externos |
| `GET /logs` | logs:read | `filter[cluster]` (só nós do cluster; fora do escopo = 403), `domain` (exato ou `*.sufixo` = só subdomínios), `client` (IP ou CIDR IPv4/IPv6), `node` (ULID ou nome do nó), `qtype`, `rcode`, `source` (`auth`\|`cache`\|`upstream`\|`blocked`\|`rewrite`), `protocol`, `from`/`to` (ISO-8601), `limit` (1–1000, padrão 100), `cursor` | `{data: [QueryLog], meta: {next_cursor}}` — mais recentes primeiro; `next_cursor` null = fim |
| `GET /system-logs` | logs:read (e `logs.system.view`) | `sources[]` (`app`\|`queue`\|`scheduler`\|`auth`\|`web`\|`gateway`\|`node`\|`node:<ULID>`), `levels[]` (`DEBUG`\|`INFO`\|`NOTICE`\|`WARN`\|`ERROR`), `q` (texto; `regex=1` = expressão regular), `from`/`to`, `cursor` ou `since` (ISO-8601: linhas novas, até 400, para o tail) | `{rows: [{logged_at, source, node_id, node, level, target, message, fields}], next_cursor}` — mesmo JSON da Web (docs/16 C24) |
| `PUT /nodes/{node}/profile` | nodes:write (e `nodes.manage` no nó) | `{label?, location?, environment?: production\|staging\|development\|lab, ipv4?, ipv6?, monitoring?: {…}}` (docs/16 C32) | 200 Node (com `label`, `location`, `environment`, `ipv4`, `ipv6`, `monitoring`, `monitoring_state: {failures, checked_at, last_error, ns_withdrawn_at}`) · 422 |
| `GET /incidents` | incidents:read | `filter[cluster]` (incidentes dos nós do cluster), `filter[status]` (`open`\|`acknowledged`\|`resolved`), `filter[severity]`, `filter[category]`, `filter[node_id]` (ULID ou nome, separados por vírgula), `page`, `per_page` (≤ 200); `sort`: `-created_at` (padrão), `created_at`, `last_seen_at`, `occurrences` | lista paginada de Incident (mais recentes primeiro) |
| `GET /incidents/{id}` | incidents:read | — | Incident + `events` e `trace_logs` |
| `POST /incidents/{id}/ack` | incidents:write | — | 200 Incident · 409 se não estiver `open` |
| `POST /incidents/{id}/resolve` | incidents:write | `{note?}` (até 2000) | 200 Incident · 409 se já resolvido |
| `GET /overview` | incidents:read | `filter[cluster]`, `filter[node]` (ULID ou nome: `metrics` só desse nó) | `{data: {version, cluster, cache_hit_ratio (0–1 ou null), metrics: {nodes, qps, qps_ipv4, qps_ipv6, latency_p50_us, latency_p99_us, drop_percent, blocked_percent, cpu_percent, rss_bytes, io_backend}, kpis: {nodes, qps, ipv4, ipv6, cache_hit, blocked, incidents, delta: {nodes, qps, cache_hit, blocked, incidents}}, alerts: [Incident]}}` — `delta` = variação % contra a mesma janela 24 h antes (null sem base); `metrics` = `NodeMetrics` do último heartbeat somado entre os nós (taxas, CPU, RSS) ou o pior nó (latências, percentuais); `io_backend` só quando único (docs/16 C16/C17) |
| `GET /tokens` | tokens:manage | — | `{data: [Token]}` — só os tokens do dono do token |
| `POST /tokens` | tokens:manage | `{name, abilities: [...], expires_in_days?: 1–3650, zone_ids?: [ULID]}` | 201 `{data: Token, token}` (valor exibido uma única vez) · 422 habilidade/zona fora do limite |
| `DELETE /tokens/{token}` | tokens:manage | — | 204 · 404 token de outro usuário |
| `GET /audit` | audit:read | `filter[causer]` (ULID do usuário), `filter[subject_type]` (nome curto do objeto: `Zone`, `Record`, `Node`, `User`…), `filter[event]` (`created`\|`updated`\|`deleted`), `filter[description]` (parcial), `filter[from]`/`filter[to]` (ISO-8601, inclusivos), `page`, `per_page` (≤ 200, padrão 50); `sort`: `-created_at` (padrão), `created_at` | lista paginada de Activity (activity log; mesma visão da tela Auditoria) |

## Recursos

```json
// Zone — Onda 10: `view_id` e `view` (nome) da view split-horizon (docs/14 §1).
// `forwarders`: destinos de zonas forward/stub (masters do stub também aparecem aqui); [] em zonas nativas.
// Zonas forward/stub/slave não aceitam registros (422 em `type`); masters de slave também aparecem em `forwarders`.
// Onda 8: `dnssec_algorithm` (13|15), `dnssec_denial` (nsec3|nsec), `ds` = DS SHA-256 de cada KSK ativa (2 durante a rotação; [] sem DNSSEC);
// `transfer` só em zonas nativas; `tsig_key_id` (topo) só em zonas slave.
// docs/16: `transfer_enabled` (nativa com ≥ 1 CIDR em transfer.allow = "master"), `cluster_ids` ([] = todos os clusters), `in_catalog`.
{"id": "01…", "name": "corp.test.", "type": "native", "serial": 2026112001, "records_count": 4,
 "dnssec": true, "dnssec_algorithm": 13, "dnssec_denial": "nsec3", "ds": ["corp.test. IN DS 12345 13 2 9F86D0…"],
 "forwarders": [], "transfer": {"allow": ["192.0.2.0/24"], "also_notify": ["192.0.2.53"], "tsig_key_id": null},
 "soa": {"primary_ns": "ns1.corp.test.", "admin_email": "hostmaster@corp.test",
 "refresh": 3600, "retry": 600, "expire": 1209600, "minimum": 300}, "updated_at": "…"}
// docs/16 C34/C26/C35: `zone_class` (external|internal|reverse: reverse = `*.arpa.`; internal = `visibility` internal ou view ≠ default),
// `visibility` (external|internal), `publish_mode` (auto|manual), `critical`, `record_template_id` (modelo usado na criação ou null),
// `dnssec_policy` (mesma forma de `policy` em GET /zones/{zone}/dnssec).
// TsigKey
{"id": "01…", "name": "xfr.corp.test.", "algorithm": "hmac-sha256", "created_at": "…"}
// RecordTemplate (docs/16 C26) — `usage` = zonas criadas com o modelo.
{"id": "01…", "name": "Web padrão", "description": null, "usage": 2,
 "records": [{"name": "@", "type": "A", "content": "192.0.2.10", "ttl": 300, "priority": null}]}
// Rewrite (docs/16 C40) — `policy_id` null = vale para todos os clientes; `node_ids` [] = todos os nós.
{"id": "01…", "domain": "intranet.corp", "answer": "10.0.0.5", "policy_id": null, "node_ids": [], "enabled": true, "comment": null}
// View (docs/14 §1) — `priority` menor = avaliada antes; `default` é sempre a última.
// docs/16 C4: `inherit_default` (padrão true; false = view isolada, sem cair nas zonas da `default`; ignorado na `default`).
{"id": "01…", "name": "lan", "match_cidrs": ["10.0.0.0/8", "fd00::/8"], "priority": 10, "inherit_default": true, "zones_count": 3, "created_at": "…"}
// Cluster (docs/16 C2)
{"id": "01…", "name": "edge", "description": null, "default_ttl": 300, "anycast_ipv4": null, "anycast_ipv6": null, "nodes_count": 2, "created_at": "…"}
// Import/diff — `added`/`removed`: [{name, type, content, ttl, priority}]; `changed`: [{name, type, from: {content, ttl, priority}, to: {…}}]
// (mesmo nome+tipo com conteúdo/TTL diferente); `warnings`: ["Linha 3: …"]; no diff, `soa`/`settings`: [{field, from, to}].
// Record
{"id": "01…", "name": "www.corp.test.", "type": "A", "content": "192.0.2.10", "ttl": 300,
 "priority": null, "disabled": false, "comment": null}
// Node
// Onda 9: `sync_mode` (managed|import_only|monitor_only; sempre managed no magic-dns) e `endpoint` (null no magic-dns). Credenciais nunca saem da API.
// `cache`: último heartbeat (contadores acumulados desde o início do daemon); null se o nó não reporta cache.
// `hit_ratio` = hits / (hits + misses), null sem consultas.
{"id": "01…", "name": "ns1.edge.corp", "status": "online", "cluster": {"id": "01…", "name": "edge"},
 "driver": "magic-dns", "version": "0.4.0", "last_heartbeat_at": "…", "zones_synced": 3, "zones_total": 3,
 "cache": {"recursion_enabled": true, "entries": 1520, "hits": 9800, "misses": 200, "hit_ratio": 0.98}}
// Blocklist — `sha256` do texto normalizado (docs/10 §2), null antes do primeiro download; `last_error` do último download.
// docs/16 C37: `source` (url|axfr), `axfr_server`, `axfr_zone`, `axfr_tsig_key_id` (só em axfr; `source_url` null), `action` (null = da política).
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
// Policy — `target_client_ids` (Onda 8, docs/10 §1): Client IDs DoH/DoT/DoQ `[a-z0-9-]{1,63}`, minúsculos.
// QueryLog (docs/11 §1) — `logged_at` com microssegundos; `client_ip` null com `log_mode` none; `flags` bit 0 = rótulo de alta entropia.
{"logged_at": "2026-11-20T10:00:00.123456Z", "node_id": "01…", "client_ip": "192.168.10.5", "qname": "example.com.", "qtype": "A",
 "rcode": "NOERROR", "protocol": "udp", "source": "cache", "latency_us": 120, "matched_rule": null, "flags": 0}
// Incident (docs/11 §5) — `severity` info|warn|crit; `category` heartbeat_lost|sync_failed|anomaly_nxdomain|anomaly_tunneling|anomaly_burst|blocklist_failed|driver_sync;
// `occurrences` = passagens do detector que viram a condição; `events`/`trace_logs` só em GET /incidents/{id}, ack e resolve.
// `subject` (Onda 12): o que o incidente afeta — alvo do alerta de nó, IP do cliente da anomalia, zona ou nó; null se nenhum.
{"id": "01…", "severity": "crit", "category": "heartbeat_lost", "title": "Heartbeat perdido: ns1.edge.corp", "details": "…",
 "status": "open", "node": {"id": "01…", "name": "ns1.edge.corp"}, "zone": null, "occurrences": 3, "created_at": "…",
 "last_seen_at": "…", "ack_by": null, "ack_at": null, "resolved_at": null, "trace_logs": "…",
 "events": [{"id": "01…", "type": "opened", "message": "…", "user": null, "created_at": "…"}]}
// Rule — `policy_id` null = regra global. `exact`/`wildcard` normalizados (minúsculas, punycode, sem ponto final);
// `wildcard`: "example.com" (domínio e subdomínios) ou "*.example.com" (só subdomínios); `regex` sem lookaround/retrorreferências.
{"id": "01…", "policy_id": null, "action": "deny", "match_type": "wildcard", "pattern": "*.telemetry.corp", "comment": null, "enabled": true}
// Activity (Onda 10) — `event` só em eventos de modelo (senão null; `description` = ação, ex. "cache flush requested");
// `changes` = antes → depois por campo (`field` null = propriedades `old`/`new` de ações manuais, ex. troca de papel);
// `properties` = demais detalhes da ação; `causer` null = sistema (jobs, gateway).
{"id": "01…", "log_name": "default", "description": "updated", "event": "updated", "subject": {"type": "Zone", "id": "01…"},
 "causer": {"id": "01…", "name": "Marina"}, "changes": [{"field": "soa_refresh", "old": 3600, "new": 7200}], "properties": {},
 "created_at": "2026-11-20T10:00:00Z"}
```

## Erros

`401` sem token/inválido · `403` sem habilidade ou permissão, ou recurso fora do escopo das equipes · `404` não encontrado ·
`409` transição de estado inválida · `422` `{message, errors: {campo: [..]}}` (mesmas regras RFC da Web UI).
Rate limit: 600 req/min por token (`429`). Na Web UI, criar token de API, token de registro de nó e emitir/enviar/renovar
certificado TLS: 10 req/min por usuário; login e desafio 2FA: 5 req/min (Fortify).

**Integração Terraform/Ansible com "bloquear exclusão de zonas"** (docs/16 C29): `DELETE /zones/{zone}` com o token
dessa integração não executa — responde `409 {message, pending_confirmation: true}` e o pedido aparece no cartão da
integração (Integrações e APIs) para confirmar ou descartar.

## Métricas Prometheus (fora de /api/v1)

`GET /metrics` com `Authorization: Bearer <TELEMETRY_METRICS_TOKEN>` **ou** o token da integração Prometheus (sem nenhum
dos dois configurado → `404`; token errado → `401`; token da integração fora das redes dela → `403`). A integração
pode acrescentar rótulos constantes (`chave=valor`) a todas as amostras.
Texto 0.0.4: `magicdns_incidents_open{severity}`, `magicdns_nodes{state}`, `magicdns_logged_queries_5m{source,rcode}` (docs/11 §7).

## APIs públicas de consulta (`/public/v1`, fora de /api/v1)

Roteador dinâmico **somente leitura** (docs/16 C30, decisão 8-15): cada API cadastrada em Integrações e APIs tem
método, caminho (`/public/v1/...` com `{parametro}`), fonte de dados e formato. **Rascunho responde 404**; só as
publicadas atendem. As cinco APIs do mock vêm semeadas como rascunho.

| Fonte | Caminho (semente) | Resposta |
|---|---|---|
| `domains` com parâmetro | `/public/v1/whois/{dominio}` | `{domain, status?, nameservers?, dnssec?: {signed, ds}, serial?, updated_at?, records?, contact?}` — campos conforme o passo "Dados expostos" |
| `domains` sem parâmetro | `/public/v1/dominios` | `{data: [{domain, status?, dnssec?, serial?, updated_at?}], page, per_page: 50, total}` (`?page=`) |
| `availability` | `/public/v1/disponibilidade/{dominio}` | `{domain, available}` |
| `records` | `/public/v1/dns/{nome}/{tipo}` | `{name, type, zone, records: [{name, type, ttl, content}]}` — zona mais próxima que contém o nome; 404 sem zona |
| `status` | `/public/v1/status` | `{servers: [{name, role, status, last_seen_at}], generated_at}` |

- **Escopo:** zonas internas e reversas nunca aparecem (nem na disponibilidade) sem o interruptor da API.
- **Autenticação:** `public` (sem credencial, limite por IP) · `key` (cabeçalho `X-API-Key`; sem chave/inválida/revogada/
  expirada → `401`; chave sem essa API → `403`) · `key_origin` (idem + `Origin` igual a uma origem da chave ou IP do
  cliente num CIDR dela; senão `403`).
- **Limites:** `rpm` da API por IP (pública) ou por chave, `rpm` da própria chave somando todas as APIs e cota diária
  (`daily_quota`, 0 = sem cota) → `429` com `Retry-After`.
- **Formato:** JSON; `json_text` também atende texto estilo whois (`?format=text` ou `Accept: text/plain`) e `json_xml`
  atende XML (`?format=xml` ou `Accept: application/xml`). `cache_ttl` > 0 → resposta em cache e `Cache-Control`.
- **CORS:** `cors` = `*` ou lista de origens; `OPTIONS` responde o preflight.
- **Chaves:** `mdns_pub_…` (site) ou `mdns_int_…` (monitoramento), exibidas uma única vez e guardadas só como SHA-256;
  APIs permitidas (vazio = todas), origens (`https://host`, CIDR ou `*`), limite por minuto, expiração, revogação.
- **Registro:** com "Registrar chamadas", cada chamada vai para os logs do sistema (origem `web`, campos `api`, `key`,
  `ip`, `status`, `duration_ms`); chamadas e negadas (401/403/429) por hora em `public_api_stats` (KPIs de 24 h).

## Gestão de tokens

Na Web UI (Perfil → Tokens de API) ou pela API (`/api/v1/tokens`, habilidade `tokens:manage`; Terraform/Ansible):
criar token com nome, habilidades, expiração opcional e escopo de zonas opcional; o valor é exibido uma única vez;
listar e revogar. `Token = {id, name, abilities, zone_ids, last_used_at, expires_at, created_at}`.

- **Habilidades**: só as que têm permissão RBAC que o usuário possui (`tokens:manage` não exige permissão).
- **Escopo de zonas** (`zone_ids`, Onda 12 C28): `null` = todas as zonas que o dono acessa; senão a lista e as rotas de
  zona/registro ficam restritas a essas zonas (fora = 403), além do escopo de equipe/usuário do dono.
- **Token criado por token**: nunca excede o token que o criou — habilidades ⊆ as dele, `zone_ids` ⊆ as dele
  (obrigatório se ele tiver escopo) e expiração ≤ a dele (obrigatória se ele expirar).
- **Recusa** (401): token expirado; conta suspensa, expirada ou com "tokens de API" desligado; conta com restrição de
  rede fora das redes permitidas (Configurações → Segurança). Criar/revogar gera auditoria e e-mail de segurança.
- **Manutenção**: com o modo manutenção ligado (Configurações → Segurança), escritas na API respondem 503.
