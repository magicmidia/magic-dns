# Drivers externos (Onda 9) — contrato

Base: `docs/02` §4 (contratos ISP + capabilities, modos de operação), `docs/04` Tela 4, decisão aprovada da Onda 9
(BIND9: RFC 2136 + TSIG, AXFR/IXFR hidden master, RNDC, statistics-channel **e** agente via SSH para `named.conf`).

## 1. Módulo `Drivers` (Laravel)

- `Modules/Drivers`: `Contracts/` (`DnsEngineDriverInterface`, `AuthoritativeDriverInterface`, `ForwardingDriverInterface`,
  `FilteringDriverInterface`), `Data/` (DTOs `spatie/laravel-data`), `DriverManager` (fábrica por `driver_type`),
  `Engines/{MagicDns,PowerDnsAuth,PowerDnsRecursor,Bind9,AdGuard,PiHole}`.
- Chaves (`driver_type`): `magic-dns`, `powerdns-auth`, `powerdns-recursor`, `bind9`, `adguard`, `pihole`,
  `unbound`, `generic-rfc` (Onda 12).
- `DriverCapabilitiesDTO` (booleanos): `zones`, `dnssec`, `forward_zones`, `import_zones`, `filtering_lists`,
  `filtering_rules`, `filtering_clients`, `safe_search`, `rewrites`, `health`, `cache_flush`, `query_logs`.
  A UI mostra/esconde ações por capability; nunca por `driver_type`.
- Outros DTOs: `ConnectionTestResult{ok, version, message, latency_ms}`, `NodeHealthDTO{online, version, uptime_s,
  qps, cache_entries?, details[]}`, `ZoneDTO{name, type, serial, soa, records[], forwarders[], dnssec}` (montado do
  snapshot publicado da zona — mesmo JSON do `gw_v1_zone_snapshot`), `SyncResult{ok, serial?, message, changes}`,
  `ImportedZoneDTO{name, type, serial, records[], warnings[]}`.
- Interfaces (de `docs/02` §4.1): `key()`, `capabilities()`, `testConnection()`, `getHealthMetrics()`,
  `flushCache(?domain)`; autoritativo `pushZone`, `deleteZone`, `pullZones`, `enableDnssec`; encaminhamento
  `pushForwardZone`/`deleteForwardZone`; filtragem `syncBlocklists`, `syncFilterPolicies`, `syncCustomRewrites`.
- O `magic-dns` é um driver como os outros, mas fino: sincronização continua pelo gateway/NATS (ADR-010);
  `testConnection`/`getHealthMetrics` leem o heartbeat; `flushCache` usa o comando NATS existente.

## 2. Nós externos

- Reaproveita `nodes`: `driver_type` (padrão `magic-dns`), `sync_mode` (`managed` | `import_only` | `monitor_only`),
  `endpoint`, `credentials_encrypted` (cast `encrypted:array`, nunca vai ao navegador nem a logs).
- **Vínculo zona ↔ nó externo**: uma linha em `node_zone_sync` (`status` `pending|synced|failed`, `synced_serial`,
  `last_error`). Nó externo só recebe as zonas vinculadas (escolhidas no wizard ou na página do nó); o nativo continua
  recebendo todas pelo gateway e reportando por heartbeat.
- `managed`: publicar uma zona vinculada → job `PushZoneToDriverJob` na fila `sync-high-priority`
  (idempotente, 5 tentativas com falha, backoff 10/30/60/120 s); falha final → `failed` + incidente (detector `driver_sync`).
  Toda escrita de driver num nó (push, exclusão, filtros) é serializada por nó (`WithoutOverlapping('driver-node:{id}')`
  compartilhado; nó ocupado devolve o job à fila em 15 s sem contar como falha — os jobs limitam exceções
  (`maxExceptions` 5, `retryUntil` 2 h), não tentativas; trava expira em 10 min). O push sempre lê a revisão publicada
  **atual** ao rodar e `synced_serial` só avança.
  Excluir zona/desvincular → `deleteZone`. Revisão de filtros → `SyncFiltersToDriverJob` para nós com capability.
- `import_only`: nunca escreve; `pullZones()` → tela de importação com preview (contagens/avisos) → cria zonas
  nativas pelas actions do módulo Zones (registros inválidos viram aviso, não derrubam a zona).
- Importar com "vincular" (`managed`): zona com avisos é criada mas **não** vinculada — o push substituiria a zona do
  servidor e excluiria os registros não importados (SRV/CAA/PTR, desativados…). Só zonas sem avisos são vinculadas.
- Vincular/desvincular zona exige `zones.manage` na zona (vincular escreve na zona — concessões de transferência do
  BIND secundário — e a envia a um servidor externo).
- `monitor_only`: só `testConnection`/`getHealthMetrics`/`flushCache`.
- Saúde: `PollDriverHealthJob` a cada minuto (implementado a cada 30 s, ver §6) para nós externos → `status` online/offline, `version`,
  `last_heartbeat_at` (os detectores de heartbeat existentes passam a valer para externos). Timeouts HTTP 5 s.
- Endpoints: guarda SSRF da Onda 6 **não** se aplica (servidores internos — RFC 1918, ULA, loopback — são o caso
  normal); só `http(s)://` e host:porta, TLS verificado por padrão com opção `insecure_tls` explícita por nó.
  Endurecimento: sem `user:senha@` na URL; host que é ou resolve para link-local/metadados (169.254.0.0/16, fe80::/10,
  fd00:ec2::254) é recusado na validação e de novo antes de conectar (HTTP com a conexão fixada no IP checado; DNS,
  RNDC e SSH do BIND9 também); sem redirects; erros HTTP mostram só status + motivo genérico (corpo só no log, nível
  debug); `credentials` nunca volta à sessão como old input.

## 3. Engines

| Driver | Protocolo | Capabilities |
|---|---|---|
| PowerDNS Auth (4.9+) | REST `/api/v1/servers/localhost` (`X-API-Key`) | zones, dnssec, import_zones, health, cache_flush |
| PowerDNS Recursor (5.x) | REST (`X-API-Key`), zonas `Forwarded` | forward_zones, health, cache_flush |
| BIND9 (9.18+) | RFC 2136 + TSIG, AXFR, RNDC, statistics-channel JSON, SSH | zones, import_zones, health, cache_flush |
| AdGuard Home (0.107+) | REST `/control/*` (Basic) | rewrites, filtering_lists, filtering_rules, filtering_clients, safe_search, health, cache_flush |
| Pi-hole v6 | REST `/api/*` (sessão por senha de app) | rewrites, filtering_lists, filtering_rules, filtering_clients, health, cache_flush |
| Unbound (1.17+) — Onda 12 | `unbound-control` (remote-control TLS, porta 8953) | forward_zones, rewrites, health, cache_flush |
| Genérico RFC — Onda 12 | AXFR + RFC 2136 UPDATE com TSIG | zones, import_zones |

Onda 12 (docs/16 C8, C15, C32): AdGuard e Pi-hole ganham `query_logs`; BIND9 e PowerDNS Recursor ganham
`filtering_lists`/`filtering_rules` quando `rpz_source_node` está preenchido (filtragem por RPZ, ver abaixo).

- **PowerDNS Auth**: zona `Native` criada se faltar; `pushZone` compara RRsets e envia `PATCH` com `REPLACE`/`DELETE`
  só do que mudou (SOA com o serial do MagicDNS); `enableDnssec` = `dnssec: true` + `rectify` (chaves geradas no
  PowerDNS; DS lidos de `cryptokeys` e mostrados na zona); `pullZones` lista e exporta zonas.
- **PowerDNS Recursor**: só zonas `forward`/`stub` do MagicDNS (`Forwarded`, `servers` = destinos, `recursion_desired`
  conforme o tipo); `flushCache` = `PUT /cache/flush?domain=`.
- **BIND9** — dois modos por nó (`bind_mode`):
  - `dynamic` (padrão): BIND é primário; MagicDNS envia RFC 2136 com TSIG (diferença de RRsets, SOA serial).
  - `secondary` (hidden master): BIND é secundário de um nó `magic-dnsd` escolhido (`source_node`); a zona ganha
    o IP do BIND em `transfer_allow`/`also_notify` e o BIND puxa por AXFR/IXFR com TSIG.
  - Criar/remover zona no BIND: agente SSH (chave privada no nó, `known_hosts` fixado) edita **só** um arquivo
    incluído gerido pelo MagicDNS (`magicdns-zones.conf`, um bloco por zona) e roda `rndc reconfig`/`named-checkconf`
    antes; nunca toca o `named.conf` principal.
  - RNDC (protocolo nativo, HMAC-SHA256, porta 953) para `status`, `reload`, `flush`/`flushname`, `retransfer`.
  - Statistics-channel JSON (`/json/v1`) para versão, uptime, QPS e lista de zonas; `pullZones` = lista + AXFR com TSIG.
- **AdGuard Home**: registros A/AAAA/CNAME das zonas vinculadas → rewrites (só os gerenciados pelo MagicDNS, marcados
  pelo domínio; os demais são preservados); blocklists → filtros por URL; regras globais → user rules (`||x^`,
  `@@||x^`, regex `/.../`); políticas → clientes persistentes (CIDRs, Client IDs) com Safe Search e serviços.
- **Pi-hole v6**: blocklists → `lists`; regras → `domains` (allow/deny, exact/regex); políticas → grupos + clientes
  (CIDR/MAC); A/AAAA → `dns.hosts`, CNAME → `dns.cnameRecords` (só entradas geridas pelo MagicDNS, preservando as demais).
- **RPZ (BIND9 e PowerDNS Recursor, Onda 12)**: credencial `rpz_source_node` = `IP[:porta]` de um nó `magic-dnsd` que
  serve a zona RPZ do bundle (`rpz_export`, docs/10 §3). O nó externo entra em `allow`/`also_notify` da exportação.
  - BIND9: o driver grava no include gerido a chave `rpz-magicdns` e uma zona secundária RPZ (`primaries` = nó
    fonte, TSIG); roda `named-checkconf -p` e, se nenhum `response-policy` cita a zona, devolve aviso com o trecho
    `response-policy { zone "<zona>"; };` para o operador (o driver nunca edita `options`). Serial atrás da revisão do
    bundle → `rndc retransfer`.
  - PowerDNS Recursor: `rpz_mode` `managed` | `existing_lua` | `disabled`. A API não configura RPZ: o driver lê
    `GET /servers/localhost/rpzstatistics`; zona ausente → aviso (em `managed`, com a linha `rpzPrimary(...)` pronta,
    segredo TSIG como marcador) e serial atrasado → aviso. `disabled` desliga as capabilities de filtragem.
  - Avisos de mapeamento (`SyncResult.warnings`): políticas com alvo por cliente não são exportadas; `refused` vira
    NXDOMAIN; regras regex não existem em RPZ.
- **Query logs de engines externos (Onda 12, C15)**: `FilteringDriverInterface::fetchQueryLogs(?cursor, limit)` →
  `QueryLogPage{rows[], cursor}`. `PollDriverQueryLogsJob` roda a cada minuto para nós externos online/degradados com
  capability `query_logs`, lê a partir de `nodes.query_log_cursor` (opaco, do driver), no máximo **5000 linhas por
  minuto por nó**, aplica o `log_mode` da primeira política cujo alvo (sem alvo ou CIDR) casa com o IP do cliente
  (`full`/`truncate` /24 e /48/`none`) e grava pelo `QueryLogRepository::ingest`.
  - AdGuard: `GET /control/querylog` paginado para trás (`older_than`) até o cursor (horário da entrada mais nova).
    `reason` `Filtered*` → `blocked`, `Rewrite*`/Safe Search → `rewrite`, `cached` → `cache`; até 8 respostas.
  - Pi-hole: `GET /api/queries?from=` com cursor `<unix time>|<último id>`; status de bloqueio do FTL → `blocked`,
    `CACHE*` → `cache`; `list_id` → `matched_rule` `pihole:list:<id>`; `ede.code` → `ede_code`; só o alvo CNAME como resposta.
- **Unbound (Onda 12)**: endpoint `host:porta` do remote-control (8953) + `server_cert`, `control_cert`,
  `control_key` (PEM; o certificado do servidor é fixado, nome `unbound`). A/AAAA/CNAME das zonas vinculadas →
  `local_data` numa `local_zone` transparente (posse por nome, como no AdGuard; um nome alterado é reescrito inteiro);
  zonas `forward`/`stub` → `forward_add`/`stub_add` (só IP ou IP@porta; `tls://`, `https://` e nomes são recusados);
  `flushCache` = `flush <nome>` / `flush_zone .`; saúde por `status` + `stats_noreset`. Mudanças pelo
  remote-control vivem em memória: um restart do Unbound as perde até a próxima sincronização da zona.
- **Genérico RFC (Onda 12)**: qualquer primário com TSIG. Endpoint `IP[:porta]`, `tsig_name/algorithm/secret` e
  `zones` (lista para importação). `pushZone` = AXFR + diferença de RRsets + UPDATE (mesmo diff do BIND9 dinâmico);
  a zona precisa existir no servidor (RFC 2136 não cria nem exclui zona: `deleteZone` devolve aviso). O NOTIFY aos
  secundários é do próprio servidor. Saúde = porta DNS aceita TCP.

## 4. UI e CLI

- Tela 4 `Drivers & Integrações`: cards dos 6 drivers; wizard em 3 passos (driver + modo; credenciais/endpoint por
  formulário declarado pelo driver; `testConnection` + matriz de capabilities + vincular/importar zonas). Para
  `magic-dns` o wizard leva ao fluxo de token de registro existente.
- Página do nó: `[Testar driver]`, `[Flush cache]`, zonas vinculadas com status/erro, `[Forçar ressincronização]`.
- API v1: `POST /nodes` (externos), `POST /nodes/{node}/test`, `GET/PUT /nodes/{node}/zones`, `POST /nodes/{node}/import`.
- Edição de nó externo (docs/16 C13): Web `PUT /drivers/nodes/{node}` e API `PUT /nodes/{node}` — nome, endpoint,
  cluster, modo de sync e credenciais. O tipo de driver não muda. Campo secreto (`password`/`textarea`) em branco
  **mantém** o valor salvo; campo não secreto em branco volta ao padrão do driver. Antes de salvar roda
  `testConnection` com os valores novos: falha → 422 em `endpoint` (nada é salvo), salvo `force: true`. Mudar de
  cluster exige permissão de registrar nó no cluster novo. Segredos nunca voltam na resposta nem nas props (o
  formulário recebe só os campos não secretos).
- Último resultado do sync de filtros (`SyncFiltersToDriverJob`) fica em `nodes.filter_sync`
  `{revision, synced_at, ok, message, warnings}` e aparece no nó (API/Topologia/Drivers) e em `GET /filtering/status`.
- CLI: `magic-dns-cli node test-driver <nó>` (remoto, via API).

## 5. Testes de contrato

- `deploy/dev/drivers.compose.yaml` com PowerDNS Auth + Recursor, BIND9, AdGuard Home e Pi-hole v6 (portas altas,
  credenciais de dev só nesse arquivo). Onda 12: Unbound (imagem local, chaves do remote-control geradas no primeiro
  start em `deploy/dev/drivers/unbound/keys/`, fora do Git), o driver Genérico RFC testado contra o BIND9 e
  TimescaleDB no profile `timescale` (query logs, docs/16 C9).
- Pest `->group('containers')`, pulados sem `MAGICDNS_CONTRACT_TESTS=1`: para cada driver, `testConnection`,
  push → leitura de volta no servidor real, delete, `pullZones`, `flushCache`. Testes unitários com `Http::fake`
  cobrem a lógica de diferença e mapeamento.
- Endpoints/chaves lidos do próprio `drivers.compose.yaml` (helper `composeService()` no teste do PowerDNS): as
  credenciais de dev existem só nesse arquivo. Imagens fixadas: `pdns-auth-49:4.9.18`, `pdns-recursor-54:5.4.9`
  (porta DNS interna 1053: o usuário `pdns` do contêiner não abre portas < 1024).

## 6. Implementação (Onda 9, parte A)

- **Divisão de módulos.** `Drivers` é biblioteca: `app/Contracts`, `app/Data` (DTOs), `app/Support`
  (`DriverManager`, `DriverConnection`, `DriverException`, `DriverHttp`), `app/Engines/*`, registro em `config/config.php`.
  Não conhece Eloquent: recebe um `DriverConnection` (driver_type, node_id, endpoint, credentials, sync_mode, state).
  `Nodes` (dono de `nodes`/`node_zone_sync`) monta a conexão (`Support/NodeDriver`) e roda jobs, listeners, ações,
  páginas e API (docs/02 §3.2 passo 4–5).
- **Trava de escrita única:** `DriverManager::for($connection, write: true)` lança `DriverException::readOnly` se o nó
  não for `managed`. Todo caminho de escrita (push/delete/filtros) passa por ela.
- **Vínculo → interface:** zona nativa ⇒ `AuthoritativeDriverInterface` com capability `zones` **ou** `rewrites`;
  forward/stub ⇒ `ForwardingDriverInterface` com `forward_zones` (`DriverManager::supportsZoneType`). AdGuard/Pi-hole
  implementam `AuthoritativeDriverInterface` com `rewrites` (pushZone = A/AAAA/CNAME da zona; deleteZone = remove
  as entradas da zona; `pullZones` pode devolver `[]`; `enableDnssec` → `SyncResult(ok: false)`).
- **Escrita:** `ZoneUpdatedEvent` → `PushZoneToDriverJob(node, zone)` para links de nós externos `managed`
  (fila `sync-high-priority`, 5 tentativas com falha, backoff 10/30/60/120 s, único por nó+zona+`force` até começar a
  rodar — resync forçado nunca é engolido por um push normal na fila; lê a última revisão em `gw_v1_zone_snapshot`;
  serializado por nó com as demais escritas). Zona DNSSEC + capability `dnssec` ⇒ `enableDnssec` após o push e os DS vão
  para `node_zone_sync.details.ds` (mostrados no nó); `enableDnssec` com `ok: false` vira aviso em `details.warnings`. Erro não recuperável (4xx, zona incompatível, nó não-managed) ⇒
  falha imediata. Falha final ⇒ link `failed` + `last_error` ⇒ detector `driver_sync` (Telemetry) abre o incidente;
  `sync_failed` passa a valer só para nós nativos.
- **Exclusão:** `ZoneDeletingEvent` (novo, antes do `delete`, pois `node_zone_sync` cai em cascata) e desvincular ⇒
  `DeleteZoneFromDriverJob(node, nome, tipo)` (enfileirado após o commit); não faz nada se o nó voltou a ter vínculo
  com uma zona desse nome (revinculada/recriada no meio tempo); falha final vai para o log de atividades do nó.
- **Filtros:** `FilterBundlePublishedEvent` (novo, após commit de nova revisão) ⇒ `SyncFiltersToDriverJob` para nós
  externos `managed` cujo driver tem capability de filtragem; dados pelo contrato `Filtering\Contracts\FilterBundles`.
- **Saúde:** `PollDriverHealthJob` a cada **30 s** (fan-out um job por nó). Sucesso = heartbeat do externo
  (`last_heartbeat_at`, `version`; pending/offline → online); falha = online/degraded → offline. O
  `ReconcileNodeStateJob` não mexe mais em online/offline de nós externos (só `degraded` por atraso de zona).
- **Importação:** `ImportNodeZonesAction` → contrato `Zones\Contracts\ZoneImport` (zona nativa + registros pelo
  `RfcRecordValidator`; inválidos/tipos sem suporte viram aviso; NS do apex importado substitui o NS automático).
- **PowerDNS Auth:** zona criada `Native` com `soa_edit_api: ""`; diff por RRset (nome+tipo; conteúdo normalizado,
  TXT re-citado em blocos de 255 bytes); `pullZones` usa `GET /zones/{id}` (RRsets em JSON) em vez do `/export`;
  DNSSEC = 1 CSK ECDSA P-256 + `api_rectify`; flush sem domínio = apex de cada zona (a API do Auth só limpa nomes exatos).
- **PowerDNS Recursor:** destinos `IP`/`IP:porta`/`[IPv6]:porta` (porta 53 explícita); `tcp://`, `tls://`, `https://`
  recusados (o Recursor só encaminha DNS sem criptografia pela API); zona inexistente responde 422 "Could not find".
- **BIND9** (testado no 9.20.31, imagem oficial; `Engines/Bind9/`):
  - **Um host, quatro canais.** `endpoint` = URL do statistics-channel (`/json/v1/server` e `/json/v1/zones`); DNS
    (`dns_port`), RNDC (`rndc_port`) e SSH (`ssh_port`) usam o mesmo host. Credenciais: `bind_mode`, `tsig_name`/
    `tsig_algorithm` (hmac-sha256|512)/`tsig_secret` (chave já definida no `named.conf`), `rndc_secret` (chave do
    `controls {}`), `ssh_user`/`ssh_private_key`/`ssh_host_key`, `zones_conf` (padrão `/etc/bind/magicdns-zones.conf`),
    `zone_dir` (padrão `/var/lib/bind`), e no modo secundário `source_node` e `bind_address`.
  - **Dependências:** `mikepultz/netdns2` ^2.0.8 (o `pear/net_dns2`, renomeado; monta e lê as mensagens DNS) e
    `phpseclib/phpseclib` ^3.0.59 (SSH/SFTP). TSIG e transporte são nossos (`Tsig`, `BindDns`, sempre TCP): o net_dns2
    2.0.8 valida a resposta re-codificando o pacote, o que nunca bate com a compressão do BIND, e codifica errado o
    RNAME com ponto na parte local (`SoaUpdate` monta esse RDATA à mão). AXFR multi-mensagem verifica cada mensagem.
  - **RNDC nativo** (`Rndc`, ISCCC): HMAC-SHA256 (`_auth.hsha`, algoritmo 163, base64 com padding em 88 bytes),
    primeira mensagem `null` só obtém o `_nonce`; respostas têm a assinatura conferida. Vetor do teste capturado do
    `rndc` 9.20 real. Usado para `status` (teste), `reconfig`, `reload <zona>`, `flush`/`flushname`, `refresh`/`retransfer`.
  - **Agente SSH** (`BindSsh`): host key comparada com a fixada (linha `ssh-ed25519 AAAA…` ou `SHA256:…`) **antes** de
    usar a chave privada. Edita só o include gerido, **uma linha `zone "…" { … };` por zona** (`ZonesConf`; linhas
    alheias preservadas; nome, chave e caminhos com caracteres restritos contra injeção). Criar: grava o arquivo de
    zona completo (`named-checkzone`), grava o include, `named-checkconf` — falhou ⇒ include anterior restaurado e
    arquivo de zona apagado — e `rndc reconfig`. Remover: tira a linha (mesma checagem/rollback), `reconfig`, apaga
    `<zona>.db` e `.jnl`. Zona fora do include (definida à mão) nunca é removida.
  - **`dynamic`:** zona ausente na lista do statistics-channel ⇒ criação acima (bloco `type primary` com
    `check-integrity no`, `allow-update`/`allow-transfer { key <tsig>; }`). Presente ⇒ AXFR + diff por RRset (o mesmo
    `RrsetMapper` do PowerDNS; AAAA comprimido, IDN em punycode, TXT pelos bytes crus) ⇒ **um** UPDATE assinado: RRset
    alterado = `delete RRset` + `add`; NS do apex = adds e depois deletes específicos (RFC 2136 ignora apagar o RRset
    NS/SOA do apex); SOA = add (substitui, serial do MagicDNS). RRSIG/NSEC*/DNSKEY nunca entram no diff.
  - **`secondary` (hidden master):** contrato novo `Zones\Contracts\ZoneTransferPeers::grant()` (via
    `UpdateZoneTransferAction`, nova revisão só se mudar) põe `bind_address` (vazio = host do endpoint) em
    `transfer_allow` (/32, /128) e `also_notify`, e a chave TSIG do nó como `transfer_tsig_key_id` (criada no MagicDNS
    se faltar; mesma chave com outro segredo ou zona já presa a outra chave ⇒ erro não recuperável). Depois o bloco
    `type secondary; primaries { <source_node> port <p> key <tsig>; }` e, se já existia, `rndc refresh` (ou
    `retransfer` quando o serial do BIND passou o do MagicDNS). `deleteZone` chama `revoke()`.
  - **Saúde:** versão e uptime (`boot-time`) do `/server`; QPS = delta do contador `opcodes.QUERY` entre duas coletas
    (cache 10 min por nó); `testConnection` = statistics-channel + `rndc status` (+ SSH em nós `managed`).
    `pullZones` = zonas IN primárias/secundárias de todas as views (menos `_bind`) + AXFR com TSIG; AXFR recusado
    vira zona vazia com aviso. DNSSEC: capability desligada (`enableDnssec` ⇒ `ok: false`).
  - **Limitações:** zona cujo NS dentro da zona não tem endereço é recusada pelo BIND (`named-checkzone`), mesmo com
    `check-integrity no`; o teste de contrato do modo secundário usa o PowerDNS Auth como primário substituto (o
    `magic-dnsd` só roda em Linux), então a transferência a partir do `magic-dnsd` real segue pendente de validação.
  - **Contêiner de dev:** `deploy/dev/drivers/bind9/` (Containerfile = imagem oficial 9.20 + sshd; usuário `magicdns`
    do grupo `bind` com escrita só no include e em `/var/lib/bind`; chaves de dev TSIG/RNDC/SSH nesse diretório).
- **Comum a AdGuard e Pi-hole** (`Support/LocalRecords`, `Support/FilterPolicyPlan`, `SyncResult::applied`):
  - Entradas locais de uma zona = A/AAAA/CNAME com nome **dentro da zona** (é o marcador: o que está dentro é do
    MagicDNS e converge à zona; fora é preservado), exceto **no corte ou abaixo de uma delegação** (NS fora do apex),
    que pertence à zona filha. `deleteZone` remove tudo dentro da zona (sem o DTO não há como saber das delegações).
    Outros tipos (MX, TXT, SRV…) e, no Pi-hole, curingas viram aviso. TTL só vai para o CNAME do Pi-hole.
  - Avisos = o que não tem equivalente: `SyncResult.message` + `details.warnings`. `PushZoneToDriverAction` grava
    `details.warnings` em `node_zone_sync.details`; `SyncFiltersToDriverJob` põe `warnings` nas propriedades da
    atividade "filters synced to driver". Nada falha a sincronização inteira por uma regra/lista/cliente recusado.
  - Políticas (já em ordem de prioridade) viram alvos, pois os dois escolhem as configurações do cliente pelo alvo:
    alvo (CIDR/MAC/Client ID, minúsculo) já usado por política anterior é descartado com aviso; a primeira política
    sem alvos é o *catch-all* e as seguintes nunca são alcançadas (puladas com aviso). `schedule` e `block_mode` da
    política diferente do padrão → aviso (sempre ativa; vale o modo global). `default_block_mode` → modo global do
    servidor (só se diferente). `log_mode` é ignorado.
- **AdGuard Home** (testado no v1.0.0; Basic `username`/`password`):
  - Rewrites: diff por par `domínio resposta` (`/rewrite/list|add|delete`; `delete` remove todas as cópias do par,
    então um par com cópia desabilitada é apagado e recriado). CNAME = rewrite para o nome; curinga `*.x` suportado.
  - Listas: filtros por URL com nome `MagicDNS: <lista>`; `add_url`/`set_url` baixam a lista (timeout 60 s); lista que
    o AdGuard não consegue baixar (400) ou URL já cadastrada por fora → aviso. Listas são **globais** no AdGuard:
    política com listas → aviso "valem para todos os clientes".
  - Regras: bloco delimitado `! >>> MagicDNS managed rules (do not edit) >>>` … `! <<< MagicDNS managed rules <<<` no
    fim das user rules (linhas fora do bloco preservadas). `exact` → `|d^`, curinga `d` → `||d^`, `*.d` → `||*.d^`,
    regex → `/…/` (RE2 do AdGuard ≈ crate `regex`), allow → `@@`. Todas com `$important` (reproduz a precedência do
    MagicDNS: allow > deny > exceção de lista > lista); regras de política com `,client='MagicDNS: <política>'`; do
    catch-all com `,client=~'…'|~'…'` (exclui os clientes das políticas alvo).
  - Políticas com alvo → cliente persistente `MagicDNS: <nome>` (aspas, `,`, `|`, `$`, `^`, `\` removidos do nome) com
    `ids` = CIDRs + MACs + Client IDs; Safe Search nativo quando a política tem `rewrites` (`use_global_settings: false`
    copiando Safe Browsing/Parental globais); serviços bloqueados já chegam como regras `deny` (o bundle não traz os IDs
    de serviço do AdGuard), então `use_global_blocked_services: true`. Safe Search do catch-all → aviso (não há cliente
    "todos"); `syncCustomRewrites` não faz nada (o Safe Search é por cliente). Modo: `zero_ip`→`null_ip`,
    `nxdomain`, `refused`; `custom_ip` → aviso.
  - Saúde: `/status` (versão, `start_time` → uptime, `running`) + `/stats` (QPS = `num_dns_queries` / janela das
    estatísticas). Flush = `POST /control/cache_clear` (todo o cache; versão sem o endpoint → erro não recuperável).
- **Pi-hole v6** (testado no core v6.6 / FTL v6.9; senha web ou de app):
  - Sessão por operação (`PiHoleSession`): `POST /api/auth` → `X-FTL-SID`; 401 no meio → novo login uma vez;
    `DELETE /api/auth` sempre no fim (o Pi-hole limita sessões simultâneas). Senha de app só altera config
    (`dns.hosts`, `dns.cnameRecords`, modo de bloqueio) com `webserver.api.app_sudo = true`; sem isso, DNS local
    falha com 403 e o modo de bloqueio vira aviso.
  - DNS local: gerenciada = linha `IP nome` (exatamente um nome) dentro da zona; linhas com vários nomes e fora da zona
    preservadas; CNAME = `nome,alvo,ttl` (o dnsmasq só segue alvos conhecidos localmente). Um único `PATCH /api/config`
    com os dois arrays: toda mudança de config do dnsmasq **reinicia o FTL** (~1,5 s, limpa o cache); o job seguinte
    que chegar nessa janela falha com erro de conexão e é repetido pelo backoff.
  - Listas: `lists` tipo block com comentário `[MagicDNS:<id da blocklist>] <nome>` (o id liga a lista às políticas);
    endereço já cadastrado por fora → aviso. Gravity (`POST /api/action/gravity`, timeout 300 s) roda no **fim** de
    `syncFilterPolicies` só se alguma lista do MagicDNS nunca foi baixada (`date_updated = 0`): logo após o gravity
    trocar o banco, as leituras ficam defasadas por um instante.
  - Políticas com CIDR/MAC → grupo `magicdns_<id da política>` (comentário `[MagicDNS] <nome>`, sobrevive a
    renomear) + um cliente por CIDR/MAC (comentário `[MagicDNS] …`; o Pi-hole diferencia maiúsculas no `client`, a
    URL usa a grafia dele). Regras → `domains` com comentário `[MagicDNS]`: `exact` → exact, curinga `d` →
    regex `(^|\.)d$`, `*.d` → `\.d$`, regex → regex (validada pelo Pi-hole; recusada → aviso). Grupos: globais →
    Default + todos os grupos do MagicDNS (cliente de um grupo sai do Default); política → seu grupo; catch-all →
    Default. Client IDs e Safe Search → aviso. Modo: `zero_ip`→`NULL`, `nxdomain`→`NX`; `refused`/`custom_ip` → aviso.
  - Saúde: `/api/stats/summary` (QPS = `queries.frequency`) + `/api/info/version` (versão do core). Flush =
    `POST /api/action/restartdns` (não há flush por nome; `domain` é ignorado).

### Receita para um novo engine (BIND9, AdGuard, Pi-hole)

1. `Modules/Drivers/app/Engines/<Nome>/<Nome>Driver.php` (+ helpers na mesma pasta), `final readonly`, construtor
   `__construct(private DriverConnection $connection, …deps do container)`, implementando `DnsEngineDriverInterface`
   e as interfaces segregadas que fizer sentido (ver "Vínculo → interface").
2. Registro: trocar `null` pela classe em `Modules/Drivers/config/config.php` → `engines['<driver_type>']`.
3. Formulário: `credentialFields()` devolve `CredentialField(name, type, label, required, help, options, default,
   placeholder)`; `name: 'endpoint'` vai para `nodes.endpoint`, o resto para `credentials_encrypted`. Labels/help são
   chaves de tradução (`driver.field.*` em `lang/en.json` + `lang/pt_BR.json`, via script node); nome e descrição do
   card: `driver.<key>` e `driver.<key>.description` (já existem). HTTP: `DriverHttp::client($connection, $basePath,
   $headers)` + `DriverHttp::send(fn () => …, allowMissing: true)`, `DriverHttp::endpointField()`/`insecureTlsField()`.
4. Erros: transporte/HTTP ⇒ `DriverException` (mensagem segura, sem segredo; `retryable: false` quando repetir não
   resolve); `testConnection()` nunca lança. Escritas idempotentes (diff antes de escrever; apagar o inexistente é
   sucesso).
5. Testes: `Modules/Drivers/tests/Feature/Engines/<Nome>DriverTest.php` com `Http::fake` (mapeamento/diff) e
   `Modules/Drivers/tests/Feature/Contract/<Nome>ContractTest.php` com `pest()->group('containers')` + o mesmo
   `beforeEach` de skip; serviço na seção reservada de `deploy/dev/drivers.compose.yaml`.
6. Nada muda em jobs/UI: o wizard lê `catalog()`, as ações aparecem por capability.

## 7. Monitoramento e perfil dos servidores (Onda 12, docs/16 C32)

Todo nó (nativo ou externo) tem perfil (`label`, `location`, `environment` production|staging|development|lab,
`ipv4`, `ipv6`) e `monitoring` `{interval_seconds, timeout_ms, test_query, lag_threshold_seconds, alert, withdraw_ns}`.
`MonitorNodesJob` roda a cada minuto, independente do driver: nó offline, consulta de teste com falha ou atraso de zona
acima do limite somam falhas em `monitoring_state`; com `alert` grava ERROR nos logs do sistema e, com `withdraw_ns`,
tira o NS do nó das zonas (contrato
`NameserverWithdrawal`, implementado por Zones); na recuperação o NS volta. Tela de detalhe `nodes/{node}` e
`PUT /api/v1/nodes/{node}/profile` (docs/08).
