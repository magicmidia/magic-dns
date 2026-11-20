# Drivers externos (Onda 9) — contrato

Base: `docs/02` §4 (contratos ISP + capabilities, modos de operação), `docs/04` Tela 4, decisão aprovada da Onda 9
(BIND9: RFC 2136 + TSIG, AXFR/IXFR hidden master, RNDC, statistics-channel **e** agente via SSH para `named.conf`).

## 1. Módulo `Drivers` (Laravel)

- `Modules/Drivers`: `Contracts/` (`DnsEngineDriverInterface`, `AuthoritativeDriverInterface`, `ForwardingDriverInterface`,
  `FilteringDriverInterface`), `Data/` (DTOs `spatie/laravel-data`), `DriverManager` (fábrica por `driver_type`),
  `Engines/{MagicDns,PowerDnsAuth,PowerDnsRecursor,Bind9,AdGuard,PiHole}`.
- Chaves (`driver_type`): `magic-dns`, `powerdns-auth`, `powerdns-recursor`, `bind9`, `adguard`, `pihole`.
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
  (idempotente, `tries` 5, backoff 10/30/60/120/300 s); falha final → `failed` + incidente (detector `driver_sync`).
  Excluir zona/desvincular → `deleteZone`. Revisão de filtros → `SyncFiltersToDriverJob` para nós com capability.
- `import_only`: nunca escreve; `pullZones()` → tela de importação com preview (contagens/avisos) → cria zonas
  nativas pelas actions do módulo Zones (registros inválidos viram aviso, não derrubam a zona).
- `monitor_only`: só `testConnection`/`getHealthMetrics`/`flushCache`.
- Saúde: `PollDriverHealthJob` a cada minuto (implementado a cada 30 s, ver §6) para nós externos → `status` online/offline, `version`,
  `last_heartbeat_at` (os detectores de heartbeat existentes passam a valer para externos). Timeouts HTTP 5 s.
- Endpoints: guarda SSRF da Onda 6 **não** se aplica (servidores internos são o caso normal); só `http(s)://` e
  host:porta, TLS verificado por padrão com opção `insecure_tls` explícita por nó.

## 3. Engines

| Driver | Protocolo | Capabilities |
|---|---|---|
| PowerDNS Auth (4.9+) | REST `/api/v1/servers/localhost` (`X-API-Key`) | zones, dnssec, import_zones, health, cache_flush |
| PowerDNS Recursor (5.x) | REST (`X-API-Key`), zonas `Forwarded` | forward_zones, health, cache_flush |
| BIND9 (9.18+) | RFC 2136 + TSIG, AXFR, RNDC, statistics-channel JSON, SSH | zones, import_zones, health, cache_flush |
| AdGuard Home (0.107+) | REST `/control/*` (Basic) | rewrites, filtering_lists, filtering_rules, filtering_clients, safe_search, health, cache_flush |
| Pi-hole v6 | REST `/api/*` (sessão por senha de app) | rewrites, filtering_lists, filtering_rules, filtering_clients, health, cache_flush |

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

## 4. UI e CLI

- Tela 4 `Drivers & Integrações`: cards dos 6 drivers; wizard em 3 passos (driver + modo; credenciais/endpoint por
  formulário declarado pelo driver; `testConnection` + matriz de capabilities + vincular/importar zonas). Para
  `magic-dns` o wizard leva ao fluxo de token de registro existente.
- Página do nó: `[Testar driver]`, `[Flush cache]`, zonas vinculadas com status/erro, `[Forçar ressincronização]`.
- API v1: `POST /nodes` (externos), `POST /nodes/{node}/test`, `GET/PUT /nodes/{node}/zones`, `POST /nodes/{node}/import`.
- CLI: `magic-dns-cli node test-driver <nó>` (remoto, via API).

## 5. Testes de contrato

- `deploy/dev/drivers.compose.yaml` com PowerDNS Auth + Recursor, BIND9, AdGuard Home e Pi-hole v6 (portas altas,
  credenciais de dev só nesse arquivo).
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
  (fila `sync-high-priority`, 5 tentativas, backoff 10/30/60/120/300 s, único por nó+zona até começar a rodar; lê a
  última revisão em `gw_v1_zone_snapshot`). Zona DNSSEC + capability `dnssec` ⇒ `enableDnssec` após o push e os DS vão
  para `node_zone_sync.details.ds` (mostrados no nó). Erro não recuperável (4xx, zona incompatível, nó não-managed) ⇒
  falha imediata. Falha final ⇒ link `failed` + `last_error` ⇒ detector `driver_sync` (Telemetry) abre o incidente;
  `sync_failed` passa a valer só para nós nativos.
- **Exclusão:** `ZoneDeletingEvent` (novo, antes do `delete`, pois `node_zone_sync` cai em cascata) e desvincular ⇒
  `DeleteZoneFromDriverJob(node, nome, tipo)`; falha final vai para o log de atividades do nó.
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
