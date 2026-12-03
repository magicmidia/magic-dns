# Completude da documentação original (Onda 12, v0.13.0) — contrato de implementação

Base: auditoria dos docs `01`–`05`, `docs/design/identity/` (inclui `MagicDNS App.dc.html`) e `ROADMAP.md` contra o
código da `main` (v0.12.1), mais as decisões do usuário Q1–Q13 (§1). Este arquivo é a **fonte única** do trabalho
restante: o que não está aqui não entra na Onda 12. Em conflito com docs `06`–`15`, vale este contrato (os docs
antigos são corrigidos pelo workstream dono do item). ADR-001/002 seguem valendo: **nada aqui põe o Control Plane
no hot path do DNS**.

## 0. Como usar este contrato

- Branch `wave/12-completude`. Ordem: **(0)** a sessão principal aplica o §2 inteiro (proto + chaves de config +
  esqueletos) e faz `cargo check --workspace`; **(1)** os workstreams A, B, C e D rodam em paralelo; **(2)** checagem
  geral (Fable), `ROADMAP.md`/`CHANGELOG.md`/`VERSION`/`Cargo.toml` → `0.13.0` (§9).
- Cada item tem ID (`A1`, `B3`, `C12`, `D7`, `M-…` para telas do mock), comportamento, dados, casos de borda e
  **Aceite** (lista testável). Item só é "feito" com o aceite coberto por teste automatizado quando houver lógica não
  trivial (regra 5 do projeto: testes enxutos).
- Workstreams e donos de arquivo (§7): **A** protocolo DNS e resolvedor (Rust) · **B** operação, sync, gateway, NATS,
  CLI e TUI (Rust) · **C** backend Laravel, drivers, API, CI e script de instalação · **D** Web UI (Vue).
- Proto é **somente aditivo** (campos e RPCs novos, numeração contínua); nenhuma coluna de view-contrato `gw_v1_*`
  é renomeada ou removida. Views-contrato novas/alteradas são criadas por C e lidas por B.
- Bibliotecas novas e escolhas de arquitetura marcadas com **⚠ confirmar** (§8) só são aplicadas depois de o
  usuário aprovar (regra 1 do projeto). O resto está decidido.
- Código e identificadores em inglês; UI, docs e Changelog em pt-BR (chaves i18n em inglês, como hoje).

## 1. Decisões do usuário (vinculantes) → itens

| # | Decisão | Itens |
|---|---|---|
| Q1 | `master` = apelido de zona nativa com transferência ligada (exige `transfer_allow`) | C1, D11, B9 |
| Q2 | IXFR incremental como primário **e** secundário, diário curto de revisões, fallback AXFR | A2 |
| Q3 | RFC 2136: nó aceita UPDATE com TSIG e encaminha ao Control Plane via gateway | A3, B4, C3 |
| Q4 | Patricia/Radix para CIDRs; blocklists seguem em vetor de hashes ordenado; ajustar docs 02–03 | A4 |
| Q5 | Seletor global de cluster na top bar (Overview, Query Logs, Incidentes, Topologia), lembrado por usuário | C14, D2 |
| Q6 | `node isolate --reason` (API, CLI, Web; auditoria e timeline) | C5, B9, D6 |
| Q7 | RPZ nos drivers BIND9 **e** PowerDNS Recursor (zona RPZ gerada do bundle) | A12, C8 |
| Q8 | Adaptador TimescaleDB para query logs (Laravel + gateway), selecionável, teste de contrato em container | B6, C9 |
| Q9 | Upstream DoQ (`quic://`) e DoH/3 (`h3://`), reuso de conexão | A6 |
| Q10 | Vínculo zona↔cluster (padrão: todos); entrega e publicação só aos nós dos clusters; escopo de equipe exato | B2, C2, D11 |
| Q11 | Incident Center na TUI: local (alertas do nó) e remoto (`--remote` + token, F2 = ACK) | B8, B10 |
| Q12 | **Toda** tela extra do mock entra no Roadmap | §6.3 (M-*), A13–A15, B11–B13, C20–C40 |
| Q13 | View com opção "herdar da default" (padrão ligado) ou isolada | A5, C4, D12 |

---

## 2. Contratos compartilhados (aplicados **primeiro**, pela sessão principal)

Passo 0 = editar `proto/magicdns/v1/*.proto` exatamente como abaixo, regenerar (`magic-dns-proto`), acrescentar as
chaves de config do §2.6 em `magicdns-server/src/config.rs` (com os padrões indicados, sem comportamento) e corrigir
os `..Default::default()`/construtores que quebrarem. Nenhum workstream edita `.proto` depois disso; ajuste de
contrato = pedido à sessão principal.

### 2.1 `sync.proto`

```proto
// P1 — RFC 2136 (A3/B4/C3): quem pode enviar UPDATE para a zona.
message UpdateGrant {
  TsigKey key = 1;             // chave que assina o UPDATE
  repeated string types = 2;   // tipos permitidos; vazio = A, AAAA, CNAME, PTR, TXT, SRV
  string name_suffix = 3;      // FQDN; vazio = toda a zona; senão só nomes iguais ou abaixo dele
}
message UpdateConfig {
  repeated UpdateGrant grants = 1;   // vazio = zona não aceita UPDATE
}

message ZoneSnapshot {
  // ... campos 1–10 inalterados
  UpdateConfig update = 11;          // P1
}
message ZoneDelta {
  // ... campos 1–13 inalterados
  UpdateConfig update = 14;          // P1
}

// P2 — Q13 (A5/C4): view isolada não cai na default.
message ViewDef {
  // ... campos 1–4 inalterados
  bool isolated = 5;                 // false = herda da default (comportamento atual)
}

// P3 — distribuição de configuração do nó (B3/C6).
message CheckStateResponse {
  // ... campos 1–3 inalterados
  uint64 config_revision = 4;        // revisão da NodeConfig deste nó (0 = nenhuma: vale o TOML)
}
message ConfigUpdated {              // NATS `magicdns.config.updated`
  uint64 revision = 1;
}
message GetNodeConfigRequest {
  string node_id = 1;
}
// Seção ausente = o nó usa a seção equivalente do TOML. Seção presente substitui a seção inteira.
message NodeConfig {
  uint64 revision = 1;
  AclSettings acl = 2;
  RrlSettings rrl = 3;
  RecursionSettings recursion = 4;
  ListenSettings listen = 5;
  HardeningSettings hardening = 6;
  EdnsSettings edns = 7;
  LoggingSettings logging = 8;
  TransferSettings transfer = 9;
  map<string, string> tls_certificates = 10; // C36: transporte (dot|doh|doq|xot) → id do certificado; ausente = padrão
}
message AclSettings {
  repeated string allow = 1;         // CIDRs; vazio = qualquer origem
  repeated string deny = 2;
}
message RrlSettings {
  bool enabled = 1;
  uint32 responses_per_second = 2;
  uint32 errors_per_second = 3;      // 0 = usa responses_per_second
  uint32 window_secs = 4;
  uint32 slip = 5;
  uint32 v4_prefix = 6;
  uint32 v6_prefix = 7;
  repeated string exempt = 8;
  bool log_only = 9;
}
message UpstreamDef {
  string target = 1;                 // ip[:porta] | tls:// | https:// | quic:// | h3:// (A6)
  string spki_pin = 2;               // base64(SHA-256(SPKI)); vazio = só hostname
}
message RecursionSettings {
  bool enabled = 1;
  repeated string allow = 2;
  string mode = 3;                   // recursive | forward_first | forward_only
  repeated UpstreamDef upstreams = 4;
  bool strict_tls = 5;               // nunca cair para texto claro
  uint64 cache_entries = 6;
  uint32 cache_min_ttl = 7;
  uint32 cache_max_ttl = 8;
  uint32 negative_ttl_max = 9;
  bool serve_stale = 10;
  uint32 serve_stale_secs = 11;
  bool prefetch = 12;
  uint32 prefetch_percent = 13;      // 50–99
  bool dnssec_validation = 14;
  repeated string negative_trust_anchors = 15;
  bool qname_minimization = 16;
  bool aggressive_nsec = 17;
  bool case_randomization = 18;      // 0x20
  uint32 max_inflight_per_client = 19;
  string dns64_prefix = 20;          // vazio = desligado
  bool rebinding_protection = 21;
  string address_family = 22;        // auto | ipv4 | ipv6 (A7)
}
message ListenSettings {
  repeated string dot = 1;           // ip:porta; vazio = desligado
  repeated string doh = 2;
  repeated string doq = 3;
  string doh_path = 4;
  bool doh_http3 = 5;
  string tls_min_version = 6;        // 1.2 | 1.3
  uint32 tcp_idle_secs = 7;          // edns-tcp-keepalive
  bool edns_padding = 8;
  bool tls_session_resumption = 9;
  bool doq_zero_rtt = 10;
  repeated string doh_trusted_proxies = 11;
  bool xot = 12;                     // AXFR/IXFR sobre TLS (RFC 9103) na porta DoT
  bool xot_mutual_tls = 13;
  bool ddr = 14;                     // RFC 9462
}
message HardeningSettings {
  bool hide_version = 1;
  bool minimal_responses = 2;
  bool refuse_any = 3;               // RFC 8482
  bool require_tsig_for_transfer = 4;
  uint32 max_tcp_connections = 5;
}
message EdnsSettings {
  uint32 udp_payload_size = 1;       // 512–4096
  string nsid = 2;                   // vazio = sem NSID; `{name}` = nome do nó
  bool cookies = 3;                  // RFC 7873
  bool extended_errors = 4;          // RFC 8914
  bool client_subnet = 5;            // RFC 7871 (só ao encaminhar)
}
message LoggingSettings {
  string query_log_level = 1;        // all | errors_and_blocks | off
  uint32 sample_percent = 2;         // 1–100
  bool ignore_monitoring = 3;        // descarta consultas de health check do Control Plane
  bool log_dnssec_failures = 4;
  string system_log_level = 5;       // debug | info | notice | warn | error (PushNodeLogs)
}
message TransferSettings {
  bool ixfr = 1;                     // false = só AXFR
  uint32 max_concurrent = 2;
  uint32 timeout_secs = 3;
  uint32 soa_check_secs = 4;
  bool weekly_full_axfr = 5;
  optional bool notify = 6;          // C31 "NOTIFY automático"; ausente = ligado
  repeated string also_notify = 7;   // IP[:porta] notificados para toda zona nativa/master, além dos da zona
}

// P4 — RFC 2136 encaminhado (A3 chama, B4 serve, C3 aplica).
message UpdatePrerequisite {
  enum Kind {
    KIND_UNSPECIFIED = 0;
    KIND_RRSET_EXISTS = 1;           // RFC 2136 §2.4.1
    KIND_RRSET_EXISTS_VALUE = 2;     // §2.4.2
    KIND_RRSET_ABSENT = 3;           // §2.4.3
    KIND_NAME_IN_USE = 4;            // §2.4.4
    KIND_NAME_NOT_IN_USE = 5;        // §2.4.5
  }
  Kind kind = 1;
  string name = 2;
  string type = 3;
  repeated string contents = 4;      // só em KIND_RRSET_EXISTS_VALUE (texto de apresentação)
}
message UpdateOp {
  enum Kind {
    KIND_UNSPECIFIED = 0;
    KIND_ADD = 1;                    // §2.5.1
    KIND_DELETE_RRSET = 2;           // §2.5.2
    KIND_DELETE_NAME = 3;            // §2.5.3
    KIND_DELETE_RR = 4;              // §2.5.4
  }
  Kind kind = 1;
  Record record = 2;                 // name/type/content/ttl/priority conforme o tipo de operação
}
message ForwardUpdateRequest {
  string node_id = 1;
  string zone_id = 2;
  string key_name = 3;               // chave TSIG já verificada pelo nó
  bytes client_ip = 4;
  repeated UpdatePrerequisite prerequisites = 5;
  repeated UpdateOp ops = 6;
}
message ForwardUpdateResponse {
  string rcode = 1;                  // NOERROR | NXDOMAIN | YXDOMAIN | YXRRSET | NXRRSET | NOTAUTH | NOTZONE | REFUSED | SERVFAIL
  uint64 serial = 2;                 // serial publicado (0 se nada mudou ou erro)
  string message = 3;
}

service SyncService {
  // ... RPCs existentes
  rpc GetNodeConfig(GetNodeConfigRequest) returns (NodeConfig);              // P3
  rpc ForwardUpdate(ForwardUpdateRequest) returns (ForwardUpdateResponse);   // P4
}
```

`ZoneSnapshot.type`/`ZoneDelta.type` (texto, sem mudança de campo) ganham o valor `catalog` (C7/A11). `NodeCommand`
não muda.

### 2.2 `telemetry.proto`

```proto
message QueryLog {
  // ... campos 1–10 inalterados; `protocol` = udp | tcp | dot | doh | doq
  repeated string answers = 11;      // P5 — até 8 RDATAs da seção answer em texto (A, AAAA, CNAME…); A9/B5/C10/D15
  optional uint32 ede_code = 12;     // P5 — Extended DNS Error enviado (RFC 8914), se houver
}

// P6 — métricas e alertas do nó (heartbeat, admin local, TUI).
message NodeMetrics {
  float cpu_percent = 1;             // do processo, 0–100 × núcleos
  uint64 rss_bytes = 2;
  uint32 open_sockets = 3;           // descritores abertos
  float qps = 4;                     // média dos últimos 10 s
  float qps_ipv4 = 5;
  float qps_ipv6 = 6;
  uint32 latency_p50_us = 7;         // do histograma, últimos 60 s
  uint32 latency_p99_us = 8;
  float drop_percent = 9;
  string io_backend = 10;            // epoll | io_uring
  uint64 cache_capacity = 11;        // entradas máximas do cache L1
  float blocked_percent = 12;
  uint64 rrl_limited = 13;           // acumulados desde o start
  uint64 dnssec_bogus = 14;
  uint64 refused = 15;
  uint64 uptime_secs = 16;
  repeated UpstreamStat upstreams = 17; // C36/M-INT: encaminhadores já usados pelo resolvedor
}
message UpstreamStat {
  string target = 1;                 // como configurado
  string protocol = 2;               // udp | tcp | dot | doh | doq | doh3
  uint32 rtt_us = 3;                 // RTT suavizado (EWMA 1/8); 0 = sem troca bem-sucedida
  bool healthy = 4;                  // false = a última troca falhou (ex.: pin SPKI errado)
}
message NodeAlert {
  string kind = 1;                   // sync_lag | upstream_down | tls_cert_expiring | key_expiring | cache_exhausted | gateway_unreachable
  string severity = 2;               // info | warn | crit
  string subject = 3;                // upstream, zona, certificado…
  string message = 4;
  int64 since_unix = 5;
}

// P7 — logs do daemon/gateway para a tela "Logs" e para o registro de transferências (B12/C24/C31).
message NodeLogEntry {
  int64 logged_at_us = 1;
  string level = 2;                  // DEBUG | INFO | NOTICE | WARN | ERROR
  string target = 3;                 // módulo (`xfr`, `sync`, `resolver`…)
  string message = 4;
  map<string, string> fields = 5;    // target `xfr`: zone, kind, peer, from_serial, to_serial, duration_ms, status
}
message NodeLogBatch {
  repeated NodeLogEntry entries = 1;
  uint64 dropped = 2;
}
message PushNodeLogsResponse {
  uint32 accepted = 1;
}

service TelemetryService {
  // ... PushQueryLogs
  rpc PushNodeLogs(NodeLogBatch) returns (PushNodeLogsResponse);   // P7
}
```

### 2.3 `node.proto` (passa a importar `telemetry.proto`)

```proto
message HeartbeatRequest {
  // ... campos 1–4 inalterados
  NodeMetrics metrics = 5;           // P6 — B1
  repeated NodeAlert alerts = 6;     // P6 — B1/C11
  uint64 config_revision = 7;        // P3 — revisão aplicada
  uint64 filter_revision = 8;        // bundle carregado
  repeated string filter_warnings = 9;   // regras ignoradas pelo nó (máx. 20) — C13/D16
}
```

### 2.4 `admin.proto`

```proto
message Counters {
  // ... campos 1–18 inalterados
  uint64 dot = 19;
  uint64 doh = 20;
  uint64 doq = 21;
  uint64 rrl_limited = 22;
  uint64 dnssec_bogus = 23;
  uint64 updates = 24;               // UPDATEs RFC 2136 aceitos
}
// P8 — painel de replicação local (TUI/CLI).
message ReplicationLink {
  string peer = 1;                   // gateway, NATS ou IP do primário/secundário
  string transport = 2;              // grpc | nats | axfr | ixfr | notify
  string state = 3;                  // ok | lagging | error | idle
  uint32 lag_ms = 4;
  uint64 serial = 5;
  string detail = 6;                 // erro, retry, TSIG…
  string zone = 7;                   // vazio = todas
}
message StatusResponse {
  // ... campos 1–10 inalterados
  NodeMetrics metrics = 11;          // P6
  repeated NodeAlert alerts = 12;    // P6
  repeated ReplicationLink links = 13;   // P8
  string cluster_id = 14;
  uint64 config_revision = 15;
  string config_source = 16;         // toml | control_plane | control_plane_cached
}
message ZoneSummary {
  // ... campos 1–5 inalterados
  string view_name = 6;
  string type = 7;                   // native | slave | forward | stub | catalog
}
message ListZonesRequest {
  string view = 1;                   // nome da view; vazio = todas
}
message ListRecordsRequest {
  // ... campos 1–3 inalterados
  string view_name = 4;              // alternativa ao índice `view`; tem precedência se preenchido
}
// P9 — B7
message ReloadRequest {}
message ReloadResponse {
  bool ok = 1;
  repeated string applied = 2;           // seções recarregadas
  repeated string restart_required = 3;  // chaves alteradas que só valem após reinício
  string error = 4;
}
message ZoneDumpRequest {
  string zone = 1;
  string view_name = 2;              // vazio = default
}
message ZoneDumpChunk {
  bytes data = 1;                    // texto BIND (RFC 1035), UTF-8, blocos ≤ 64 KiB
}

service AdminService {
  // ... RPCs existentes
  rpc Reload(ReloadRequest) returns (ReloadResponse);              // P9
  rpc ZoneDump(ZoneDumpRequest) returns (stream ZoneDumpChunk);    // P9
}
```

### 2.5 Quem consome cada mudança de proto

| ID | Mudança | Produz | Consome |
|---|---|---|---|
| P1 | `UpdateGrant`/`UpdateConfig`, `ZoneSnapshot.update`, `ZoneDelta.update` | B (gateway, de `gw_v1_zone_update_grants`) | A (verifica TSIG do UPDATE) |
| P2 | `ViewDef.isolated` | B (gateway, de `gw_v1_views.isolated`) | A (`views.rs`) |
| P3 | `config_revision`, `ConfigUpdated`, `NodeConfig`+seções, `GetNodeConfig` | B (gateway, de `gw_v1_node_config`) | B (nó: `remote_config.rs`), A (lê o `Runtime` resultante) |
| P4 | `ForwardUpdate` | A (cliente, no nó) | B (gateway → C `/internal/v1/zones/{id}/update`) |
| P5 | `QueryLog.answers`, `ede_code` | A (captura no nó) | B (sink), C (coluna/repos), D (linha expandida) |
| P6 | `NodeMetrics`, `NodeAlert`, `HeartbeatRequest.5–9`, `StatusResponse.11–12` | B (nó) | B (gateway→HTTP interno, CLI, TUI), C (incidentes, Topologia), D |
| P7 | `PushNodeLogs` | B (nó e gateway) | B (sink), C (`system_logs`, `zone_transfers`), D |
| P8 | `ReplicationLink`, `StatusResponse.13–16`, `Counters.19–24` | B (admin.rs; A incrementa contadores dot/doh/doq/rrl/bogus/updates) | B (CLI/TUI), `/metrics` |
| P9 | `Reload`, `ZoneDump`, `ListZonesRequest.view`, `ZoneSummary.6–7`, `ListRecordsRequest.4` | B (admin.rs) | B (CLI/TUI) |

### 2.6 Chaves novas do `magic-dnsd.toml` (passo 0: só os campos com padrão; comportamento nos itens)

| Chave | Padrão | Item |
|---|---|---|
| `[recursion] mode` | `"recursive"` (com `forwarders` não vazio o comportamento atual equivale a `forward_only`) | A14 |
| `[recursion] address_family` | `"auto"` | A7 |
| `[recursion] cache_min_ttl_secs` / `cache_max_ttl_secs` | `0` / `86400` | A8 |
| `[recursion] negative_ttl_max_secs` | `3600` | A8 |
| `[recursion] prefetch` / `prefetch_percent` | `true` / `90` | A8 |
| `[recursion] qname_minimization`, `aggressive_nsec`, `case_randomization`, `rebinding_protection` | `true`, `false`, `false`, `false` | A14 |
| `[recursion] max_inflight_per_client`, `negative_trust_anchors`, `strict_tls` | `100`, `[]`, `false` | A14 |
| `[rrl] errors_per_second`, `window_secs`, `log_only` | `0`, `15`, `false` | A13 |
| `[edns] udp_payload_size`, `nsid`, `cookies`, `extended_errors`, `client_subnet` | `1232`, `""`, `false`, `true`, `false` | A13 |
| `[hardening] hide_version`, `minimal_responses`, `refuse_any`, `require_tsig_for_transfer`, `max_tcp_connections` | `true`, `true`, `true`, `false`, valor atual do limite TCP | A13 |
| `[tls] min_version`, `tcp_idle_secs`, `edns_padding`, `session_resumption`, `doq_zero_rtt`, `doh_http3`, `doh_trusted_proxies`, `xot`, `xot_mutual_tls`, `ddr` | `"1.2"`, `30`, `true`, `true`, `false`, `true`, `[]`, `false`, `false`, `false` | A15 |
| `[transfer] ixfr`, `journal_revisions`, `journal_max_bytes`, `max_concurrent`, `timeout_secs`, `soa_check_secs`, `weekly_full_axfr`, `notify`, `also_notify` | `true`, `50`, `8388608`, `10`, `120`, `60`, `false`, `true`, `[]` | A2, C31 |
| `[telemetry] answers`, `sample_percent`, `query_log_level`, `system_logs`, `system_log_level` | `true`, `100`, `"all"`, `true`, `"info"` | A9, B12 |
| `[sync] remote_config` | `true` (o nó aceita `NodeConfig` do Control Plane) | B3 |
| `[alerts] sync_lag_secs`, `cert_expiry_days`, `cache_exhaustion_percent`, `upstream_failures` | `60`, `14`, `95`, `3` | B1 |

### 2.7 Views-contrato, tabelas e canais compartilhados entre B e C

C cria (migrations), B lê. Todos com `GRANT SELECT … TO magicdns_gateway_ro`.

| Objeto | Colunas / payload | Itens |
|---|---|---|
| `gw_v1_zone_clusters` | `(zone_id, cluster_id)` — zona sem linha = todos os clusters | B2, C2 |
| `gw_v1_zone_update_grants` | `(zone_id, key_name, algorithm, secret, types text[], name_suffix)` | B4, C3 |
| `gw_v1_views` + coluna | `isolated boolean` | B (P2), C4 |
| `gw_v1_node_config` | `(node_id, revision bigint, config jsonb)` — `config` já resolvido (global → cluster → nó), chaves = nomes dos campos de `NodeConfig` em snake_case | B3, C6 |
| `gw_v1_zone_dnssec_policy` | `(zone_id, algorithm smallint, key_model ksk_zsk\|csk, denial nsec\|nsec3\|nsec3_optout, nsec3_iterations, signature_validity_days, resign_before_days, dnskey_ttl, publish_cds boolean)` — zona sem linha = comportamento atual | B11, C35 |
| `gw_v1_nodes` (existe) | já tem `cluster_id` e `status`; usado pelo auth callout do NATS | B2 |
| `query_logs` + colunas | `answers text[] NULL`, `ede_code smallint NULL` (no fim; o `COPY` do gateway passa a listá-las) | B5, C10 |
| `system_logs` (gateway escreve com `COPY`; role de escrita = a mesma de `query_logs`) | `logged_at timestamptz, source varchar(40), node_id char(26) NULL, level varchar(8), target varchar(60), message text, fields jsonb` — particionada por dia | B12, C24 |
| `zone_transfers` (gateway escreve as entradas `target = "xfr"`) | `id, zone_id NULL, zone_name, kind (axfr\|ixfr\|notify\|sync\|nats), node_id NULL, peer, from_serial, to_serial, duration_ms, status (ok\|running\|refused\|failed\|noop), message, created_at` | B12, C31 |
| `pg_notify('magicdns_zone_changed')` | payload ganha `"removed_clusters": ["…"]` quando o vínculo de clusters encolhe | B2, C2 |
| `pg_notify('magicdns_node_config_changed')` | `{"node_ids": ["…"] \| null, "revision": n}` (`null` = todos) | B3, C6 |
| HTTP interno `POST /internal/v1/nodes/{id}/heartbeat` | corpo ganha opcionais `metrics` (objeto = `NodeMetrics`), `alerts[]` (= `NodeAlert`), `config_revision`, `filter_revision`, `filter_warnings[]` | B1, C11 |
| HTTP interno `POST /internal/v1/zones/{zone_id}/update` | corpo `{node_id, key_name, client_ip, prerequisites[], ops[]}` (mesmos nomes do proto, enums em minúsculas sem prefixo `KIND_`); resposta 200 `{rcode, serial, message}`; 404 zona; 422 corpo inválido | B4, C3 |
| HTTP interno `POST /internal/v1/nats/authorize` | `{node_id}` → `{allowed: bool, cluster_id}` (o gateway pode responder direto de `gw_v1_nodes`; a rota só existe se B optar por não ler a view) | B2 |

NATS (docs/07 §4 é atualizado por B):

- `magicdns.zone.delta` — só zonas sem restrição de cluster.
- `magicdns.cluster.{cluster_id}.zone.delta` — zonas vinculadas àquele cluster (uma publicação por cluster).
- `magicdns.node.{node_id}.command`, `magicdns.filter.updated`, `magicdns.views.updated` — inalterados.
- `magicdns.config.updated` — `ConfigUpdated`; o nó compara com a sua revisão e chama `GetNodeConfig`.
- Permissão de assinatura **por nó** (B2): `magicdns.zone.delta`, `magicdns.filter.updated`, `magicdns.views.updated`,
  `magicdns.config.updated`, `magicdns.cluster.{cluster do nó}.>`, `magicdns.node.{id do nó}.>`; publicação negada.

Além do proto e do TOML, o passo 0 cria `magicdns-server/src/runtime.rs`: `Runtime` (snapshot imutável com as seções
`acl`, `rrl`, `recursion`, `listen`, `hardening`, `edns`, `logging`, `transfer`) em `ArcSwap<Runtime>`, montado só do
TOML. A lê o `Runtime` nos pontos de uso; B passa a recompô-lo com a `NodeConfig` (B3) e no `reload` (B7).

---

## 3. Workstream A — protocolo DNS e resolvedor (Rust)

Arquivos: `magicdns-core/crates/{magic-dns-core,magic-dns-resolver,magic-dns-filter}/**`,
`magicdns-server/src/{server,udp,xfr,views,acl,rrl,filter,doh,doq,tls}.rs`, novos `update.rs`, `journal.rs`,
`rpz.rs`, `fuzz/`. Skills: `rust-pro`, `rust-async-patterns`, `network-engineer`.

### A1 — Curingas RFC 4592 com DNSSEC

- No caminho de NXDOMAIN autoritativo (`resolve.rs`, hoje `shortcut: no wildcard synthesis`): achar o *closest
  encloser* (CE) do QNAME na zona; se existe `*.<CE>`: tipo pedido presente → resposta com **owner = QNAME** e os
  RDATAs do curinga; CNAME no curinga → sintetiza o CNAME e segue o alvo como hoje; nome curinga sem o tipo → NODATA
  (NOERROR + SOA). ALIAS em curinga é achatado como em nome exato.
- Não se aplica: quando o QNAME existe (inclusive como *empty non-terminal*), abaixo de corte de delegação, nem
  quando há nome mais próximo que o pai do curinga (RFC 4592 §2.2.2 e §3.3). `*` só vale como rótulo mais à esquerda.
- DNSSEC: resposta positiva leva o RRSIG do RRset curinga (campo *Labels* já exclui o `*`; B11 confere no assinador)
  mais a prova NSEC/NSEC3 de que o *next closer name* não existe; NODATA de curinga leva o NSEC/NSEC3 do curinga e a
  mesma prova. NSEC3 com opt-out segue o que já existe para NXDOMAIN.
- Aceite: (1) `a.b.zona A` casa `*.zona` e não casa quando `b.zona` existe; (2) ENT bloqueia o curinga; (3) com
  DNSSEC, `delv`/hickory validam resposta positiva e NODATA (NSEC e NSEC3); (4) curinga não vaza para zona delegada;
  (5) teste diferencial contra BIND com a mesma zona; (6) alvo do fuzz de respostas cobre o caminho novo.

### A2 — IXFR incremental como primário e secundário (Q2)

- **Diário** (`journal.rs`, sub-DB LMDB `journal`): chave `zone_id | view u16 | from_serial u64 BE`, valor
  `{to_serial, removed[], added[]}` (RRs em wire). Gravado dentro de `Store` na mesma transação que troca a zona:
  delta aplicado → entrada direta; snapshot que substitui zona existente → diff antigo×novo (inclui RRSIG/NSEC*);
  IXFR recebido como secundário → as próprias sequências. Poda por zona: `transfer.journal_revisions` (50) e
  `transfer.journal_max_bytes` (8 MiB); diff maior que o limite ou zona nova → diário da zona zerado.
- **Primário**: IXFR(serial S) com as mesmas ACL/TSIG do AXFR. `S ≥ atual` (aritmética de serial RFC 1982) → um SOA;
  cadeia `S → atual` completa no diário → formato incremental RFC 1995 §4 (uma sequência por revisão, sem condensar);
  senão → zona completa (formato AXFR). Em UDP: incremental se couber no payload EDNS do cliente, senão só o SOA
  (cliente refaz em TCP). `transfer.ixfr = false` → sempre zona completa.
- **Secundário**: no refresh/NOTIFY com serial conhecido pede IXFR em TCP; resposta incremental é aplicada de forma
  atômica; resposta em formato AXFR é tratada como AXFR; um SOA = em dia. Erro de protocolo, RCODE ≠ NOERROR,
  remoção de RR inexistente ou serial final diferente do anunciado → **AXFR imediato** (sem esperar o retry).
  `transfer.weekly_full_axfr` força AXFR no primeiro refresh de domingo após 03:00 UTC.
- Cada transferência (entrada e saída) emite evento `xfr` (API `logs::xfr_event` de B12) com zona, tipo, par, seriais,
  duração e status.
- Aceite: (1) secundário magic-dnsd recebe só o diff (contagem de RRs na resposta) e serve o serial novo; (2) com o
  diário truncado o primário responde zona completa e o secundário converge; (3) IXFR de/para BIND 9 em container
  (teste de contrato, CI de C18); (4) zona assinada: o diff inclui RRSIG/NSEC e a zona valida no secundário;
  (5) UDP com diff grande devolve só o SOA; (6) TSIG errado → NOTAUTH, sem transferência.

### A3 — RFC 2136 no nó, encaminhado ao Control Plane (Q3)

- `update.rs`: opcode UPDATE (5) em UDP, TCP e DoT (DoH/DoQ respondem NOTIMP). Decodificação com `hickory-proto`
  (fora do hot path). Ordem das checagens: ACL `deny` → mensagem ≤ 64 KiB e ≤ 1.000 RRs (senão FORMERR) → seção Zone
  com exatamente um nome que seja zona **nativa** servida na view do cliente (senão NOTAUTH; zona slave/forward/stub
  → REFUSED) → TSIG presente (senão REFUSED) → chave em `ZoneSnapshot.update.grants` (senão NOTAUTH + BADKEY) →
  assinatura e tempo (BADSIG/BADTIME) → cada RR dentro de `types`/`name_suffix` da concessão e dentro da zona
  (senão REFUSED/NOTZONE) → limite de 20 UPDATEs/s por chave (REFUSED).
- Converte pré-requisitos e operações em `ForwardUpdateRequest` (P4) e chama o gateway (prazo 5 s). O nó **não**
  aplica nada localmente: a mudança volta pelo delta normal. Gateway inalcançável/prazo → SERVFAIL. A resposta ao
  cliente repete o `rcode` devolvido e é assinada com a mesma chave TSIG. Incrementa `Counters.updates`.
- Aceite: (1) `nsupdate -y` adiciona e remove RR e o nó passa a servir a mudança (E2E de B13); (2) chave fora da
  concessão → NOTAUTH; sem TSIG → REFUSED; tipo fora de `types` → REFUSED; (3) pré-requisito falho devolve o RCODE
  do Control Plane (NXRRSET, YXRRSET, YXDOMAIN, NXDOMAIN); (4) gateway fora → SERVFAIL e consultas normais seguem
  respondidas; (5) alvo de fuzz para o decodificador de UPDATE.

### A4 — Patricia/Radix para CIDRs (Q4)

- `magic-dns-filter/src/cidr.rs`: `CidrTrie<T>` — trie binária com compressão de caminho, uma árvore de 32 bits e
  uma de 128 bits (IPv4 mapeado em IPv6 normalizado para IPv4), imutável após construída (troca por `ArcSwap`).
  API: `insert(Cidr, T)`, `longest(ip) -> Option<&T>`, `for_each_match(ip, f)` (todos os prefixos que contêm o IP,
  do mais curto ao mais longo) e `contains(ip)`.
- Usos (substituem as varreduras lineares, **sem mudar a semântica**): ACL allow/deny (`deny` continua vencendo),
  `recursion.allow`, `rrl.exempt`, concessões de transferência, CIDRs de políticas de filtragem e views (valor =
  índice de prioridade; vence o **menor** índice entre os prefixos que casam, como na varredura atual).
- Blocklists continuam em vetor ordenado de hashes. Docs: `02` §5 (motor de filtragem) e `03` (linha `filter_blob` e
  §"Lookup Unificado IPv4/IPv6") passam a dizer "domínios: vetor ordenado de hashes de rótulos invertidos; CIDRs:
  Patricia de 32/128 bits".
- Aceite: (1) teste de propriedade: `CidrTrie` ≡ varredura linear para CIDRs/IPs aleatórios v4 e v6 (ACL, views e
  políticas); (2) benchmark `criterion`: lookup com 10.000 CIDRs < 150 ns; (3) cenário 1 do benchmark sem regressão
  (> 3%).

### A5 — Views com herança opcional (Q13)

- `views.rs`: cada view guarda `isolated` (P2), persistido no blob LMDB `views` (blob antigo = `false`). Se a view
  escolhida não tem zona que cubra o QNAME: `isolated = false` → cai na `default` (hoje); `isolated = true` → trata
  como "sem zona local" (recursão se o cliente pode recursar; senão REFUSED). AXFR/IXFR, NOTIFY e UPDATE nunca caem
  para a `default` em view isolada.
- Aceite: mesma consulta de um cliente da view isolada → REFUSED/recursão; após desligar `isolated` (delta de
  views) → resposta da `default`, sem reinício.

### A6 — Upstream DoQ e DoH/3, reuso de conexão (Q9)

- `upstream.rs`: `quic://IP[:853]@hostname` (RFC 9250, mesma forma do `tls://`) e `h3://host[:443]/caminho`
  (RFC 8484 sobre HTTP/3; host resolvido como no `https://` atual). Sem dependência nova: `quinn`/`h3` já estão na
  árvore para o lado servidor.
- **Pool por destino** para `tls://`, `https://`, `quic://` e `h3://`: até 2 conexões, multiplexadas (DoT com IDs
  fora de ordem, streams HTTP/2/3, um stream QUIC por consulta), ociosidade de 30 s, reconexão com backoff
  exponencial (100 ms → 5 s), 0-RTT desligado. Pin SPKI opcional por destino (A14).
- Expõe `Resolver::upstream_health() -> Vec<(destino, falhas consecutivas, último erro, RTT)>` para os alertas de B1.
- Aceite: (1) forwarder resolve por `quic://` e `h3://` contra servidores em processo (infra dos
  `transport_tests`); zona stub continua só com UDP/TCP (docs/09) — encaminhamento cifrado fica nos upstreams; (2) 100 consultas seguidas = 1 handshake por destino em DoT, DoH, DoQ e H3; (3) queda da
  conexão no meio → próxima consulta reconecta sem erro para o cliente; (4) `Target::parse` recusa formas inválidas.

### A7 — Root hints IPv6 e recursão só-IPv6

- `ROOT_HINTS_V6` (13 endereços) embutidos; `root_hints` vazio = v4 + v6. `recursion.address_family`:
  `auto` (sonda v4 e v6 na partida e a cada 5 min, consulta `. NS` com prazo de 1 s; família sem alcance sai da
  ordenação), `ipv4`, `ipv6` (nunca usa v4; busca AAAA dos NS sem glue v6).
- Aceite: hierarquia de teste só em `::1` resolve com `ipv6` e com `auto`; host sem IPv6 em `auto` não paga timeout
  além da primeira sonda; DNS64 inalterado.

### A8 — Cache negativo e prefetch configuráveis

- TTL negativo = `min(SOA.minimum, TTL do SOA, negative_ttl_max_secs)`; TTL positivo limitado a
  `[cache_min_ttl_secs, cache_max_ttl_secs]`; `prefetch = false` desliga a renovação; `prefetch_percent` (50–99)
  substitui o 90% fixo. Aplicados no `reload`/`NodeConfig` sem reinício (só `cache_entries` exige reinício).
- Aceite: testes unitários dos quatro limites e do limiar de prefetch.

### A9 — Respostas no query log

- Com `telemetry.answers = true` o evento leva uma cópia truncada (≤ 512 bytes) da resposta; a thread de telemetria
  extrai até 8 RDATAs da seção answer em texto (`QueryLog.answers`) — nada de parsing no hot path. Bloqueio com
  resposta sintética registra o que foi enviado (`0.0.0.0`, `::`); NXDOMAIN/REFUSED → vazio. `ede_code` quando A13
  anexar EDE. `telemetry.sample_percent` e `query_log_level` (`errors_and_blocks` = só RCODE ≠ NOERROR, bloqueadas e
  reescritas) filtram antes da fila. `StreamQueryLogs` local também mostra as respostas.
- Aceite: consulta A com 2 endereços → `answers = [ip1, ip2]`; CNAME + A → 2 entradas; cenário 1 do benchmark com
  `answers = true` perde ≤ 3% de QPS.

### A10 — Pontos de instrumentação

- Incrementar `Counters.dot/doh/doq/rrl_limited/dnssec_bogus/updates` nas origens e chamar
  `stats::record_latency(us)` (API de B7) onde hoje se mede a latência do query log. Sem lógica própria.

### A11 — Zona de catálogo (RFC 9432) servida pelo nó

- `type = "catalog"`: armazenada e transferida como nativa (AXFR/IXFR/NOTIFY/TSIG). Consulta comum a nomes da zona
  de catálogo vinda de fora de `transfer.allow` → REFUSED (RFC 9432 §7). Nunca assinada. Conteúdo vem pronto do
  Control Plane (C7).
- Aceite: BIND 9.18+ com `catalog-zones` como secundário do nó cria e remove zonas-membro sozinho (teste de
  contrato); consulta de cliente comum → REFUSED.

### A12 — Zona RPZ exportada do bundle (Q7)

- O JSON do bundle (docs/10 §3, atualizado por C8) ganha `rpz_export: {zone, tsig: {name, algorithm, secret},
  allow: [cidr], also_notify: [ip:porta]}` (ausente = desligado). Com ele, `rpz.rs` serve a zona `zone` por AXFR em
  TCP (TSIG **obrigatório**; IXFR recebe a zona completa), serial do SOA = revisão do bundle, NOTIFY a `also_notify`
  a cada revisão. Só então o nó guarda o texto normalizado das blocklists (`<storage>/rpz/<id>.zst`), pois o motor
  só mantém hashes; a zona é gerada em fluxo, sem materializar em memória.
- Mapeamento (escopo: regras globais + política *catch-all*; política com seletor de cliente é pulada com aviso em
  `FilterStats.warnings`): bloqueio `nxdomain` → `d CNAME .` e `*.d CNAME .`; `nodata` → `CNAME *.`; `zero_ip` →
  `A 0.0.0.0` + `AAAA ::`; `custom_ip` → A/AAAA informados; `refused` → `CNAME .` + aviso; allow → `CNAME
  rpz-passthru.`; reescrita/Safe Search → `CNAME alvo.` ou A/AAAA; regex → pulada com aviso.
- Aceite: BIND 9 (`response-policy` + zona secundária) e PowerDNS Recursor (`rpzPrimary`) em container bloqueiam um
  domínio do bundle e liberam o da allowlist; nova revisão chega por NOTIFY em ≤ 10 s; AXFR sem TSIG → REFUSED.

### A13 — EDNS, endurecimento e RRL (cartões do mock, §6.3 M-CFG-RES/SEG)

| Chave (`Runtime`) | Comportamento | Aceite |
|---|---|---|
| `edns.udp_payload_size` | tamanho anunciado e teto de resposta UDP (512–4096) | resposta maior → TC |
| `edns.nsid` | opção NSID (RFC 5001) quando pedida; `{name}` = nome do nó | `dig +nsid` |
| `edns.cookies` | DNS Cookies de servidor (RFC 7873/9018); cookie inválido em UDP → BADCOOKIE; não exige cookie | `dig +cookie` duas vezes |
| `edns.extended_errors` | EDE (RFC 8914) em SERVFAIL de validação (6/7/9…), bloqueio (15 Blocked / 17 Filtered), stale (3), RRL não | `dig` mostra EDE |
| `edns.client_subnet` | ECS (RFC 7871) só ao **encaminhar**: /24 e /56 do cliente; cache separado por escopo devolvido | upstream de teste recebe ECS |
| `hardening.hide_version` | `version.bind`/`hostname.bind`/`id.server` CH TXT → REFUSED | — |
| `hardening.minimal_responses` | omite authority/additional não exigidos (mantém glue de referral e SOA negativo) | diferencial com BIND `minimal-responses yes` |
| `hardening.refuse_any` | ANY → HINFO `RFC8482` (hoje: comportamento atual quando `false`) | — |
| `hardening.require_tsig_for_transfer` | AXFR/IXFR sem TSIG → REFUSED mesmo com IP liberado | — |
| `hardening.max_tcp_connections` | teto global de conexões TCP/DoT | conexão extra é recusada |
| `rrl.errors_per_second`, `window_secs`, `log_only` | balde próprio para NXDOMAIN/SERVFAIL/REFUSED; janela configurável; `log_only` só conta (`rrl_limited`) | testes do `rrl.rs` |

### A14 — Recursão (cartões M-CFG-RES)

| Chave | Comportamento | Aceite |
|---|---|---|
| `recursion.mode` | `recursive`; `forward_first` (encaminha, cai para iterativo se todos falharem); `forward_only` | três modos na hierarquia de teste |
| `aggressive_nsec` | RFC 8198: NXDOMAIN/NODATA sintetizados de NSEC validado em cache (só NSEC) | 2ª consulta não sai para a rede |
| `case_randomization` | 0x20 no QNAME enviado; resposta com caixa diferente é descartada (retry em TCP) | — |
| `max_inflight_per_client` | resoluções simultâneas por IP; excedente → REFUSED | — |
| `negative_trust_anchors` | sufixos sem validação DNSSEC (RFC 7646) | zona bogus sob NTA responde |
| `rebinding_protection` | descarta A/AAAA privados (RFC 1918/4193, loopback, link-local) vindos de upstream para nomes fora de zonas locais/forward → NXDOMAIN + EDE | — |
| `strict_tls`, `UpstreamDef.spki_pin` | sem fallback para texto claro; handshake só vale se o SPKI casar | pin errado → destino marcado como falho |
| âncora de confiança | RFC 5011: acompanha `DNSKEY .` (hold-down 30 dias), estado em LMDB `meta` | teste com relógio simulado |

### A15 — Transportes (cartões M-CFG-TLS)

| Chave | Comportamento |
|---|---|
| `tls.min_version` | TLS 1.2 ou 1.3 em DoT/DoH (DoQ é sempre 1.3) |
| `tls.tcp_idle_secs` | fecha conexão ociosa e anuncia `edns-tcp-keepalive` (RFC 7828) |
| `tls.edns_padding` | Padding (RFC 7830) em blocos de 468 bytes (RFC 8467) nas respostas cifradas |
| `tls.session_resumption` | tickets TLS ligados/desligados |
| `tls.doq_zero_rtt` | aceita 0-RTT em DoQ só para consultas (nunca UPDATE/XFR) |
| `tls.doh_http3`, `doh_trusted_proxies` | liga/desliga o listener H3; `X-Forwarded-For` só vale vindo desses IPs; GET e POST sempre aceitos |
| `tls.xot`, `xot_mutual_tls` | RFC 9103: AXFR/IXFR na porta DoT (ALPN `dot`); como secundário, `masters` aceita `tls://IP@hostname`; mTLS exige certificado de cliente da CA interna |
| `tls.ddr` | RFC 9462: responde `_dns.resolver.arpa SVCB` com os transportes cifrados ativos do nó |

Aceite comum: um teste de transporte por linha (liga/desliga), e XoT validado contra BIND 9.18+ em container.

---

## 4. Workstream B — operação, sync, gateway, NATS, CLI e TUI (Rust)

Arquivos: `magicdns-core/crates/{magic-dns-gateway,magic-dns-cli,magic-dns-tui}/**`,
`magicdns-server/src/{main,config,runtime,sync,admin,telemetry,metrics,stats,identity,dnstap}.rs`, novos
`remote_config.rs`, `alerts.rs`, `logs.rs`, `magicdns-server/tests/`, `magicdns-core/process/`, `deploy/dev/`,
`deploy/helm/magicdns/templates/nats.yaml`, `deploy/benchmarks/`, docs `07`, `11` (lado Rust) e `15`.

### B1 — Heartbeat com métricas e alertas locais

- Amostrador a cada 5 s: CPU e RSS do processo (`/proc/self/stat`, `statm`; fora do Linux = 0), descritores abertos,
  QPS total/v4/v6 (janela de 10 s), p50/p99 (histograma de B7, 60 s), `drop_percent`, backend de IO, capacidade do
  cache, % bloqueadas, acumulados de RRL/bogus/REFUSED → `NodeMetrics`.
- `alerts.rs` avalia a cada 10 s e mantém a lista de `NodeAlert` ativos: `sync_lag` (último `CheckState` bem-sucedido
  há mais de `alerts.sync_lag_secs`, *warn*), `gateway_unreachable` (3 falhas seguidas, *crit*), `upstream_down`
  (A6: `upstream_failures` falhas seguidas num destino = *warn*; todos = *crit*), `tls_cert_expiring`
  (< `cert_expiry_days` = *warn*; < 3 dias = *crit*), `key_expiring` (RRSIG mais próximo de expirar de uma zona
  servida < 3 dias, *warn*; expirado, *crit*), `cache_exhausted` (≥ `cache_exhaustion_percent` da capacidade por
  5 min, *warn*).
- Heartbeat (P6) leva `metrics`, `alerts`, `config_revision`, `filter_revision`, `filter_warnings`; o gateway repassa
  como JSON (§2.7). `StatusResponse` leva os mesmos dados para CLI/TUI.
- Aceite: heartbeat de nó real grava CPU/RAM/sockets/QPS em `nodes.metrics`; derrubar o forwarder gera
  `upstream_down` no `status` local e incidente no Control Plane (C11) em ≤ 30 s; daemons antigos (sem os campos)
  continuam aceitos.

### B2 — Entrega por cluster, permissões por nó e revogação no NATS (Q10 + pendências da Onda 3)

- **Visibilidade** (gateway): zona visível ao nó se não tem linha em `gw_v1_zone_clusters` ou se o `cluster_id` do nó
  está nela (nó sem cluster vê só as zonas "todos"). Aplicada em `CheckState` (zona presente no nó e não visível →
  `SYNC_ACTION_DELETE`), `StreamZoneSnapshot`, `StreamZoneDeltas` (`PERMISSION_DENIED`) e `ForwardUpdate`.
- **Publicação**: zona sem restrição → `magicdns.zone.delta`; restrita → uma publicação em
  `magicdns.cluster.{id}.zone.delta` por cluster vinculado; `removed_clusters` no NOTIFY → `ZoneDelta{deleted}` nos
  subjects dos clusters removidos. O nó assina o subject global e o do seu cluster (de `HeartbeatResponse.cluster_id`;
  mudou → reassina e roda `CheckState`).
- **Permissões e revogação** (⚠ confirmar §8-1): *auth callout* do NATS (≥ 2.10). O gateway responde em
  `$SYS.REQ.USER.AUTH`: valida a cadeia do certificado de cliente (CN = `node_id`) contra `gw_v1_nodes`; nó
  inexistente, isolado ou removido → negado; senão emite JWT de usuário com as permissões do §2.7 e validade de
  **300 s** (o servidor encerra a conexão ao expirar e o nó reautentica). Isolar um nó o tira do NATS em ≤ 5 min
  (o gRPC já corta em ≤ 15 s). Ajustar `deploy/dev/nats/nats.conf`, Helm e docs `07` §4 / `15`.
- Aceite: (1) E2E com 2 clusters: zona restrita ao cluster B não chega ao nó do cluster A (nem por NATS nem por
  `CheckState`) e some dele quando o vínculo muda; (2) nó tentando assinar `magicdns.node.<outro>.command` recebe
  *permissions violation*; (3) nó isolado deixa de receber deltas em ≤ 6 min e não reconecta; reativado volta;
  (4) propagação continua < 500 ms.

### B3 — Distribuição de configuração do nó (Q12)

- Gateway: `GetNodeConfig` lê `gw_v1_node_config` e converte o JSON em `NodeConfig` (chave desconhecida é ignorada;
  seção ausente fica ausente); `CheckStateResponse.config_revision`; `LISTEN magicdns_node_config_changed` →
  `magicdns.config.updated`.
- Nó (`remote_config.rs`): revisão diferente da aplicada (por `CheckState` ou NATS) → `GetNodeConfig` → valida tudo
  (CIDRs, faixas, endereços de escuta); inválida → rejeita a revisão inteira, mantém a anterior e gera log `ERROR`;
  válida → grava os bytes proto em LMDB `meta["node_config"]`, recompõe o `Runtime` (TOML + seções presentes) e
  troca por `ArcSwap`; listeners DoT/DoH/DoQ são abertos/fechados pela diferença.
- **Fallback**: na partida o nó usa o TOML sobreposto pela última `NodeConfig` em cache
  (`config_source = control_plane_cached`) — funciona com o Control Plane fora. `[sync] remote_config = false` → só
  TOML (`config_source = toml`, heartbeat com `config_revision = 0`). Nunca remotos: `[server]`, `[storage]`,
  `[sync]`, `[admin]`, `[metrics]`, `[dnstap]`.
- Aceite: mudar a ACL na Web bloqueia o cliente no nó em ≤ 5 s sem reinício; nó reiniciado com o gateway fora mantém
  a ACL; revisão inválida não é aplicada e a Web mostra a revisão antiga (C6); `remote_config = false` ignora tudo.

### B4 — `ForwardUpdate` no gateway (Q3)

- Confere nó ativo e zona visível (B2), repassa a `POST /internal/v1/zones/{zone_id}/update` (HMAC, prazo 4 s) e
  devolve `{rcode, serial, message}`; erro HTTP/prazo → `rcode = SERVFAIL`. Sem retry.
- Aceite: coberto pelo E2E de A3; nó isolado → `PERMISSION_DENIED`.

### B5 — Sink de telemetria com respostas

- `COPY query_logs` passa a incluir `answers` (literal de array, com escape) e `ede_code`. Lotes de nós antigos
  (sem os campos) gravam `NULL`. Ordem de implantação: migration de C10 antes do gateway novo.
- Aceite: teste do sink com `answers` contendo aspas, vírgula e barra invertida.

### B6 — Sink TimescaleDB (Q8)

- `TimescaleSink` (mesmo `QueryLogSink`): `MAGICDNS_GATEWAY_QUERY_LOG_SINK=postgres|timescale` e
  `MAGICDNS_GATEWAY_TIMESCALE_URL`. Mesmo `COPY`; o `pg_notify` do live tail continua no PostgreSQL principal.
  Esquema da hypertable é criado por C9.
- Aceite: suíte de contrato única do `QueryLogSink` rodando contra PostgreSQL e contra `timescale/timescaledb`
  (tag fixada) em container; job de CI em C18.

### B7 — Admin: `reload`, `zone dump`, listagem por view e histograma de latência

- `Reload` (e `SIGHUP`): relê o TOML, valida, recompõe o `Runtime` (com a `NodeConfig` em cache), recarrega arquivos
  de certificado; devolve `applied` e `restart_required` (`server.*`, `storage.*`, `recursion.cache_entries`,
  `admin.*`). TOML inválido → `ok = false`, nada muda. `process/magic-dnsd-reload` passa a usar este RPC.
- `ZoneDump`: zona de uma view em texto BIND (`$ORIGIN`/`$TTL`, SOA primeiro, RRsets em ordem canônica, com
  RRSIG/NSEC* se assinada), em blocos ≤ 64 KiB.
- `ListZones` filtra por nome de view e devolve `view_name`/`type`; `ListRecords` e `DiagTrace` passam a respeitar a
  view (pendência do docs/06, Onda 10).
- `stats.rs`: histograma lock-free de latência (escala log, 1 µs–10 s) com `record_latency(us)`; `/metrics` expõe
  `magicdns_query_duration_seconds` (buckets 50 µs, 100 µs, 250 µs, 500 µs, 1 ms, 2,5 ms, 5 ms, 10 ms, 25 ms, 50 ms,
  100 ms, 250 ms, 500 ms, 1 s) e os contadores novos; p50/p99 alimentam `NodeMetrics`.
- Aceite: `reload` com ACL nova vale sem derrubar consultas em andamento; `zone dump` é reimportável pelo
  `zone import` com diff vazio; p99 do histograma bate (±1 bucket) com latências injetadas em teste.

### B8 — TUI conforme o wireframe (docs/04 §3)

- **Overview (§3.2)**: cabeçalho `estado | versão | nó (papel/cluster) | QPS | Cache % | RAM`; trilho esquerdo com
  as abas e `CPU`, `IO`, `v4`, `v6`, `Blk %`; painel **Alertas ativos** (local: `StatusResponse.alerts`; remoto:
  incidentes abertos); painel **Replicação do cluster** (`links`: barra 100% = ok, parcial = lagging, `ERR`, com lag,
  serial e detalhe); sparkline de QPS com duas séries (IPv4/IPv6); rodapé `p50 | p99 | Drop`.
- **Navegação**: `Tab`/`Shift+Tab` alternam painéis da aba; `/` abre busca regex instantânea em Zonas, Replicação,
  Falhas, Logs e Filtros (regex inválida = prompt em vermelho, sem filtrar); `Esc` limpa o filtro ou fecha o modal;
  `Enter` numa linha de log abre o inspetor (todos os campos, `answers`, regra); `b`/`e` nos logs (só bloqueadas/só
  erros); `F2` = ACK do alerta selecionado (modo remoto; no local mostra a dica "use --remote").
- < 80 colunas esconde replicação e sparkline (já existe o caminho); cores 16/256 preservadas.
- Aceite: testes de render com `TestBackend` para Overview (120×30 e 70×24), busca e inspetor; alerta local aparece
  ao simular `upstream_down`.

### B9 — CLI: flags e comandos que faltam (docs/04 §2)

| Comando / flag | Comportamento |
|---|---|
| `--verbose` / `-v` (`-vv`) | log de depuração em stderr (alvo, tempo de cada chamada; `-vv` inclui corpos) |
| `--node <nome>` | modo remoto: nó alvo de `status`, `cache stats/flush`, `sync force/status`, `filter stats`; no modo local, nome diferente do nó local → erro 2 com a dica `--remote` |
| `health check [--all-nodes]` | local: listeners, gateway, NATS, LMDB, certificado e alertas → 0 ou 4; `--all-nodes` (remoto): tabela de `GET /health/nodes` (C16), 4 se algum nó não estiver online/sincronizado |
| `zone list --view <nome>` | local: `ListZonesRequest.view`; remoto: `filter[view]` |
| `zone add <nome> --type native\|master\|slave\|forward\|stub [--dnssec] [--view] [--masters] [--forwarders] [--transfer-allow] [--tsig] [--clusters]` | remoto; `master` exige `--transfer-allow` (Q1) |
| `zone dump <zona> [--view]`, `reload` | locais (B7) |
| `filter blocklist update --all \| <id>` | remoto: `POST /filtering/blocklists/refresh` ou `/{id}/refresh` |
| `filter rule add --action allow\|deny\|rewrite --type exact\|wildcard\|regex <padrão> [--target] [--policy]` | remoto: `POST /filtering/rules` |
| `cache flush [--domain\|--all]` com `--remote --node` | `POST /nodes/{node}/cache/flush` |
| `node isolate <nome> --reason "<texto>"` | remoto: corpo `{reason}` (Q6) |

Aceite: testes de parsing (`clap`) de cada forma, completions regeneradas, códigos de saída 0–4 mantidos; cada
comando remoto testado contra um servidor HTTP falso.

### B10 — Modo remoto da TUI e Incident Center (Q11)

- `magic-dns-tui --remote <url> --token <t> [--node <nome>]`: mesmas seis abas alimentadas pela API v1 (polling de
  2 s; logs por `GET /logs?since=` a cada 1 s): Overview (`GET /overview`, C16), Zonas, Replicação
  (`GET /sync/status`), Falhas (`GET /incidents`; `Enter` = timeline; `F2` = `POST /incidents/{id}/ack`), Logs,
  Filtros. 401/403 → faixa de erro com a habilidade que falta; reconexão automática.
- Modo local: aba Falhas lista os `NodeAlert` do próprio nó (somente leitura).
- Aceite: contra servidor falso, `F2` envia o ACK e a linha muda de estado; token sem `incidents:write` mostra o
  erro sem sair.

### B11 — Assinador DNSSEC: itens do mock (M-CFG-DNSSEC)

- Lê a política por zona de `gw_v1_zone_dnssec_policy(zone_id, signature_validity_days, resign_before_days,
  dnskey_ttl, publish_cds)` (C35) em vez das constantes; assina com ECDSAP384SHA384 (14) e RSASHA256 (8, ≥ 2048
  bits) além de 13/15; modelo CSK (uma chave 257 assina tudo); publica CDS/CDNSKEY no apex (RFC 7344/8078) quando
  `publish_cds`; aposenta a ZSK antiga só após o maior TTL da zona (pendência do docs/06); confere *Labels* de
  RRSIG de curinga (A1).
- HSM/PKCS#11 e "KSK offline" (⚠ confirmar §8-5): chave com `storage = pkcs11` é usada via módulo/slot configurados
  no gateway; sem aprovação, o campo fica só-leitura na UI ("Banco do MagicDNS (cifrado)").
- Aceite: zona assinada com 14 e com 8 valida no hickory; CDS/CDNSKEY presentes e assinados pela KSK; validade e
  reassinatura seguem a política.

### B12 — Logs do daemon/gateway e registro de transferências (M-LOGS, M-REPL)

- Nó (`logs.rs`): camada `tracing` → fila limitada (4.096, drop-oldest) → lotes de até 500 a cada 2 s em
  `PushNodeLogs`; nível mínimo `logging.system_log_level`; teto de 200 linhas/s. `logs::xfr_event(...)` gera a
  entrada `target = "xfr"` usada por A2/A12.
- Gateway: grava em `system_logs` os lotes dos nós (`source = node`, com `node_id`) e os próprios (`source =
  gateway`); entradas `xfr` também viram linha em `zone_transfers`; `pg_notify('magicdns_system_logs',
  '{"count": n, "max_level": "…"}')` por lote para o ao-vivo (C24).
- Aceite: `ERROR` do nó aparece em `system_logs` em ≤ 5 s; uma transferência IXFR gera uma linha em
  `zone_transfers`; gateway fora → o nó descarta e conta em `dropped`, sem bloquear.

### B13 — E2E gateway + NATS e benchmarks pelo caminho real

- `magicdns-server/tests/e2e_sync.rs` (roda com `MAGICDNS_E2E=1`) + `deploy/dev/e2e/compose.yaml`: PostgreSQL,
  NATS (auth callout), Laravel migrado, gateway e 2 nós em 2 clusters. Asserções: zona criada → resposta em ≤ 5 s;
  B2 (cluster, permissões, isolamento); B3 (config aplicada); A3 (UPDATE de ponta a ponta); A2 (IXFR entre os nós).
- Benchmark **cenário 4** pelo caminho real: `php artisan magicdns:bench:storm` (C18) publica 1.000 revisões/min
  pelo `PublishZoneAction` → gateway → NATS → nó, com 50k QPS de `dnsperf`; reporta perdas, latência e propagação
  p50/p99. **Cenário 2** iterativo: hierarquia local raiz → TLD → autoritativo em containers BIND, com
  magic-dnsd/BIND/Recursor em recursão completa (sem `forwarders`). Atualizar `README.md` (remover o desvio do
  cenário 4) e `RESULTS.md`.
- Aceite: E2E verde no CI (C18); `RESULTS.md` com os cenários 2 e 4 novos.

---

## 5. Workstream C — backend Laravel, drivers, API, CI e instalação

Arquivos: `magicdns-web/{app,config,database,routes,tests}/**`, `magicdns-web/Modules/*/{app,config,database,routes,tests}/**`,
`.github/workflows/`, `magicdns-core/scripts/`, `deploy/dev/drivers.compose.yaml`, docs `08`–`10`, `12`–`14`.
Skills: `laravel-expert`, `php-pro`, `postgres-best-practices`, `api-design-principles`, `laravel-security-audit`.
Toda rota Web nova tem a equivalente na API v1 quando fizer sentido para automação (listada no item); rotas Web
devolvem páginas/props Inertia consumidas por D (§6). Permissões novas entram em `Permission`/`ApiAbility`.

### 5.1 Itens das decisões e da auditoria

**C1 — `master` como apelido de nativa (Q1).** Entrada `type = master` (Web, API, CLI) é normalizada para `native`
e exige `transfer_allow` com ≥ 1 CIDR no mesmo pedido (senão 422 em `transfer_allow`). Migration converte linhas
`type = 'master'` existentes. `ZoneResource` ganha `transfer_enabled` (nativa com `transfer_allow` não vazio);
`filter[type]=master` = nativas com transferência; `native` = todas as nativas. `ZoneType::Master` fica só como
apelido de entrada. Aceite: criar `master` sem CIDR → 422; com CIDR → zona `native` que responde AXFR ao CIDR.

**C2 — Vínculo zona↔cluster e escopo exato (Q10).** Tabela `zone_clusters(zone_id, cluster_id)` (PK composta, FKs em
cascata) e view `gw_v1_zone_clusters`. `cluster_ids` (vazio = todos) na criação e em `PUT /zones/{zone}`;
`UpdateZoneClustersAction` publica revisão nova, envia `removed_clusters` no NOTIFY e apaga `node_zone_sync` dos
nós que saíram do alvo; o indicador `N/M nós` conta só os nós-alvo. Vincular zona a nó externo de cluster fora do
alvo → 422. Excluir cluster com zonas restritas a ele → 422 listando as zonas. **Escopo de equipe por cluster**:
cobre o nó cujo `cluster_id` está no escopo e a zona cujo conjunto de clusters é **não vazio e contido** nos
clusters da equipe (zona "todos os clusters" exige escopo de zona ou global). API de clusters:
`GET/POST /clusters`, `GET/PUT/DELETE /clusters/{cluster}` (`nodes:read`/`nodes:write`) e `PUT clusters/{cluster}`
na Web. Aceite: testes de política para os três casos de escopo; zona restrita não gera `node_zone_sync` fora do
alvo; API de clusters com CRUD completo.

**C3 — RFC 2136 aplicado no Control Plane (Q3).** Tabela `zone_update_grants(id, zone_id, tsig_key_id, types jsonb,
name_suffix)`, view `gw_v1_zone_update_grants`, `GET/PUT /zones/{zone}/update-grants` (Web e API; só zonas nativas;
mudar concessões publica revisão). Rota interna `POST /internal/v1/zones/{zone_id}/update` →
`ApplyDynamicUpdateAction`, numa transação com a zona travada: revalida a concessão; avalia pré-requisitos
(RFC 2136 §3.2) → RCODE; aplica as operações (§3.4) pelos validadores existentes (`RfcRecordValidator`): RR inválido
→ REFUSED com mensagem; conflitos de CNAME, remoção de SOA/NS do apex e tipos DNSSEC são ignorados como manda a RFC;
sem mudança efetiva → `NOERROR`, `serial = 0`, sem revisão; senão **uma** revisão (`PublishZoneAction`). Auditoria com
causador `tsig:<chave>`, nó e IP do cliente. Chave geral `SecuritySettings.dynamic_update_enabled` (desligada =
REFUSED). Limite de 60 UPDATEs/min por chave. Aceite: testes da action para cada pré-requisito e operação; revisão
única por UPDATE; concessão removida → REFUSED.

**C4 — View com herança opcional (Q13).** `views.inherit_default boolean default true`; `gw_v1_views.isolated =
NOT inherit_default`; campo `inherit_default` em `ViewData`, `ViewResource`, Web e API. Ignorado na `default`.
Aceite: alternar dispara o NOTIFY de views existente e o campo chega ao nó.

**C5 — Motivo do isolamento (Q6).** `IsolateNodeAction(node, ?reason ≤ 255)`: grava `nodes.isolation_reason`,
`isolated_at`, `isolated_by` (limpos ao reativar), propriedade `reason` no activity log e evento na timeline de
todo incidente aberto do nó ("Nó isolado: <motivo>"). `POST /nodes/{node}/isolate {reason?}` (Web, API) e
`incidents/{id}/node/isolate` aceitam o campo. Aceite: motivo aparece na auditoria, no recurso do nó e na timeline.

**C6 — Configuração de nós gerida pelo Control Plane (Q12).** Tabelas `node_settings(id, scope_type
global|cluster|node, scope_id, section, config jsonb, updated_by)` (única por escopo+seção; seções =
`acl|rrl|recursion|listen|hardening|edns|logging|transfer`), `named_acls(id, name, cidrs jsonb, description)` e
`node_configs(node_id, revision, config jsonb)` + view `gw_v1_node_config`. `ResolveNodeConfigAction`: por seção vale
nó > cluster > global (substituição da seção inteira, sem merge profundo); `"acl:<nome>"` é expandido; resultado
diferente → `revision = nextval`, grava e emite `magicdns_node_config_changed`. Seção sem valor em nenhum escopo fica
ausente (o nó usa o TOML). Validação = faixas dos comentários do proto (§2.1). Só nós `magic-dns`; para drivers
externos a UI mostra "não se aplica". `nodes.applied_config_revision` (do heartbeat) gera o estado **Aplicada /
Pendente / Gerida localmente (0)**. Rotas: `GET/PUT/DELETE /settings/node-config/{section}?scope=global|cluster:{id}|node:{id}`,
`GET /nodes/{node}/config`, CRUD `/acls` (Web e API; `settings.manage` global, `nodes.manage` no escopo do nó).
Excluir ACL em uso → 422. Aceite: precedência nó > cluster > global testada; alterar ACL nomeada re-resolve todos os
nós que a usam; revisão só muda quando o resultado muda.

**C7 — Zonas de catálogo RFC 9432 (Q12).** `TransferSettings`: `catalog_enabled`, `catalog_zone_name` (padrão
`catalog.magicdns.`), esquema 2. `zones.in_catalog boolean default true`. `CompileCatalogZoneAction` mantém uma zona
`type = catalog` (fora da lista comum, não editável): SOA/NS `invalid.`, `version.<cat> TXT "2"` e, por membro
(nativa, com transferência ligada, `in_catalog`, **sem restrição de cluster**), `<id>.zones.<cat> PTR <membro>.`
(`id` = ULID da zona em minúsculas). Transferência do catálogo: `TransferSettings.default_allow`/TSIG padrão e o
also-notify padrão único (`also_notify` da seção `transfer` global de C6, decisão da Onda 12). Republicada quando um
membro entra, sai ou muda, ou quando a seção `transfer` global muda. Aceite: catálogo lista exatamente os membros elegíveis;
desligar remove a zona; contrato com BIND em A11.

**C8 — RPZ nos drivers BIND9 e PowerDNS Recursor (Q7).** `CompileFilterBundleAction` inclui `rpz_export` (§A12)
quando existe nó consumidor: zona `FilteringSettings.rpz_zone_name` (padrão `rpz.magicdns.`), chave TSIG
`rpz-magicdns` criada sob demanda, `allow`/`also_notify` = endereços dos consumidores. Ambos os drivers ganham a
credencial `rpz_source_node` (um nó magic-dnsd) e, com ela, as capabilities `filtering_lists` e `filtering_rules`.
**BIND9** (nó `managed` com SSH): linha `type secondary` da zona RPZ no include gerido (`ZonesConf`), `primaries` =
nó de origem com a chave; confere por `named-checkconf -p` se `response-policy` cita a zona — faltando, aviso com o
trecho a colar (o driver nunca edita `options`); sync = `rndc retransfer` se o serial estiver atrás. **Recursor**:
REST não configura RPZ; o driver confere `GET /servers/localhost/rpzstatistics` — zona ausente = aviso com a linha
`rpzPrimary(...)` pronta; credencial `rpz_mode` (`managed` | `existing_lua` | `disabled`). Avisos do plano
(política com seletor, regex, `refused`) vão para `SyncResult.warnings`. Atualizar docs `10` §3 e `13`. Aceite:
testes de contrato em container (BIND e Recursor bloqueiam domínio do bundle; allowlist passa); sem
`rpz_source_node` as capabilities ficam desligadas.

**C9 — Repositório TimescaleDB (Q8).** `telemetry.query_log.store = env('MAGICDNS_QUERY_LOG_STORE', 'postgres')`,
conexão `timescale` (`TIMESCALE_URL`). `TimescaleQueryLogRepository` implementa todo o `QueryLogRepository` com
`time_bucket`. `php artisan magicdns:timescale:install`: extensão, hypertable `query_logs` (mesmas colunas, chunk de
1 dia), `add_retention_policy` (retenção do `TelemetrySettings`), compressão após 2 dias.
`MaintainQueryLogPartitionsJob` não faz nada nesse modo. Aceite: **um** conjunto de testes do contrato rodando
contra os dois repositórios (Timescale em container; perfil `timescale` no compose de dev e job no CI).

**C10 — Respostas nos query logs.** Migration das colunas (§2.7); `QueryLogRepository` devolve `answers` e
`ede_code` em `search`/`tail`, ganha `ingest(array $rows): int` (C15); `GET /logs`, `logs/rows` e o evento
`QueryLogsTailed` incluem os campos. Aceite: linha com `answers` chega ao live tail.

**C11 — Métricas do heartbeat e incidentes novos.** `RecordHeartbeatAction` aceita os opcionais do §2.7 → colunas
`nodes.metrics jsonb`, `alerts jsonb`, `applied_config_revision`, `filter_revision`, `filter_warnings jsonb`;
amostras em `node_health_samples(node_id, bucket 5 min, online, qps, latency_p99_us, cpu_percent, rss_bytes)`
(retenção 35 dias; alimenta disponibilidade de 30 dias). Categorias novas em `IncidentCategory` + `alert_rules`:
`upstream_down`, `cache_exhausted`, `tls_cert_expiring`, `dnssec_key_expiring`, `dnssec_resign_late`,
`tsig_rotation_due`, `config_rejected`. Origem: alertas do nó (abre por *fingerprint* `kind:node:subject`; resolve
após 2 heartbeats sem o alerta) e detectores no `RunDetectorsAction`: chave DNSSEC com rotação em < 14 d (*warn*) /
< 3 d ou vencida (*crit*); zona assinada cuja última revisão é mais velha que `validade − reassinar_antes + 1 dia`
(`dnssec_resign_late`, *crit*); certificado TLS com `not_after` < 14 d / 3 d; chave TSIG sem rotação além do limite
(`SecuritySettings.tsig_rotation_days`, padrão 180); nó com `applied_config_revision` atrás há > 5 min
(`config_rejected`). Aceite: um teste por categoria (abre, não duplica, resolve).

**C12 — Auditoria imutável.** Migration: gatilho `BEFORE UPDATE OR DELETE` (e `TRUNCATE`) em `activity_log` que
levanta exceção, exceto quando `current_setting('magicdns.audit_prune', true) = 'on'` (só a rotina de retenção liga,
dentro da transação). Encadeamento por hash (mock, "Trilha imutável"): colunas `prev_hash`, `hash` calculadas num
gatilho `BEFORE INSERT` (`sha256(prev_hash || linha canônica)`, serializado por advisory lock); `php artisan
magicdns:audit:verify` confere a cadeia; `LogSettings.audit_hash_chain` (padrão ligado) e `audit_retention_days`
(365). Aceite: `UPDATE`/`DELETE` direto falha; `verify` acusa linha adulterada com o gatilho desligado em teste.

**C13 — Avisos de sync, credenciais e modo de bloqueio.** (a) `node_zone_sync.details.warnings` e o último
`SyncResult` de filtros (`nodes.filter_sync jsonb {revision, synced_at, ok, message, warnings[]}`) expostos em
`NodeResource`, `GET /nodes/{node}` e `GET /nodes/{node}/zones`. (b) Editar nó externo: `PUT drivers/nodes/{node}`
e `PUT /nodes/{node}` (nome, endpoint, cluster, `sync_mode`, credenciais — campo secreto vazio mantém o valor);
roda `testConnection` antes de salvar (falha → 422, salvo `force`). (c) `FilteringSettings.default_block_mode`
(+ IP customizado) editável em `GET/PUT /filtering/settings`, com nova revisão do bundle. (d) Avisos de regras
ignoradas pelos nós (`nodes.filter_warnings`) em `GET /filtering/status` e nas props da tela. Aceite: testes de
cada rota; credencial secreta nunca volta na resposta.

**C14 — Seletor global de cluster (Q5).** `users.preferences jsonb` (`cluster_id`, além das chaves de C28);
`PUT /preferences`; prop compartilhada `clusterFilter {selected, options}` (só clusters visíveis ao usuário).
Overview, Query Logs, Incidentes e Topologia filtram pelos nós do cluster (`?cluster=` na URL vence a preferência).
API: `filter[cluster]` em `/logs`, `/incidents`, `/nodes`, `/overview`. Aceite: preferência persiste entre sessões;
cluster fora do escopo do usuário → 403.

**C15 — Query logs de engines externos.** `FilteringDriverInterface::fetchQueryLogs(?string $cursor, int $limit =
1000): QueryLogPage`; AdGuard (`GET /control/querylog`) e Pi-hole (`GET /api/queries`) implementam e ligam a
capability `query_logs`. `PollDriverQueryLogsJob` (a cada minuto, nós `managed`/`monitor_only`) mapeia para
`query_logs` (protocolo, origem `cache|upstream|blocked|rewrite`, latência, `answers`, regra), aplica a política de
anonimização, guarda o cursor em `nodes.query_log_cursor` e limita a 5.000 linhas/min por nó. Aceite: testes de
contrato em container (consulta feita no AdGuard/Pi-hole aparece em `GET /logs` com o nó certo, sem duplicar).

**C16 — API v1 e validadores.** `PUT /zones/{zone}` (SOA, `forwarders`, `masters`, `cluster_ids`, `in_catalog`,
`publish_mode`); `POST /zones` aceita `type` (com `master`), `dnssec`, `masters`, `forwarders`, `transfer_allow`,
`tsig_key`, `cluster_ids`, `template`; `GET /health/nodes` (nó, estado, lag máximo, zonas pendentes); `GET /overview`
(KPIs e alertas abertos; base do modo remoto da TUI); `POST /filtering/blocklists/refresh` (todas); rotas de C2,
C3, C6, C13. `DestinationValidator` aceita `quic://`, `h3://` e `tls://` (XoT em `masters`); `RfcRecordValidator`
aceita `*` só como rótulo inteiro mais à esquerda. OpenAPI e `docs/08` atualizados. Aceite: testes de feature por
rota nova; `/docs/api` lista todas.

**C17 — Overview e paleta.** Variação de 24 h em cada KPI (janela atual × mesma janela 24 h antes; `null` sem base).
Tempo real: evento `OverviewTicked` no canal privado `overview.{cluster|all}` (QPS, cache hit, bloqueadas, erros do
último segundo), emitido no máximo 1×/s pelo processo do live tail. `PaletteSearchController`: grupos novos
**Registros** (por FQDN ou por IP/prefixo no conteúdo), **Incidentes** (título/ID, abertos primeiro), **Usuários** e
**Telas**; operadores `tipo:`/`type:`, `zona:`/`zone:`, `ip:`; parâmetro `scope`; 5 itens por grupo; sempre dentro do
escopo do usuário. Aceite: busca `ip:203.0.113` devolve registros e nós; usuário de equipe não vê registro fora do
escopo.

**C18 — CI.** `ci.yml` ganha os jobs `contract` (sobe `deploy/dev/drivers.compose.yaml` com BIND9, PowerDNS Auth e
Recursor, AdGuard, Pi-hole e Timescale; roda o grupo Pest `contract` e os testes de contrato Rust de A2/A11/A12/A15
e B6) e `e2e` (B13). Rodam em `main`, `wave/**` e PRs que tocam os caminhos envolvidos. Comando de dev
`magicdns:bench:storm {--rate=1000} {--minutes=5}` para o cenário 4. Aceite: os dois jobs verdes na branch da onda.

**C19 — Script de instalação de nó.** `magicdns-core/scripts/install-node.sh` (POSIX `sh`, `shellcheck` limpo):
`--token`, `--gateway host:porta`, `--name`, `--version`, `--dry-run`. Exige root e systemd; detecta
x86_64/aarch64; baixa o tarball estático e `SHA256SUMS` de `NodeSettings.release_base_url`, confere o hash; cria
usuário/diretórios (`process/`), grava `/etc/magic-dns/magic-dnsd.toml` (gateway, nome, CA de
`GET /install/ca.pem`), roda `magic-dnsd --register <token>` e habilita o serviço. Idempotente; nunca imprime o
token. Rotas públicas `GET /install/node.sh` (texto, com a URL base embutida, **sem** token) e `GET /install/ca.pem`.
O passo 2 do wizard de drivers mostra `curl -fsSL https://<painel>/install/node.sh | sudo sh -s -- --token <T>
--gateway <gw> --name <nome>`. Aceite: script roda em container Debian e Alma contra a pilha do E2E e o nó aparece
online; segunda execução não quebra; hash errado aborta.

### 5.2 Itens do mock (Q12) — backend

Cada item abaixo é o backend das telas do §6.3; campos e ações de UI estão lá. Settings novos usam
`spatie/laravel-settings` (classes `GeneralSettings`, `SecuritySettings`, `ZoneDefaultsSettings`, `DnssecSettings`,
`TransferSettings`, `LogSettings`, `NotificationSettings`, `BackupSettings`, `NodeSettings`), todos editados por
`GET/PUT /settings/{grupo}` com `settings.manage`.

| ID | Entrega | Dados e regras | Aceite |
|---|---|---|---|
| C20 | **Assistente de instalação** | Rotas `/setup/*` só enquanto `GeneralSettings.installed = false` (depois 404); `php artisan magicdns:setup --force` reabre. Passos: requisitos (PHP ≥ 8.3, extensões, `vendor/`, build do Vite, escrita em `storage`, Redis, agendador, `dig`, HTTPS, relógio, alcance ao gateway/NATS — cada um `ok\|warn\|err` com correção sugerida), banco (**somente PostgreSQL**: testar conexão, versão ≥ 16, migrações pendentes, rodar migrações), instância (nome, URL, ambiente, tema, e-mail SMTP/sendmail + teste, forçar HTTPS, checar atualizações; **sem** telemetria de uso), administrador (nome, e-mail, senha pela política, exigir 2FA, códigos de recuperação, conta de emergência), primeiro servidor (nó magic-dnsd por token + comando do C19, ou driver externo com teste e importação de zonas, ou "depois"), padrões DNS, revisão e execução em tarefas com progresso. Modos: nova, restaurar backup (C25), migrar (importar arquivos BIND ou via driver). | Fluxo completo em teste de feature; `/setup` some após concluir; falha de requisito bloqueia |
| C21 | **SSO SAML 2.0** (⚠ §8-2) | `SsoSettings`: URL de metadados do IdP, atributo de grupos, mapa grupo→papel, `sso_required` (senha local só para a conta de emergência). Rotas `/sso/login`, `/sso/acs`, `/sso/metadata`; provisiona usuário no 1º login com o papel mapeado; "Testar conexão" baixa e valida os metadados. `users.auth_method` (`password\|sso\|token_only`). | Login por IdP de teste em container; usuário sem grupo mapeado → negado |
| C22 | **Sessões e acessos** | Sessões em banco; `login_events(user_id, email, event, ip, user_agent, result, created_at)` (login, 2FA, falha, bloqueio, logout, exportação). Rotas: listar/encerrar sessões próprias e de outro usuário (`users.manage`), "encerrar todas", histórico de acessos. "Local" = classe da rede (interna/externa), **sem** GeoIP. | Encerrar sessão invalida o cookie; falhas de login viram linhas |
| C23 | **Acesso ao painel e política de senhas** | `SecuritySettings`: tempo de sessão, tentativas e duração do bloqueio, redes autorizadas (middleware; vazio = qualquer), exigir 2FA de todos, modo manutenção (bloqueia escrita Web/API com 503; leitura e DNS seguem), senha: tamanho mínimo, histórico (`password_histories`), expiração em dias, recusar vazadas (`Password::uncompromised()`). `GeneralSettings`: nome, URL pública, ambiente, fuso, idioma, tema padrão. | Senha fraca/repetida recusada; IP fora das redes → 403; manutenção bloqueia `POST` |
| C24 | **Logs do sistema** | `system_logs` (§2.7). Fontes: `app`, `queue`, `scheduler`, `auth`, `web` (requisições do próprio Laravel), `gateway`, `node` (um por nó magic-dnsd). Handler Monolog grava as fontes do Laravel; B12 grava gateway e nós. Engines externos só aparecem se o driver tiver a capability `system_logs` (nenhum nesta onda). Rotas: `GET /system-logs` (página), `/system-logs/rows` (período, fontes, níveis, texto/regex, cursor), exportação `.log`; ao vivo no canal privado `system-logs` (lote por `pg_notify`, ≤ 1 evento/s). Retenção `LogSettings.system_retention_days` (30). Permissão nova `logs.system.view`. | Filtro por fonte/nível/regex; linha `ERROR` de nó chega ao vivo |
| C25 | **Backups** | `spatie/laravel-backup` (já instalado). `BackupSettings`: frequência (diário 03:00 / 6 h / semanal), retenção, destino (`local`; `s3` e `sftp` ⚠ §8-4), caminho, cifrar (AES-256, senha em segredo), incluir chaves DNSSEC/TSIG, exportar zonas em BIND. Tabela `backup_runs`. Rotas: listar, "fazer agora" (job), baixar, restaurar (`magicdns:backup:restore {arquivo}`; pela Web exige confirmação de senha e põe o painel em manutenção). | Backup gera arquivo cifrado com dump + zonas; restauração em banco vazio reproduz as zonas |
| C26 | **Modelos de registros** | `record_templates(id, name, description, records jsonb)`; CRUD `/record-templates` (Web e API); `template` na criação de zona aplica os registros (substitui `{zone}`); seeds: E-mail corporativo, Web básico, Reversa /24; contagem de uso. | Zona criada com modelo tem os registros válidos |
| C27 | **Usuários, perfis e permissões** | Papéis novos `zone_manager` (Gestor de zona) e `auditor`; matriz papel×permissão editável (`PUT /roles/{role}/permissions`; `admin` imutável). Usuário: telefone, cargo, estado (`active\|invited\|suspended`), convite por e-mail (link de 72 h), expiração do acesso, `auth_method`, restrições (exigir 2FA, permitir tokens, restringir às redes autorizadas), escopo próprio de zonas (`user_zone_scopes`, somado às equipes no `TeamAccess`), redefinir senha/2FA, suspender/reativar, cancelar convite. Página de detalhe com resumo de 30 dias, sessões, tokens e atividade. | Convite expira; suspenso não entra e perde sessões; gestor só edita zonas atribuídas |
| C28 | **Meu perfil** | Dados (telefone, cargo, equipe, e-mail alternativo), idioma/fuso/formato de data e hora, senha, 2FA (regerar códigos; "pedir código a cada novo dispositivo"), chaves de segurança WebAuthn como 2º fator (⚠ §8-3), alertas de segurança por e-mail (novo acesso, senha/2FA alterados, token criado/revogado), preferências (`users.preferences`: tema, densidade, tela inicial, linhas por página), notificações pessoais (resumo semanal, falhas nas favoritas, pedidos de aprovação, notificação do navegador), zonas favoritas (`user_favorite_zones`), tokens com expiração e escopo por zona, atividade própria. | Preferências persistem; token expirado → 401; e-mail de novo acesso é enviado |
| C29 | **Integrações** | `integrations(id, type, config cifrado, enabled, last_sync_at, info, last_error)`. Tipos: Zabbix (envio de disponibilidade/latência/lag por nó e por zona via API; criar hosts), Grafana (provisiona fonte de dados e painéis por API; anotações de publicação), Prometheus (token Bearer e redes autorizadas para `/metrics`; rótulos; histogramas), Slack/Teams/Telegram/PagerDuty (são `notification_channels`; acrescentar `teams`, severidade mínima, silêncio noturno, agrupar por incidente, resolver automático), Terraform e Ansible (criam token de API com escopo + trecho de configuração; "bloquear exclusão de zonas" exige confirmação na Web para `DELETE /zones` vindo desse token; o provider/coleção em si ficam fora do monorepo), Syslog/SIEM e Elasticsearch (exportadores de auditoria, acessos e, opcional, consultas — os mesmos de C38). Rotas: listar, conectar/editar, testar, desconectar. | Teste de conexão por tipo com servidor falso; credenciais nunca voltam na resposta |
| C30 | **APIs de consulta, chaves e webhooks** | `public_apis(id, name, method, path, source domains\|availability\|records\|status, format, fields jsonb, include_internal, include_reverse, auth public\|key\|key_origin, rpm, daily_quota, cache_ttl, cors, published, log_calls)` servidas em `/public/v1/…` por um roteador dinâmico **somente leitura** (JSON, texto estilo whois ou XML); `public_api_keys(prefix mdns_pub_\|mdns_int_, hash, apis, origins, rpm, expires_at, revoked_at)`; `webhooks(url, format, secret, retries, timeout, events jsonb, active, last_status)` com `X-MagicDNS-Signature` (HMAC-SHA256), reenvio com backoff, "enviar teste". Seeds das 5 APIs do mock como rascunho. KPIs de chamadas em 24 h. Nunca expõe zona interna/reversa sem o interruptor. | Limite por IP/chave; rascunho → 404; origem não autorizada → 403; assinatura do webhook confere |
| C31 | **Replicações** | Lista `zone_transfers` (§2.7; pushes de drivers gravam `kind = sync`); `TransferSettings`: TSIG padrão, `default_allow`; modo IXFR/AXFR, also-notify padrão (um só, também usado pelo catálogo), simultâneas, prazo, checagem de SOA, NOTIFY automático, exigir TSIG, AXFR semanal são chaves de nó da seção `transfer`/`hardening` de C6; "Sincronizar agora" = resync de todos os nós visíveis. | Transferência IXFR aparece na lista com seriais e duração |
| C32 | **Servidores DNS** | Lista e **página de detalhe** do nó (KPIs QPS, latência, zonas, disponibilidade 30 d; cartões de identificação, função/escopo, conexão, protocolos, transferência, zonas servidas ou encaminhamento, monitoramento). Campos novos em `nodes`: `label`, `location`, `environment`, `monitoring jsonb` (intervalo, prazo, consulta de teste, limiar de atraso, alertar, retirar do conjunto NS após 3 falhas — remove/repõe o NS automático das zonas). Ativar/desativar (= manutenção). Drivers novos: **Unbound** (`unbound-control` por TLS: `local_zone`/`forward_zone`, flush, estatísticas; capabilities `forward_zones`, `rewrites`, `health`, `cache_flush`) e **Genérico RFC** (AXFR/NOTIFY/TSIG + RFC 2136; `zones`, `import_zones`). | Testes de contrato dos dois drivers em container; nó com 3 falhas sai do NS e volta ao recuperar |
| C33 | **Dashboard** | Agregado horário `query_stats_hourly(bucket, node_id, total, blocked, cache, upstream, auth, errors, by_rcode jsonb, by_protocol jsonb, by_qtype jsonb, latency_p50/p95/p99)` (retenção 90 d; job a cada 5 min) para os períodos 24 h/7 d/30 d. Props: faixa de estado (normal/degradada), fatos, KPIs com variação e série, volume (respondidas × bloqueadas), mini-topologia, saúde por servidor, estado das zonas, **vencimentos** (TSIG, ZSK/KSK, certificados, tokens), distribuições (RCODE, transporte, tipos), segurança (RRL, REFUSED, bogus, logins recusados), atenção necessária, alterações recentes, top nomes/clientes/bloqueados. | Cada bloco tem teste do agregador; período de 30 d não varre `query_logs` |
| C34 | **Zonas: extras do mock** | Classe da zona derivada: `reverse` (`*.arpa`), `internal` (view ≠ default ou `zones.visibility = internal`), `external`. `ZoneDefaultsSettings`: SOA padrão, TTL padrão e de NS, formato do serial (`date\|epoch\|increment`), NS padrão por classe, validações antes de publicar (alvos existentes, CNAME no apex, TTL < 60 s = aviso). Importar zona por **AXFR** de um servidor (com TSIG). **Publicação em duas etapas**: `zones.publish_mode auto\|manual` (em `manual` as mudanças ficam pendentes até "Publicar"; "Publicar imediatamente" por registro) e **aprovação** de zonas `critical` (`zone_change_requests`: quem pediu, diff, aprovador ≠ autor). | Zona `manual` não gera revisão até publicar; autor não aprova o próprio pedido |
| C35 | **DNSSEC: política e chaves** | `DnssecSettings` (padrões) + colunas por zona expostas em `gw_v1_zone_dnssec_policy`: algoritmo (13, 14, 15, 8), modelo (KSK+ZSK ou CSK), negação (NSEC, NSEC3, opt-out, iterações), digest do DS (SHA-256/384), validade e antecedência de reassinatura, TTL do DNSKEY, rotação da ZSK/KSK (dias, método pré-publicação/dupla assinatura, double-DS), rotação automática, publicar CDS/CDNSKEY, aguardar DS no pai (consulta o DS no pai antes de aposentar a KSK), assinar novas zonas externas. Lista global de chaves ativas e "Rotacionar agora". Validação nos resolvedores (ligar, NTA, registrar falhas) → seção `recursion`/`logging` de C6. Envio de DS por EPP (⚠ §8-6). | Rotação manual cria a chave pré-publicada; DS SHA-384 confere com `dnssec-dsfromkey` |
| C36 | **Transporte cifrado** | DoT/DoH/DoQ, XoT e DDR → seção `listen` de C6; certificados: uso por certificado (DoT/DoH/XoT), renovar com antecedência (dias), emissão ACME DNS-01 ou PEM (existe); upstreams cifrados (lista com protocolo DoT/DoH/DoQ/H3, autenticação hostname ou pin SPKI, latência medida, modo estrito) → `recursion.upstreams` de C6. `AcmeSettings` (diretório, e-mail, teste). | Upstream com pin errado aparece como falho |
| C37 | **Segurança** | Chaves TSIG: uso (zonas/concessões que a citam), `rotated_at`, "rotacionar" (novo segredo, mostrado uma vez); ACLs nomeadas (C6); RRL e endurecimento → seções de C6; **RPZ**: blocklists ganham origem `axfr` (servidor, zona, TSIG) e ação por lista (`nxdomain\|nodata\|redirect\|log_only`); atualização dinâmica (C3: chave exigida, política por zona, interruptor geral). | Lista por AXFR é baixada e compilada; rotação de TSIG republica as zonas que a usam |
| C38 | **Logs e retenção** | `LogSettings`: nível, amostragem, ignorar monitoramento e socket dnstap (seção `logging` de C6; dnstap é só informativo — fica no TOML), retenção de consultas (até 90 d), anonimizar IP, retenção de auditoria, registrar leitura de dados sensíveis (exibir segredo TSIG/token gera linha de auditoria), trilha imutável (C12), **exportação**: destino `syslog_tls\|http_json\|file`, endereço, formato `json\|cef\|rfc5424`, o que enviar (consultas, auditoria e acessos), "enviar evento de teste"; job de exportação com cursor. | Evento de teste chega a um servidor syslog/HTTP falso nos três formatos |
| C39 | **Notificações** | Central do sino: notificações de banco por usuário (incidentes, vencimentos, logins recusados, permissão negada, backup concluído), lidas/não lidas, "marcar todas". `NotificationSettings`: eventos ligados (falha de replicação, servidor indisponível, chave/certificado a expirar com 14 e 3 dias, login suspeito, zona/registro alterado), e-mail de alertas, webhook, silenciar repetições (min), "enviar teste". | Evento desligado não notifica; repetição dentro da janela é suprimida |
| C40 | **DNS interno, busca e relatos** | DNS interno: reescritas (regras `rewrite` existentes, com alvo por nó e grupo de clientes), KPIs e clientes mais ativos em 24 h, upstreams e interruptores (validar DNSSEC, cache otimista = serve-stale) da seção `recursion`. Relato de problema: `bug_reports(id, user_id, title, kind, severity, description, context jsonb, status)` guardado **localmente**; encaminhamento opcional para `SupportSettings.report_email`/`report_url` (vazio por padrão — nada sai da instância sem configuração). | Reescrita por nó só vai ao nó escolhido; relato não gera chamada externa por padrão |

---

## 6. Workstream D — Web UI (Vue/Inertia)

Arquivos: `magicdns-web/resources/js/**`, `magicdns-web/Modules/*/resources/js/**`, `magicdns-web/lang/*.json`,
`magicdns-web/resources/css/**`. D **não** edita PHP: consome as props e rotas que C entrega (nomes no §5).
Skills: `impeccable`, `design-taste-frontend`, `tailwind-design-system`, `typescript-pro`.
Regras: identidade visual de `docs/design/identity/` prevalece em estética; a **arquitetura de informação é a do
blueprint** (docs/04) — as telas do mock entram nela conforme o mapa do §6.2; componentes FlyonUI/da casa antes de
qualquer coisa nova; todo texto em pt-BR via `lang/`; toda ação respeita `can.*` das props; estados vazio/erro/
carregando em cada tela; teclado e leitor de tela nos controles novos.

### 6.1 Itens do blueprint e das decisões

| ID | Entrega | Comportamento | Aceite |
|---|---|---|---|
| D1 | **Casca do app** | Sidebar colapsável (ícones + tooltip; estado em `localStorage`; `Ctrl+B`); entradas novas **DNSSEC & Chaves** e **Tokens de API** (docs/04) e as do §6.2; **indicador de saúde do cluster** na barra superior (ponto verde/âmbar/vermelho + "N/M nós online", clique → Topologia), alimentado pela prop `clusterHealth` e atualizado pelo canal do Overview; rodapé com versão. | Colapsar persiste após recarregar; indicador muda quando um nó cai (teste de componente) |
| D2 | **Seletor global de cluster** (Q5) | Select na barra superior ("Todos os clusters" + lista de `clusterFilter.options`); trocar chama `PUT /preferences` e recarrega as props da página atual; visível em todas as telas, com efeito em Overview, Query Logs, Incidentes e Topologia (nas demais aparece atenuado com dica "sem efeito nesta tela"). | Seleção sobrevive a novo login; as 4 telas mostram só dados do cluster |
| D3 | **Gráficos em tempo real** | Overview assina `overview.{cluster\|all}` (Echo/Reverb); os KPIs e a série de QPS avançam com no máximo 1 atualização/s (`requestAnimationFrame` + descarte de eventos intermediários); pausa quando a aba está oculta; sem Reverb cai para recarga a cada 15 s com aviso discreto. | Nunca mais de 1 render/s com 50 eventos/s simulados |
| D4 | **Paleta `Ctrl+K`** | Grupos Zonas, **Registros**, Servidores, **Incidentes**, Usuários, Telas e Ações rápidas; abas de escopo (Tudo/Zonas/Registros/Servidores/Usuários/Telas); operadores `tipo:`, `zona:`, `ip:` com dica na base; debounce de 200 ms; Enter abre o registro já destacado na zona ou o incidente; resultados recentes. | Buscar um IP lista os registros que apontam para ele; navegação só por teclado |
| D5 | **Overview: variação de 24 h** | Cada KPI mostra `▲/▼ x%` vs. 24 h antes (cor pela semântica do KPI: mais erros = ruim), "—" quando `null`. | Componente testado com valor positivo, negativo e nulo |
| D6 | **Topologia** | Drawer do nó com CPU, RAM (RSS), QPS, sockets, latência p50/p99 e uptime (de `nodes.metrics`), estado da configuração (Aplicada/Pendente/Gerida localmente) e avisos de sync; arestas **animadas** no sentido primário → réplica quando há transferência recente e **pulsando** em âmbar/vermelho quando há lag/falha (respeita `prefers-reduced-motion`); "Isolar" abre diálogo com **motivo** opcional (Q6), mostrado no drawer enquanto isolado. | Drawer mostra métricas do heartbeat; motivo aparece após isolar |
| D7 | **Tela 4, passo 2** | Para `magic-dnsd`: gera token e mostra o comando do C19 com botão copiar, contagem regressiva do token (15 min) e espera ativa "aguardando o nó se registrar…" até aparecer online. | Comando contém token, gateway e nome; passo avança sozinho ao registrar |
| D8 | **Lista de zonas** | Filtro por **tipo** (nativa, nativa com transferência, secundária, forward, stub) e abas por classe (Todas/Externas/Internas/Reversas, C34); coluna de sincronização `N/M nós` com ponto de estado e tooltip dos nós atrasados; colunas Serial, DNSSEC e "Alterada". | Filtro reflete na URL; `2/3 nós` em âmbar com tooltip |
| D9 | **Tabela de registros** | Virtualizada (mesmo componente dos Query Logs) acima de 500 linhas; **edição inline** de conteúdo/TTL (Enter salva, Esc cancela, erro de validação na célula); campo **comentário** no formulário e na linha; filtro por tipo; estado por registro (publicado/pendente em zona `manual`). | 10 mil registros rolam sem travar; edição inline cria revisão |
| D10 | **TSIG na zona secundária** | No formulário de zona `slave`: select de chave TSIG existente ou "criar nova" (nome, algoritmo; segredo mostrado uma vez), além de masters com `tls://` (XoT). | Zona secundária criada com a chave escolhida |
| D11 | **Formulário de zona** | Tipo "Primária (com transferência)" = `master` (Q1), que torna obrigatório o campo de CIDRs autorizados; multiselect **Clusters** (vazio = todos, Q10); modelo de registros (C26); "incluir no catálogo" (C7); modo de publicação (C34). Edição de SOA/forwarders/masters/clusters na página da zona. | 422 do backend aparece no campo certo; restringir clusters atualiza `N/M` |
| D12 | **Views** | Interruptor "Herdar zonas da view padrão" (ligado por padrão, Q13) por view, com texto de ajuda sobre o modo isolado; oculto na `default`. | Alternar persiste e mostra selo "Isolada" na lista |
| D13 | **Atualização dinâmica** | Cartão "Atualização dinâmica (RFC 2136)" na página da zona nativa: lista de concessões (chave TSIG, tipos permitidos, sufixo de nome), adicionar/remover; aviso quando o interruptor geral está desligado. | CRUD de concessões pela tela |
| D14 | **Incident Center** | Ícones/rótulos e filtros das categorias novas (C11); motivo do isolamento na timeline; ação "isolar nó" pede motivo. | Incidente `upstream_down` renderiza com alvo e nó |
| D15 | **Query Logs** | Linha expandida mostra as **respostas** (lista de RRs/IPs, copiar), código EDE com descrição, regra/política que agiu; live tail idem. | Linha com `answers` vazio mostra "sem dados de resposta" |
| D16 | **Filtragem e drivers** | Seletor de **modo de bloqueio padrão** (+ IP customizado) nas configurações de filtragem; faixa de aviso "N regras ignoradas em M nós" com detalhe por nó; avisos de sync de driver na página do nó e na lista de zonas do nó; formulário **editar credenciais** do nó externo (segredos em branco = manter; botão testar conexão). | Aviso some quando o nó deixa de reportar; editar não exibe segredo |

### 6.2 Mapa do mock para a navegação

O mock (`docs/design/identity/MagicDNS App.dc.html`) tem navegação própria; ela é encaixada assim (o blueprint não
perde nenhuma tela):

| Tela do mock | Onde fica | Observação |
|---|---|---|
| Login | `/login` | M-LOGIN |
| Assistente de instalação | `/setup` (fora da casca) | M-SETUP |
| Dashboard | **Overview** (Tela 1) | M-DASH: blocos somados aos atuais |
| Zonas / Registros da zona | **Zonas** (Tela 3) | M-ZONAS, M-REG |
| DNS interno | **Filtragem** (Tela 5) → aba "DNS interno" | M-INT |
| Replicações | **Topologia & Replicação** (Tela 2) → aba "Transferências" | M-REPL |
| Servidores DNS | **Nós & Drivers** (Tela 4) | M-SRV |
| Registro de acessos | **Query Logs** (Tela 7) → abas Consultas / Auditoria / Acessos ao painel | M-ACESSOS |
| Logs | entrada nova **Logs do sistema** | M-LOGS |
| Administração / Usuário | entrada **Usuários & Acesso** | M-ADMIN, M-USER |
| Integrações e APIs | entrada nova **Integrações & APIs** | M-INTEG |
| Configurações | **Configurações** com 11 abas | M-CFG-*; URLs de uma palavra (decisão da Onda 12): `/settings/general`, `/settings/zones`, `/settings/dnssec`, `/security/certificates`, `/settings/resolution`, `/settings/dns-security`, `/settings/transfers`, `/settings/logs`, `/settings/sso`, `/settings/notifications`, `/settings/backup` |
| Meu perfil | menu do usuário | M-PERFIL |
| Busca global, notificações, relato de problema, rodapé | casca | D4, M-NOTIF, M-BUG |

### 6.3 Inventário do mock (Q12)

Cada linha é uma tela ou cartão do mock: finalidade, campos e ações, e o item de backend/nó que a sustenta. O que
não existir na linha não entra (nada além do mock). Dados de exemplo do mock (nomes PowerDNS, IPs, usuários) não são
reproduzidos.

| ID | Tela / cartão | Campos e ações | Sustentação |
|---|---|---|---|
| M-LOGIN | Login | E-mail, senha, "manter conectado", "esqueci minha senha" (fluxo Fortify existente), botão **Entrar com SSO** (só quando o SSO está configurado; com SSO obrigatório o formulário de senha fica atrás de "conta de emergência"), desafio 2FA (TOTP, código de recuperação ou chave de segurança). | C21, C23, C28 |
| M-SETUP | Assistente de instalação | Trilho de 7 passos com estado; **Boas-vindas** (modo: instalação nova / restaurar backup / migrar; idioma; fuso); **Requisitos** (lista com ok/aviso/erro, "verificar de novo", bloqueia com erro); **Banco** (só PostgreSQL: host, porta, base, usuário, senha, TLS; "testar conexão"; versão e migrações pendentes); **Instância** (nome, URL, ambiente, tema claro/escuro/sistema, e-mail: remetente + SMTP + "enviar teste", forçar HTTPS, verificar atualizações); **Administrador** (nome, e-mail, senha com medidor da política, 2FA com QR, códigos de recuperação para copiar/baixar, conta de emergência); **Servidor DNS** (nó `magic-dnsd` com comando de instalação, ou driver externo com teste e importação de zonas, ou "configurar depois"; padrões: TTL, NS, contato SOA); **Revisão** (resumo editável por passo) e execução com lista de tarefas e progresso; tela final com atalhos. | C20, C19, C25 |
| M-DASH | Dashboard (Overview) | Faixa de estado geral; "fatos" (zonas, registros, servidores, versão); KPIs com variação e sparkline; período 24 h / 7 d / 30 d; gráfico de volume (respondidas × bloqueadas); mini-topologia de replicação; tabela de saúde por servidor (estado, QPS, latência, lag); rosca de estado das zonas; **Vencimentos** (TSIG, ZSK/KSK, certificados, tokens — com dias restantes e link); distribuições por RCODE, transporte e tipo; **Segurança** (limitadas por RRL, REFUSED, bogus, logins recusados); **Atenção necessária** (incidentes abertos e pendências); **Alterações recentes** (auditoria); **Mais consultados** com abas Nomes / Clientes / Bloqueados. | C33, C17, C11, D3, D5 |
| M-ZONAS | Zonas | D8 + botão **Importar** (colar arquivo BIND, enviar arquivo ou **AXFR** de servidor com TSIG; opções: validar antes, substituir existentes, ignorar SOA/NS; preview de diff existente) e **Nova zona** (D11: classe/tipo, nome, modelo de registros, TTL padrão, contato SOA, DNSSEC, clusters, catálogo). | C1, C2, C7, C26, C34 |
| M-REG | Registros da zona | D9 + modal de registro com seletor de tipo em segmentos, campos próprios de MX/SRV/CAA, **pré-visualização** da linha em formato de zona, "criar PTR correspondente" (existe), "publicar imediatamente" × "manter como rascunho" (zona `manual`); cartões laterais **SOA** (editar), **DNSSEC** (estado, DS para copiar, assinar/desassinar), **Replicação** (N/M nós, último NOTIFY, "sincronizar agora"), **Atualização dinâmica** (D13); **Exportar BIND**; faixa "N alterações pendentes — Publicar / Descartar" e "aguardando aprovação" em zona crítica. | C3, C16, C34, C35 |
| M-INT | DNS interno | KPIs de 24 h (consultas, bloqueadas, reescritas, clientes); **Reescritas** (CRUD: domínio, resposta, nós-alvo, grupo de clientes, ativo); **Listas de bloqueio** (interruptor por lista, entradas, última atualização — as blocklists existentes); **Clientes mais ativos**; **Upstreams** (lista com protocolo e latência; editar leva a M-CFG-RES); interruptores "validar DNSSEC" e "cache otimista". | C40, C6, C37 |
| M-REPL | Replicações | Cartões por servidor (papel, serial mais atrasado, lag, último contato); tabela de **transferências** (Zona, Tipo AXFR/IXFR/Sync/NOTIFY, Destino, Serial de→para, Duração, Quando, Estado) com filtros por tipo/estado/zona; cartão **Política** (NOTIFY automático, exigir TSIG, AXFR completo semanal) com link para M-CFG-XFR; "Sincronizar agora". | C31, B12, A2 |
| M-SRV | Servidores DNS | Lista com filtros Todos / Autoritativos / Recursivos / Filtros, estado, software, QPS, latência; **detalhe** com KPIs (QPS, latência, zonas, disponibilidade 30 d) e cartões Identificação, Função e escopo, Conexão, Protocolos de escuta, Transferência de zona, Zonas servidas (ou Encaminhamento), Monitoramento; ações editar, testar conexão, ativar/desativar, isolar (D6), remover. **Formulário de 7 passos** (substitui o wizard de 3 passos): Software (magic-dnsd, PowerDNS Auth, PowerDNS Recursor, BIND 9, AdGuard Home, Pi-hole, Unbound, Outro/padrões RFC), Identificação (rótulo, hostname, IPv4, IPv6, localidade, ambiente, cluster), Função e escopo (autoritativo primário/secundário, recursivo, filtro; modo `managed`/`import_only`/`monitor_only`), Conexão (campos do driver + testar; para magic-dnsd = D7), Transferência (TSIG, IXFR/AXFR, allow-transfer, also-notify, NOTIFY, XoT) **ou** Resolução (zonas internas, upstreams, clientes permitidos, validar DNSSEC, QNAME minimization), Protocolos (53, DoT, DoH, DoQ — para magic-dnsd grava a seção `listen` no escopo do nó; para externos é informativo), Monitoramento (intervalo, prazo, consulta de teste, limiar de atraso, alertar, retirar do conjunto NS após 3 falhas). | C32, C6, C13, C19 |
| M-ACESSOS | Registro de acessos | Aba **Consultas DNS** = Query Logs (D15); aba **Auditoria** (quem, ação, alvo, antes/depois, IP; filtros; selo "cadeia íntegra" do `audit:verify`); aba **Acessos ao painel** (login, 2FA, falha, bloqueio, logout: usuário, IP, rede interna/externa, navegador, resultado); exportar CSV em cada aba. | C10, C12, C22 |
| M-ADMIN | Administração | Abas **Usuários** (lista com perfil, estado Ativo/Convite enviado/Suspenso, 2FA, último acesso; convidar; ações em linha), **Perfis** (Administrador, Operador DNS, Gestor de zona, Auditor/Leitor: descrição, nº de usuários) e **Permissões** (matriz perfil × permissão editável, `admin` travado; salvar pede confirmação). Equipes e organizações existentes permanecem como abas. | C27 |
| M-USER | Usuário (detalhe e formulário) | Abas Visão geral (resumo 30 d), Acesso e segurança (método de autenticação, 2FA, restrições, expiração, histórico de acessos; redefinir senha, redefinir 2FA, suspender/reativar), Zonas e permissões (todas ou selecionadas; por equipe e diretas), Sessões e tokens (encerrar, revogar), Atividade. Formulário em 4 passos: Dados, Perfil, Zonas, Acesso (Senha + 2FA / SSO / somente token; expiração; convite de 72 h; exigir 2FA; permitir tokens). | C27, C22, C21 |
| M-LOGS | Logs do sistema | Modos **Ao vivo** (seguir, pausar, buffer de 400 linhas) e **Histórico** (período); filtros por fonte (aplicação, fila, agendador, web, autenticação, gateway, cada nó), nível (DEBUG–ERROR), texto ou **regex**, filtros rápidos (só erros, último nó com falha); histograma por nível no período; linha expansível com campos estruturados; copiar linha; quebra de linha liga/desliga; exportar `.log`; nota de retenção. | C24, B12 |
| M-INTEG | Integrações e APIs | Abas **Integrações** (cartões Zabbix, Grafana, Prometheus, Slack, Teams, Telegram, PagerDuty, Terraform, Ansible, Syslog/SIEM, Elasticsearch: estado, última sincronização, conectar/editar/testar/desconectar com os campos e interruptores de cada tipo), **APIs de consulta** (lista com método, caminho, estado rascunho/publicada, chamadas 24 h; formulário de 3 passos: endpoint → dados expostos → acesso e limites; **console de teste**), **Chaves de API** (prefixo, APIs permitidas, origens, limite/min, expiração; criar — segredo uma vez — e revogar), **Webhooks** (URL, formato, segredo, tentativas, prazo, eventos; enviar teste; último estado). | C29, C30 |
| M-CFG-GERAL | Configurações › Geral | Instância (nome, URL pública, ambiente, fuso, idioma, tema padrão); **Acesso ao painel** (tempo de sessão, tentativas, duração do bloqueio, redes autorizadas, exigir 2FA, SSO obrigatório, modo manutenção); **Política de senhas** (mínimo, histórico, expiração, recusar vazadas). | C23, C21 |
| M-CFG-ZONAS | › Zonas e SOA | SOA padrão (refresh/retry/expire/minimum, contato), TTL padrão, formato do serial, NS padrão; **Validação antes de publicar** (alvos, CNAME no apex, TTL baixo, publicação em duas etapas, aprovação de segundo usuário para zonas críticas); **Modelos de registros** (CRUD com editor de linhas). | C34, C26 |
| M-CFG-DNSSEC | › DNSSEC | Política padrão (algoritmo, KSK+ZSK/CSK, NSEC/NSEC3/opt-out, iterações, digest do DS, validade, reassinar antes, TTL do DNSKEY, assinar zonas novas); rotação (ZSK/KSK: período, método, automática, CDS/CDNSKEY, aguardar DS); **Chaves ativas** (zona, papel, algoritmo, tag, idade, próxima rotação; "rotacionar agora"); armazenamento (arquivo cifrado / HSM PKCS#11 / KSK offline — ⚠ §8-5); validação nos resolvedores (ligar, âncora RFC 5011, NTAs, registrar falhas com EDE). | C35, B11, A14 |
| M-CFG-TLS | › Transporte cifrado | Cartões **DoT**, **DoH**, **DoQ** (ligar, porta, caminho do DoH, HTTP/3, certificado); **Certificados** (lista, emitir ACME, importar PEM, renovar, uso); **Upstreams cifrados** (lista, pin SPKI, modo estrito); **XoT** (ligar, mTLS), **DDR**. Seletor de escopo global/cluster/nó e estado Aplicada/Pendente. | C36, C6, A15, A6 |
| M-CFG-RES | › Resolução e cache | Recursão (modo: desligada/encaminhar/iterativa; clientes permitidos por ACL; root hints v4/v6; simultâneas por cliente; QNAME minimization; NSEC agressivo; 0x20); **Cache** (entradas, TTL máx/mín, TTL negativo, serve-stale, prefetch e limiar, "limpar cache" com domínio opcional); **EDNS** (buffer, NSID, ECS, cookies, EDE); encaminhamento condicional (atalho para zonas forward); views (lista + D12), DNS64, proteção contra rebinding. Mesmo seletor de escopo. | C6, A7, A8, A13, A14 |
| M-CFG-SEG | › Segurança | **Chaves TSIG** (uso, idade, rotacionar); **ACLs nomeadas** (CRUD); **RRL** (respostas/s, erros/s, janela, slip, prefixos v4/v6, isentos, "somente registrar"); **Endurecimento** (recusar ANY, ocultar versão, limites TCP, mínimo de resposta); **Zonas RPZ** (locais e por AXFR, ação por lista, ordem); **Atualização dinâmica** (interruptor geral, exigir TSIG, zonas com concessões). | C37, C6, C3, A13 |
| M-CFG-XFR | › Transferências | Modo, TSIG padrão, allow-transfer e also-notify padrão, simultâneas, prazo, verificação de SOA, NOTIFY, exigir TSIG, AXFR semanal; **Zonas de catálogo** (ligar, nome, versão 2 fixa, membros, "publicar agora"); **Sincronização do DNS interno** (alvos e estado dos nós de filtragem/RPZ). | C31, C7, C8 |
| M-CFG-LOGS | › Logs e retenção | Consultas (nível, amostragem, retenção, anonimizar IP, ignorar monitoramento, dnstap informativo); Auditoria (retenção, registrar leitura de dados sensíveis, trilha imutável + "verificar agora"); Sistema (retenção); **Exportação** (destino, endereço, formato, o que enviar, evento de teste). | C38, C12, C24 |
| M-CFG-INTEG | › Integrações | **SSO SAML 2.0** (metadados do IdP, atributo de grupos, mapa grupo → perfil, testar, URL/metadados do SP para copiar); **ACME** (diretório, e-mail, teste); API e automação (atalho para tokens e `/docs/api`); **Registro de domínios EPP** (⚠ §8-6). | C21, C36, C35 |
| M-CFG-NOTIF | › Notificações | Eventos (interruptor por evento e antecedências), canais (e-mail de alertas, webhook e os canais existentes), silenciar repetições, enviar teste. | C39 |
| M-CFG-BKP | › Backup | Frequência, retenção, destino, cifrar, incluir chaves, exportar BIND; "fazer backup agora"; **Últimos backups** (data, tamanho, estado, baixar); **Restaurar** (confirmação com senha e aviso de manutenção). | C25 |
| M-PERFIL | Meu perfil | Abas Dados pessoais; Segurança (senha, 2FA, chaves de segurança, alertas); Preferências (tema, densidade, tela inicial, linhas por página, notificações pessoais, zonas favoritas); Sessões (dispositivo, IP, último uso; encerrar/encerrar todas); Tokens de API (escopo, zonas, expiração); Atividade. | C28, C22 |
| M-NOTIF | Central de notificações | Sino com contador; popover com abas Todas / Não lidas, "marcar todas como lidas", link para a origem; ao vivo pelo canal privado do usuário. | C39 |
| M-BUG | Relatar um problema | Modal (título, tipo, severidade, descrição, "incluir dados técnicos": versão, rota, navegador — mostrados antes do envio); lista dos relatos recentes do usuário. | C40 |

Aceite do §6.3 (por linha): a tela existe na rota mapeada, todos os campos listados leem e gravam no backend citado,
ações negadas somem para quem não tem a permissão, e há um teste de página (Pest/Inertia, feito por C) + um teste de
componente para a lógica não trivial (feito por D).

---

## 7. Posse de arquivos e pontos de contato

Nenhum arquivo tem dois donos. Quem precisa de algo no arquivo de outro pede pelo ponto de contato da tabela de baixo.

| Dono | Arquivos |
|---|---|
| **Passo 0** (sessão principal, antes de tudo) | `proto/magicdns/v1/*.proto` (§2.1–2.4) e código gerado (Rust e PHP); campos novos com padrão em `magicdns-server/src/config.rs` (§2.6); esqueleto `magicdns-server/src/runtime.rs`; stubs `unimplemented` dos RPCs novos no gateway e no admin para o workspace compilar |
| **A** | `magicdns-core/crates/{core,filter,resolver}/**`; em `magicdns-server/src/`: `resolve.rs`, `xfr.rs`, `update.rs` (novo), `views.rs`, `acl.rs`, `rrl.rs`, `upstream.rs`, `catalog.rs` (novo), `rpz.rs` (novo), listeners/transportes; `fuzz/**`; docs `02`, `03` (ajuste da Q4), `09`, `12` (parte de protocolo), `14` |
| **B** | `magicdns-server/src/{config.rs,runtime.rs,sync/**,heartbeat.rs,admin.rs,stats.rs,logs.rs,remote_config.rs,telemetry/**,dnssec/**}`; `magicdns-core/crates/{gateway,cli,tui}/**`; `magicdns-core/process/**`; `deploy/dev/nats/**`, `deploy/dev/compose.yaml`, `deploy/benchmarks/**`, `deploy/e2e/**` (novo); docs `07`, `11`, `15`, `04` §2–3 se o texto precisar de ajuste |
| **C** | `magicdns-web/{app,bootstrap,config,database,routes,tests}/**`, `magicdns-web/Modules/*/{app,config,database,routes,tests}/**`, `composer.json`; `.github/workflows/**`; `magicdns-core/scripts/**`; `deploy/dev/drivers.compose.yaml`; docs `08`, `10`, `12` (parte do Control Plane), `13` |
| **D** | `magicdns-web/resources/**`, `magicdns-web/Modules/*/resources/**`, `magicdns-web/lang/**`, `package.json` |
| **Fechamento** (sessão principal) | `ROADMAP.md`, `CHANGELOG.md`, `VERSION`, `Cargo.toml` (versão), `docs/06_DECISOES_DAS_ONDAS.md` |

| Ponto de contato | Quem fornece | Quem usa | Forma |
|---|---|---|---|
| `Runtime` (seções do nó) | passo 0 cria; B recompõe (B3, B7) | A lê | `runtime::current()`; A nunca escreve |
| `stats::record_latency(us)`, contadores novos (§2.4) | B (B7) | A chama nos pontos do A10 | função livre já existente no passo 0 como no-op |
| `logs::xfr_event(…)`, `logs::node_log(…)` | B (B12) | A chama em AXFR/IXFR/NOTIFY/UPDATE | idem |
| `Resolver::upstream_health()`, tamanho/limite do cache | A (A6) | B (B1, alertas) | método público do crate `resolver` |
| `sync::forward_update(req)` | B (B4) | A (A3) | função async; erro = SERVFAIL ao cliente |
| Journal IXFR e zonas `catalog`/RPZ no LMDB | A | B grava deltas pelo mesmo caminho de hoje | A expõe `Store::apply_delta` com journal embutido; B não muda a chamada |
| Views `gw_v1_*`, tabelas e canais (§2.7) | C (migrations) | B (gateway) | contrato do §2.7; teste de contrato dos dois lados |
| Props e rotas Inertia | C | D | nomes do §5; C entrega a página com props reais e um componente mínimo, D substitui o componente |
| Chaves de tradução | D | C (mensagens de validação) | C usa `lang/pt_BR/*.php`; D usa `lang/*.json` |

Ordem: passo 0 → A, B, C, D em paralelo (D começa por D1–D16 e pela casca; as telas M-* seguem a entrega das props de
C) → integração (E2E do B13 e contratos do C18 verdes) → checagem do Fable → fechamento.

---

## 8. Decisões derivadas e adaptações do mock — ⚠ confirmar com o usuário

Nenhuma destas foi aprovada explicitamente. A sessão principal pergunta (`AskUserQuestion`) **antes** de o
workstream tocar o item; o resto do contrato não depende da resposta.

| # | Assunto | Proposta do contrato | Alternativa | Itens |
|---|---|---|---|---|
| 8-1 | Permissões por nó e revogação no NATS | *Auth callout* (NATS ≥ 2.10) respondido pelo gateway, JWT de 300 s; nó isolado perde a conexão em ≤ 5 min ou na hora (o gateway derruba a conexão) | `verify_and_map` + arquivo de permissões gerado e `nats-server --signal reload` | B2 |
| 8-2 | Biblioteca SAML | `socialiteproviders/saml2` (Socialite) | `onelogin/php-saml` direto | C21 |
| 8-3 | Chaves de segurança WebAuthn | Entram só como **2º fator** (`laragear/webauthn`); reverte o "sem passkeys" da Onda 1 | Deixar a aba sem WebAuthn | C28, M-PERFIL |
| 8-4 | Destinos de backup S3 e SFTP | Adicionar `league/flysystem-aws-s3-v3` e `league/flysystem-sftp-v3` | Só `local` nesta onda | C25 |
| 8-5 | HSM PKCS#11 e KSK offline | Crate `cryptoki`, testado com SoftHSM em container; KSK offline = importar RRSIG do DNSKEY assinado fora | Só chave em arquivo cifrado; cartão mostra as opções como indisponíveis | B11, C35 |
| 8-6 | Registro de domínios EPP (envio de DS) | Cliente EPP genérico (RFC 5730/5910) com credenciais por registro, só `update` de DS; testado contra servidor EPP de teste em container | Cartão só com "copiar DS" (sem EPP) | C35, M-CFG-INTEG |
| 8-7 | Banco no assistente | Só PostgreSQL (o mock oferece MySQL/SQLite; o projeto depende de PostgreSQL) | — | C20 |
| 8-8 | Navegação | Arquitetura do blueprint com as telas do mock encaixadas (§6.2), não a barra lateral do mock | Adotar a navegação do mock | D1 |
| 8-9 | Drivers novos do formulário de servidores | **Unbound** e **Genérico RFC** entram como drivers (com teste de contrato) | Aparecem no seletor como "em breve" | C32 |
| 8-10 | Perfis | Acrescentar `zone_manager` e `auditor`; manter `viewer`; matriz editável | Mapear o mock aos três papéis atuais | C27 |
| 8-11 | Terraform e Ansible | Cartão = token com escopo + trecho de configuração; provider/coleção ficam fora do monorepo e do Roadmap | Criar os dois projetos | C29 |
| 8-12 | Relato de problema | Guardado na própria instância; envio externo só se o admin configurar e-mail/URL | Enviar a um rastreador do projeto | C40 |
| 8-13 | "Local" nos acessos e "estatísticas anônimas" do wizard | Sem GeoIP (mostra rede interna/externa) e sem telemetria de uso | Base GeoIP local; telemetria opt-in | C20, C22 |
| 8-14 | TimescaleDB | Imagem `timescale/timescaledb` (PG 17/18 conforme disponível) só no perfil `timescale`; compressão após 2 dias | Sem compressão | B6, C9 |
| 8-15 | APIs públicas de consulta | Roteador dinâmico somente leitura em `/public/v1`, todas em rascunho até o admin publicar | Endpoints fixos | C30 |
| 8-16 | Tamanho da onda | Uma onda só (0.13.0), como pedido; se preferir, cortar em 0.13.0 (itens das decisões/auditoria: A, B, C1–C19, D1–D16) e 0.14.0 (mock: C20–C40, §6.3) | — | §9 |

### 8.1 Respostas do usuário (2026-12-02) — vinculantes

| # | Decisão |
|---|---|
| 8-1 | **Auth callout** (NATS ≥ 2.10) respondido pelo gateway, JWT de 300 s; o gateway derruba a conexão do nó isolado. |
| 8-2 | **`socialiteproviders/saml2`**. |
| 8-3 | **WebAuthn só como 2º fator** (`laravel/passkeys`, que substituiu `laragear/webauthn` em 2026-12-03 — docs/06), ao lado do TOTP; nunca login sem senha. |
| 8-4 | **Local + S3 + SFTP** (`league/flysystem-aws-s3-v3`, `league/flysystem-sftp-v3`). |
| 8-5 | **HSM PKCS#11 (`cryptoki`, testado com SoftHSM) e KSK offline** implementados. |
| 8-6 | **Cliente EPP genérico** (RFC 5730/5910), só `update` de DS, testado contra servidor EPP de teste em container. |
| 8-7 | **O projeto deixa de depender de PostgreSQL**: PostgreSQL continua padrão, mas MySQL e SQLite passam a ser aceitos (Control Plane e gateway). Funções que exigem PostgreSQL ficam desabilitadas com aviso na UI/wizard (ver §8.2). |
| 8-7b | **Gateway multi-banco** com `sqlx` (Postgres/MySQL/SQLite). Em MySQL/SQLite, `pg_notify` vira polling de revisão (~1 s). Só no PostgreSQL, com aviso: TimescaleDB e particionamento nativo dos query logs. |
| 8-8 | **Navegação do blueprint** com as telas do mock encaixadas (§6.2). |
| 8-9 | **Drivers novos Unbound e Genérico RFC**, com teste de contrato. |
| 8-10 | **Papéis `zone_manager` e `auditor`** acrescentados; matriz editável. |
| 8-11 | **Criar o provider Terraform e a coleção Ansible** como projetos do monorepo (`integrations/terraform-provider-magicdns` em Go com `terraform-plugin-framework`; `integrations/ansible-collection` = `magicdns.dns`), cobrindo zonas, registros, políticas e tokens via API v1. *(Linguagem/local: escolha técnica menor — registrada em docs/06 como pendente de revisão.)* |
| 8-12 | **Relato vai ao rastreador do projeto**: `MAGICDNS_ISSUE_TRACKER_URL` configurável (ex.: `…/issues/new`); o botão abre a issue pré-preenchida no navegador (sem token no servidor). Sem URL configurada, o botão fica oculto e o relato é só copiado. |
| 8-13 | **GeoIP local com DB-IP Lite** (MMDB, CC-BY; comando agendado baixa/atualiza; sem base = coluna mostra rede interna/externa). **Telemetria anônima opt-in** no wizard, enviada só se `MAGICDNS_TELEMETRY_URL` estiver definido; o payload exato é mostrado antes de ativar. |
| 8-14 | **TimescaleDB com compressão após 2 dias**, imagem só no perfil `timescale`. |
| 8-15 | **Roteador dinâmico** somente leitura em `/public/v1`, rascunho até publicar. |
| 8-16 | **Uma onda só: 0.13.0.** |

### 8.2 Multi-banco (decisão 8-7) — contrato

- Laravel: migrações portáveis (sem SQL específico de PG fora de blocos `if ($driver === 'pgsql')`); `jsonb`→`json`, `inet`/`cidr`→`string` validado, arrays→json, `ILIKE`→`LOWER() LIKE`, índices parciais/GIN só no PG. Views `gw_v1_*` reescritas em SQL portável (uma por dialeto quando necessário).
- Recursos só-PostgreSQL (desabilitados com aviso): TimescaleDB, particionamento nativo/`pg_partman` dos query logs (MySQL/SQLite usam tabela simples com poda por data), `LISTEN/NOTIFY` (substituído por polling de `revision`). Auditoria imutável: gatilho por dialeto (PG/MySQL/SQLite suportam `BEFORE UPDATE/DELETE` que aborta).
- Gateway: `sqlx` com `Any`/por feature; `MAGICDNS_GATEWAY_DATABASE_URL` aceita `postgres://`, `mysql://`, `sqlite://`; publisher escolhe `pg_notify` ou polling.
- Wizard (M-SETUP): PostgreSQL (padrão), MySQL, SQLite; ao escolher MySQL/SQLite mostra a lista de funções indisponíveis. Página de Sistema mostra o banco ativo e alertas.
- CI: suíte Pest roda em PostgreSQL e, num job extra, em SQLite e MySQL (subset de integração).

---

## 9. Roadmap

### 9.1 Linha nova na tabela de ondas

```
| 12 | 0.13.0 | Completude da documentação original | ⏳ |
```

### 9.2 Seção nova (antes de "Rodada de hardening"), texto exato

```markdown
## Onda 12 — Completude da documentação original (v0.13.0) ⏳

Objetivo: fechar toda diferença entre o que foi entregue e os documentos originais (docs 01–05, identidade visual
e o mock). Contrato de implementação em `docs/16_COMPLETUDE.md`.

- [ ] Contratos: proto aditivo (concessões de UPDATE, view isolada, `NodeConfig`, `ForwardUpdate`, respostas e EDE na telemetria, métricas e alertas no heartbeat, logs de nó, `Reload`/`ZoneDump`), views-contrato e canais novos.
- [ ] Protocolo: curingas RFC 4592 (com DNSSEC), IXFR incremental como primário e secundário (journal curto, fallback AXFR), RFC 2136 com TSIG encaminhado ao Control Plane, zona `master` como apelido de nativa com transferência.
- [ ] Patricia/Radix para todos os CIDRs (ACL, recursão, RRL, políticas, views); blocklists seguem em hashes ordenados; docs 02–03 ajustados.
- [ ] Resolvedor: upstream DoQ (`quic://`) e DoH/3 (`h3://`) com reuso de conexão, root hints IPv6 e recursão só-IPv6, cache negativo e prefetch configuráveis, opções de EDNS/endurecimento/RRL do mock.
- [ ] Views com herança opcional da view padrão; vínculo zona↔cluster com entrega e subjects NATS por cluster; escopo de equipe por cluster exato.
- [ ] NATS: permissões por nó e revogação de nós isolados; E2E gateway + NATS no CI.
- [ ] Configuração dos nós gerida pelo Control Plane (global → cluster → nó) distribuída pelo gateway, com fallback ao TOML.
- [ ] Heartbeat com CPU/RAM/sockets/QPS e histograma p50/p99; alertas locais do nó; incidentes de upstream fora, cache esgotado, certificado TLS e chave DNSSEC a expirar, reassinatura atrasada.
- [ ] Admin/CLI: `reload`, `zone dump`, `--verbose`, `--node`, `health check --all-nodes`, `zone list --view`, `zone add` completo, `filter blocklist update --all`, `filter rule add`, `cache flush` remoto, `node isolate --reason`.
- [ ] TUI: Overview conforme o wireframe, busca `/` + Esc, Enter inspeciona a linha, Tab/Shift+Tab, modo remoto e Incident Center local e remoto (F2 = ACK).
- [ ] Telemetria: respostas (IPs) nos query logs ponta a ponta, adaptador TimescaleDB (repositório + sink) com teste de contrato, query logs de AdGuard/Pi-hole, auditoria imutável (gatilho + cadeia de hash).
- [ ] Drivers: RPZ em BIND9 e PowerDNS Recursor a partir do bundle, avisos de sync na UI/API, edição de credenciais, modo de bloqueio padrão editável, drivers Unbound e Genérico RFC, testes de contrato no CI.
- [ ] API v1: `PUT /zones/{zone}`, clusters, saúde dos nós, overview, concessões de UPDATE, configuração de nós, ACLs.
- [ ] Script de instalação de nó (`curl | sh` + token), usado no passo 2 da Tela 4.
- [ ] Web (blueprint): sidebar colapsável, indicador de saúde e seletor global de cluster, entradas DNSSEC & Chaves e Tokens de API, gráficos em tempo real (Reverb, 1 s), paleta com registros e incidentes, variação de 24 h, drawer com CPU/RAM/QPS/uptime e arestas animadas, filtro por tipo e `N/M nós`, tabela de registros virtualizada com edição inline e comentário, TSIG na zona secundária, respostas na linha do Query Log.
- [ ] Web (mock): assistente de instalação, dashboard completo (períodos, vencimentos, distribuições, segurança), DNS interno, transferências, servidores (detalhe e formulário de 7 passos), registro de acessos, usuários/perfis/permissões, logs do sistema, integrações, APIs de consulta, chaves e webhooks, configurações (11 abas: geral, zonas e SOA, DNSSEC, transporte cifrado, resolução e cache, segurança, transferências, logs e retenção, integrações com SSO SAML, notificações, backup), meu perfil, central de notificações, relato de problema.
- [ ] Zonas de catálogo (RFC 9432), modelos de registros, publicação em duas etapas e aprovação, política DNSSEC por zona e rotação manual.
- [ ] Benchmarks: cenário 4 pelo caminho real (Control Plane → gateway → NATS) e cenário 2 iterativo com hierarquia de raiz local.
- [ ] Checagem do Fable e correções.
```

### 9.3 Linhas do `ROADMAP.md` a corrigir

| Onda | Linha atual (trecho) | Correção |
|---|---|---|
| 2 | "…convergência por polling (`CheckState` → snapshot), todas as zonas em todo nó." | Acrescentar "(vínculo zona↔cluster na Onda 12)" |
| 2 | "fuzzing contínuo com `cargo-fuzz` ficou para a rodada de hardening" | "…entregue na 0.12.1" |
| 3 | "Deltas no NATS (`magicdns.zone.delta`, ver pendências em docs/06)…" | Acrescentar "; subjects por cluster na Onda 12" |
| 3 | "Heartbeat a cada 10 s atualizando estado e `node_zone_sync`…" | Acrescentar "(sem CPU/RAM/sockets/QPS — Onda 12)" |
| 3 | "Pendente (hardening): E2E automatizado com gateway + NATS no CI; revogação e permissões por nó no NATS." | "Movido para a Onda 12: …" |
| 4 | "`magic-dns-tui`… F1/F5/F6…" | Acrescentar "(Overview simplificado; wireframe completo, busca e modo remoto na Onda 12)" |
| 4 | "Adiado (docs/06): … flags `--verbose`/`--node`, `health check`, busca e modo remoto na TUI → hardening" | "… → Onda 12" |
| 5 | "Forwarder condicional (UDP/TCP/DoT/DoH upstream)…" | Acrescentar "(DoQ e DoH/3 upstream na Onda 12)" |
| 5 | "Resolvedor recursivo próprio…" | Acrescentar "(root hints só IPv4; IPv6 na Onda 12)" |
| 5 | "…prefetch a 90% do TTL…" | "…prefetch fixo a 90% do TTL e TTL negativo fixo (configuráveis na Onda 12)" |
| 6 | "…`RegexSet`, CIDR v4/v6…" | "…CIDR v4/v6 por varredura linear (Patricia/Radix na Onda 12)" |
| 6 | "Meta: 1M domínios ≈ 8 MB e ~250 ns por consulta (benchmark local; validação em hardware real pendente)." | Remover "; validação em hardware real pendente" |
| 7 | "…interfaces plugáveis para ClickHouse/Timescale (`QueryLogRepository`, `QueryLogSink`)." | "…só as interfaces; adaptador TimescaleDB na Onda 12" |
| 7 | "Web: Tela 1 (Overview com KPIs e séries temporais), … Tela 7…" | Acrescentar "(sem variação de 24 h, tempo real por Reverb no Overview e IPs de resposta — Onda 12)" |
| 7 | "Módulo `Telemetry`: incidentes…" | Acrescentar "(expiração de chave/certificado, cache e upstream na Onda 12)" |
| 8 | "RRL, ACLs por CIDR, TSIG; AXFR/IXFR + NOTIFY como master e slave." | "…AXFR + NOTIFY como primário e secundário; pedido IXFR respondido com a zona inteira (IXFR incremental, tipo `master` e RFC 2136 na Onda 12)" |
| 8 | "Validação pendente em hardware real: DS publicado em registro real…" | **Remover a linha** |
| 9 | "Drivers: PowerDNS Auth e Recursor (REST), BIND9…, AdGuard Home, Pi-hole v6" | Acrescentar "(RPZ em BIND9/Recursor e query logs de AdGuard/Pi-hole na Onda 12)" |
| 9 | "Web: Tela 4 (catálogo de drivers + wizard de 3 passos)." | Acrescentar "(comando de instalação do nó no passo 2 na Onda 12)" |
| 9 | "Validação pendente em hardware real: BIND secundário…" | **Remover a linha** |
| 10 | "Split-horizon (views por CIDR) ponta a ponta." | Acrescentar "(herança da view padrão sempre ligada; opção por view na Onda 12)" |
| 10 | "API pública `/api/v1` (zonas, registros, nós, views)…" | Acrescentar "(`PUT /zones/{zone}` e clusters na Onda 12)" |
| 10 | "Tipos restantes: …" | Acrescentar "(curingas RFC 4592 na Onda 12)" |
| 10 | "Command Palette (`Ctrl+K`)…" | Acrescentar "(busca de registros por IP/FQDN e de incidentes na Onda 12)" |
| 11 | "Suíte de benchmarks… nos 4 cenários obrigatórios…" | Acrescentar "(cenário 2 via forwarders e cenário 4 sem o caminho real — refeitos na Onda 12)" |
| 11 | "Teste de estresse: soak de 35 min sem panics/leaks aqui; **72 h pendente em hardware real**." | "Teste de estresse: soak de 35 min sem panics/leaks." |
| 11 | "Metas medidas em hardware não-alvo (…). **Validação pendente em hardware real** (…)." | Manter os números; remover a frase em negrito e o parêntese final |
| Hardening | "Próximas rodadas 0.12.x: … (p. ex. revogação de nó no NATS, incidente de re-assinatura atrasada, ZSK por TTL, limites do cache por bytes, curingas RFC 4592). Validações em hardware/cluster real." | "Próximas rodadas: ZSK por TTL e limites do cache por bytes (demais itens movidos para a Onda 12)." — remover "Validações em hardware/cluster real" |
| Fora de escopo | "DHCP integrado, GeoDNS…" | Acrescentar: "Testes em hardware real, de longa duração (72 h) e em ARM físico não fazem parte do Roadmap." |

Ao fechar a onda: marcar os itens, `VERSION`/`Cargo.toml` = `0.13.0`, `CHANGELOG.md`, registrar as respostas do §8 em
`docs/06_DECISOES_DAS_ONDAS.md`. **1.0.0 continua dependendo de autorização explícita.**
