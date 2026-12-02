# Especificação de Dados, Replicação e Performance: Magic-DNS

**Versão:** 1.0.0

**Status:** Especificação Técnica

**Documentos Relacionados:** `01_PRD_MAGIC_DNS.md`, `02_ARCHITECTURE_AND_MODULARITY.md`

---

## 1. Arquitetura Dual-Tier de Armazenamento

Em servidores DNS de alta capacidade, a latência de resolução deve permanecer na casa dos microssegundos ($\mu\text{s}$). Um banco de dados relacional tradicional (como PostgreSQL ou MySQL) introduz *overhead* de rede, *parsing* SQL, planejamento de query e bloqueios transacionais que inviabilizam o uso direto no caminho crítico (*hot path*) de resolução de pacotes UDP/TCP.

Para conciliar integridade relacional, auditoria rica e velocidade de resolução em nível de RAM, o **Magic-DNS** utiliza uma arquitetura **Dual-Tier** (com uma camada analítica opcional para volumes massivos de telemetria):

| Camada | Engine de Banco | Localização | Perfil de Carga | Responsabilidade |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1 (Control Plane)** | **PostgreSQL 16/17+** | Centralizado (HA) | *Write/Read* transacional, relacional, *ACID* | Fonte única da verdade (zonas, registros, nós, políticas, RBAC, auditoria, incidentes). |
| **Tier 2 (Data Plane)** | **LMDB** (via crate `heed`) | Embarcado em cada nó (`magic-dnsd`) | $99.9\%$ Leitura (*Zero-Lock*, `mmap`) | Armazenamento local persistente de zonas, registros binários, políticas compiladas e estado de replicação. |
| **Tier 3 (Telemetria Opcional)** | **PostgreSQL Particionado** (padrão) ou **ClickHouse / TimescaleDB** (Enterprise) | Centralizado | *Append-Only* massivo (Time-Series) | Ingestão em *batch* de milhões/bilhões de *Query Logs* e agregações analíticas para dashboards. |

### 1.1. Por que LMDB no Data Plane (vs. RocksDB e SQLite)?

A escolha do **LMDB (Lightning Memory-Mapped Database)** — mesma tecnologia utilizada no backend de altíssima performance do PowerDNS — fundamenta-se nas características do tráfego DNS:

1. **Leituras *Zero-Copy* e *Zero-Lock*:** O LMDB mapeia o arquivo de banco diretamente no espaço de endereçamento virtual do processo (`mmap`). As *worker threads* de resolução leem páginas diretamente da memória cache do kernel Linux sem copiar buffers e sem adquirir *mutexes* ou bloqueios de leitura.
2. **Previsibilidade de Latência ($p99$):** Diferente do RocksDB (baseado em LSM-Trees), o LMDB usa uma *Copy-on-Write B+Tree*. Não há processos de *compaction* em segundo plano que causam picos de I/O e degradação de latência $p99$ sob carga constante.
3. **Cold Start Instantâneo:** Em caso de reinicialização do container/daemon `magic-dnsd`, o servidor não precisa carregar milhões de registros do PostgreSQL pela rede nem reconstruir índices em RAM antes de responder à primeira query; o arquivo LMDB local é mapeado em milissegundos.
4. **Resiliência a Falhas (Crash-Safe):** Operações de escrita (sincronização de zonas) são atômicas (ACID) usando *shadow paging*, garantindo que uma queda de energia nunca corrompa a base local do nó.

---

## 2. Modelagem Relacional do Control Plane (PostgreSQL)

Todas as tabelas utilizam **ULID (`CHAR(26)`)** como chave primária. Diferente do UUID v4 (aleatório), o ULID contém um prefixo de timestamp de 48 bits, preservando a localidade de inserção nas árvores B-Tree do PostgreSQL e evitando fragmentação de índices (*index page splits*).

### 2.1. Esquema Core (DDL de Referência)

```sql
-- =========================================================================
-- 1. TOPOLOGIA E NÓS (NS1, NS2, NS3, BIND9, PowerDNS, AdGuard, Pi-hole)
-- =========================================================================
CREATE TABLE clusters (
    id CHAR(26) PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    description TEXT,
    default_ttl INTEGER NOT NULL DEFAULT 300,
    anycast_ipv4 INET,
    anycast_ipv6 INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE nodes (
    id CHAR(26) PRIMARY KEY,
    cluster_id CHAR(26) REFERENCES clusters(id) ON DELETE SET NULL,
    name VARCHAR(100) NOT NULL UNIQUE,           -- ex: ns1.edge.corp, bind9-legacy
    role VARCHAR(20) NOT NULL,                   -- master | slave | edge | external
    driver_type VARCHAR(30) NOT NULL,            -- magic-dns | bind9 | powerdns_auth | powerdns_recursor | adguard | pihole
    sync_mode VARCHAR(20) NOT NULL DEFAULT 'managed', -- managed | import_only | monitor_only
    endpoint VARCHAR(255) NOT NULL,              -- gRPC URI ou HTTP API URL
    ipv4 INET,
    ipv6 INET,
    credentials_encrypted TEXT,                  -- JSON criptografado (AES-256-GCM): API Key, TSIG, mTLS fingerprint
    capabilities JSONB NOT NULL DEFAULT '{}',    -- Cache das capabilities reportadas pelo driver
    status VARCHAR(20) NOT NULL DEFAULT 'pending', -- pending | online | degraded | offline | isolated
    version VARCHAR(50),
    last_heartbeat_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_nodes_cluster_status ON nodes(cluster_id, status);
CREATE INDEX idx_nodes_driver ON nodes(driver_type);

-- =========================================================================
-- 2. ZONAS, VIEWS (SPLIT-HORIZON), REGISTROS E VERSIONAMENTO
-- =========================================================================
CREATE TABLE views (
    id CHAR(26) PRIMARY KEY,
    name VARCHAR(80) NOT NULL UNIQUE,            -- ex: default, internal_lan, external_wan
    match_cidrs JSONB NOT NULL DEFAULT '[]',     -- ex: ["10.0.0.0/8", "fd00::/8"]
    priority INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE zones (
    id CHAR(26) PRIMARY KEY,
    view_id CHAR(26) REFERENCES views(id) ON DELETE RESTRICT,
    name VARCHAR(255) NOT NULL,                  -- FQDN normalizado em lowercase (ex: example.com.)
    type VARCHAR(20) NOT NULL DEFAULT 'native',  -- native | master | slave | forward | stub
    serial BIGINT NOT NULL DEFAULT 1,            -- Formato YYYYMMDDnn ou monotônico
    soa_primary_ns VARCHAR(255),
    soa_admin_email VARCHAR(255),
    soa_refresh INTEGER NOT NULL DEFAULT 3600,
    soa_retry INTEGER NOT NULL DEFAULT 600,
    soa_expire INTEGER NOT NULL DEFAULT 1209600,
    soa_minimum INTEGER NOT NULL DEFAULT 300,
    dnssec_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    forwarders JSONB DEFAULT '[]',               -- Para zonas tipo 'forward' (IPv4/IPv6/DoH/DoT)
    masters JSONB DEFAULT '[]',                  -- Para zonas tipo 'slave' (AXFR/IXFR upstream)
    metadata JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (view_id, name)
);

CREATE TABLE records (
    id CHAR(26) PRIMARY KEY,
    zone_id CHAR(26) NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,                  -- Relativo ou FQDN (ex: www.example.com.)
    type VARCHAR(16) NOT NULL,                   -- A, AAAA, CNAME, ALIAS, MX, TXT, SRV, CAA, PTR, HTTPS, SVCB...
    content TEXT NOT NULL,                       -- Valor do registro (IPv4, IPv6, target, texto)
    ttl INTEGER NOT NULL DEFAULT 300,
    priority INTEGER,                            -- Para MX, SRV, URI
    weight INTEGER,                              -- Para SRV / Weighted RR
    port INTEGER,                                -- Para SRV
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    comment VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_records_zone_name_type ON records(zone_id, name, type);

CREATE TABLE zone_revisions (
    id CHAR(26) PRIMARY KEY,
    zone_id CHAR(26) NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    serial BIGINT NOT NULL,
    snapshot JSONB NOT NULL,                     -- Snapshot completo dos registros para Rollback em 1 clique
    diff_summary JSONB,                          -- Resumo de adições/remoções/alterações
    created_by CHAR(26),                         -- ULID do usuário ou token API
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_zone_revisions_zone_serial ON zone_revisions(zone_id, serial DESC);

CREATE TABLE dnssec_keys (
    id CHAR(26) PRIMARY KEY,
    zone_id CHAR(26) NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    key_type VARCHAR(10) NOT NULL,               -- KSK | ZSK | CSK
    algorithm VARCHAR(30) NOT NULL,              -- ECDSAP256SHA256 | ED25519
    key_tag INTEGER NOT NULL,
    public_key TEXT NOT NULL,
    private_key_encrypted TEXT NOT NULL,
    ds_record TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'active', -- prepublish | active | retiring | revoked
    rotate_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =========================================================================
-- 3. RASTREAMENTO DE REPLICAÇÃO (POR NÓ E POR ZONA)
-- =========================================================================
CREATE TABLE node_zone_sync (
    id CHAR(26) PRIMARY KEY,
    node_id CHAR(26) NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    zone_id CHAR(26) NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    synced_serial BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'pending', -- pending | syncing | synced | failed
    lag_ms INTEGER DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    synced_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (node_id, zone_id)
);

-- =========================================================================
-- 4. FILTRAGEM, BLOCKLISTS E POLÍTICAS (IPv4 / IPv6 FIRST-CLASS)
-- =========================================================================
CREATE TABLE blocklists (
    id CHAR(26) PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    source_url VARCHAR(512) NOT NULL,
    format VARCHAR(20) NOT NULL,                 -- hosts | domains | adblock | rpz
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    rules_count INTEGER NOT NULL DEFAULT 0,
    etag VARCHAR(255),                           -- Evita re-download desnecessário
    checksum_sha256 CHAR(64),
    refresh_interval_minutes INTEGER NOT NULL DEFAULT 720,
    last_fetched_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE filter_policies (
    id CHAR(26) PRIMARY KEY,
    name VARCHAR(120) NOT NULL UNIQUE,
    priority INTEGER NOT NULL DEFAULT 100,
    target_cidrs_v4 JSONB NOT NULL DEFAULT '[]', -- ex: ["192.168.10.0/24"]
    target_cidrs_v6 JSONB NOT NULL DEFAULT '[]', -- ex: ["2001:db8:10::/48"]
    target_macs JSONB NOT NULL DEFAULT '[]',
    block_mode VARCHAR(20) NOT NULL DEFAULT 'zero_ip', -- zero_ip | nxdomain | refused | custom_ip
    custom_block_ipv4 INET,
    custom_block_ipv6 INET,
    safe_search_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    blocked_services JSONB NOT NULL DEFAULT '[]', -- ex: ["tiktok", "gambling"]
    blocklist_ids JSONB NOT NULL DEFAULT '[]',
    schedule_cron JSONB,                         -- Janelas de horário para controle parental/corporativo
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE filter_rules (
    id CHAR(26) PRIMARY KEY,
    policy_id CHAR(26) REFERENCES filter_policies(id) ON DELETE CASCADE, -- NULL = regra global
    action VARCHAR(10) NOT NULL,                 -- allow | deny
    match_type VARCHAR(15) NOT NULL,             -- exact | wildcard | regex
    pattern VARCHAR(512) NOT NULL,
    comment VARCHAR(255),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =========================================================================
-- 5. TELEMETRIA, INCIDENTES E LOGS PARTICIONADOS
-- =========================================================================
CREATE TABLE incidents (
    id CHAR(26) PRIMARY KEY,
    node_id CHAR(26) REFERENCES nodes(id) ON DELETE SET NULL,
    zone_id CHAR(26) REFERENCES zones(id) ON DELETE SET NULL,
    severity VARCHAR(10) NOT NULL,               -- info | warn | crit
    category VARCHAR(40) NOT NULL,               -- heartbeat_lost | sync_failed | dnssec_expiry | anomaly_dga
    title VARCHAR(255) NOT NULL,
    details TEXT,
    trace_logs TEXT,                             -- Snapshot dos últimos logs antes da falha
    status VARCHAR(20) NOT NULL DEFAULT 'open',  -- open | acknowledged | resolved
    ack_by CHAR(26),
    ack_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_incidents_status_severity ON incidents(status, severity, created_at DESC);

-- Tabela de Query Logs com particionamento nativo por tempo (diário/horário)
CREATE TABLE query_logs (
    logged_at TIMESTAMPTZ NOT NULL,
    node_id CHAR(26) NOT NULL,
    client_ip INET NOT NULL,                     -- Suporte nativo a IPv4 e IPv6 no tipo INET
    qname VARCHAR(255) NOT NULL,
    qtype VARCHAR(16) NOT NULL,
    rcode VARCHAR(16) NOT NULL,                  -- NOERROR | NXDOMAIN | SERVFAIL | REFUSED
    protocol VARCHAR(10) NOT NULL,               -- udp | tcp | dot | doh | doq
    resolution_source VARCHAR(20) NOT NULL,      -- cache | auth | upstream | blocked
    latency_us INTEGER NOT NULL,                 -- Latência em microssegundos
    matched_rule VARCHAR(255)
) PARTITION BY RANGE (logged_at);
```

### 2.2. Views de contrato para o gateway

O `magic-dns-gateway` (ADR-008) lê o PostgreSQL diretamente, mas apenas pelo contrato abaixo:

* **Role somente leitura:** a role do gateway lê apenas views versionadas e não tem permissão de escrita nas tabelas de domínio.
* **Views versionadas:** o nome carrega a versão do contrato. Mudança incompatível cria nova versão (`gw_v2_*`), e a anterior é mantida até o gateway migrar. As views são testadas no CI.
  * `gw_v1_zone_snapshot`: zona com registros e `serial` correntes (`StreamZoneSnapshot` e `CheckState`).
  * `gw_v1_zone_revisions`: revisões com `serial` e deltas (`StreamZoneDeltas`).
  * `gw_v1_views`: views de split-horizon (`view_id`, `name`, `match_cidrs text[]`, `priority`), devolvidas no
    `CheckState`; mudanças avisam por `pg_notify('magicdns_views_changed', '{}')` → NATS `magicdns.views.updated`
    (docs/14 §1). Demais contratos `gw_v1_*` de filtragem, telemetria e segurança: docs/10, docs/11 e docs/12.
* **Telemetria:** a única permissão de escrita da role é `INSERT` em `query_logs`. O gateway grava os lotes de telemetria recebidos dos agentes via `COPY`.

---

## 3. Layout de Dados no Agente Rust (LMDB)

No nó `magic-dnsd`, o ambiente LMDB (`/var/lib/magic-dns/data.mdb`) é particionado em **Sub-Databases (Named DBs)** otimizadas para acesso em $O(\log N)$ ou $O(1)$ com desserialização *zero-copy* utilizando a crate **`rkyv`** (Archived Zero-Copy Deserialization).

### 3.1. Estrutura das Sub-Databases LMDB

| Sub-Database | Formato da Chave (Binário) | Valor Serializado (`rkyv`) | Propósito |
| :--- | :--- | :--- | :--- |
| `meta` | `b"node_state"`, `b"filter_rev"` | `NodeMeta { revision, last_sync_ts }` | Controle de versão local para cálculo de deltas na reconexão. |
| `zones` | `view_id (u16 BE) + reversed_fqdn` | `ZoneHeader { serial, soa, dnssec_cfg }` | Metadados da zona e lookup rápido de *Zone Cut*. |
| `rrsets` | `view_id (u16 BE) + reversed_fqdn + qtype (u16 BE)` | `ArchivedRRSet { ttl, records[], rrsig }` | Armazenamento direto de RRsets pré-codificados em *wire-format* DNS. |
| `policies` | `policy_id (u32 BE)` | `CompiledPolicy { cidrs_v4, cidrs_v6, mode }` | Políticas de filtragem para reconstrução rápida da árvore em RAM. |
| `filter_blob` | `b"bundle"`, `b"list:<id>"` | Bundle JSON e listas compiladas | Domínios: vetor ordenado de hashes de rótulos invertidos; CIDRs: Patricia de 32/128 bits montada em RAM a partir do bundle. Permite carregamento instantâneo no boot. |
| `journal` | `zone_id + 0x00 + view_id (u16 BE) + from_serial (u64 BE)` | `Entry { to_serial, SOAs, removed[], added[] }` (RRs em *wire-format*) | Diário IXFR (docs/16 A2): gravado na mesma transação que muda a zona (snapshot → diff, delta, IXFR recebido); poda por `transfer.journal_revisions`/`journal_max_bytes`; zona nova ou diff acima do limite zera o diário da zona. |

### 3.2. Otimização de Chaves com Domínio Invertido (*Reversed-Label Key*)

Os nomes de domínio no LMDB são armazenados com os rótulos invertidos e separados por byte nulo (`0x00`):

* `api.corp.example.com.` $\rightarrow$ `com\0example\0corp\0api\0`

**Vantagens técnicas:**
1. **Agrupamento por Zona:** Todos os registros de uma mesma zona ficam fisicamente contíguos nas páginas de memória da B+Tree, maximizando o aproveitamento da cache L1/L2/L3 da CPU.
2. **Suporte Eficiente a Wildcards (`*.corp.example.com`) e NSEC:** A busca por subdomínios ou pelo registro lexicograficamente adjacente (exigido pelo DNSSEC NSEC) torna-se uma varredura de cursor sequencial na mesma página de memória.
3. **Pré-codificação em *Wire-Format*:** Os dados dos registros (`RDATA`) já são armazenados no formato binário final de pacote DNS (RFC 1035), eliminando a conversão de strings (ex.: parsear `"2001:db8::1"` para 16 bytes) durante o atendimento de consultas.

---

## 4. Protocolos de Sincronização e Replicação Multi-Nó

Para suportar clusters extensíveis (`NS1`, `NS2`, `NS3`, ..., `NSn`) com consistência rápida e interoperabilidade com o ecossistema DNS global, o sistema opera com **dois planos de replicação complementares**.

### 4.1. Plano A: Replicação Moderna Event-Driven (NATS + gRPC)

Utilizada entre o Control Plane e todos os nós nativos `magic-dnsd`:

1. **Propagação em Tempo Real (Push via NATS):**
   * Ao publicar uma alteração na zona `example.com` (serial `2026111901` $\rightarrow$ `2026111902`), o Control Plane emite `pg_notify`; o `magic-dns-gateway` calcula o delta e publica uma mensagem Protobuf `ZoneDelta` no tópico `magicdns.zone.delta` (ADR-010; tópico por cluster quando houver vínculo zona↔cluster).
   * Todos os nós inscritos recebem o *delta* (apenas os registros adicionados/removidos) em $< 10\text{ ms}$ e aplicam uma única transação de escrita no LMDB. A confirmação (*ACK*) chega ao Control Plane pelo heartbeat do nó (seriais locais a cada 10 s), que atualiza `node_zone_sync`.
2. **Recuperação de Falhas e Nó Recém-Provisionado (Pull via gRPC):**
   * As chamadas gRPC desta seção (`CheckState`, `StreamZoneDeltas`, `StreamZoneSnapshot`) são atendidas pelo `magic-dns-gateway` (ADR-008), que lê as views contrato descritas na §2.2.
   * Se o nó `NS3` ficou offline por 2 horas e perdeu mensagens NATS, ao reconectar ele compara seu `synced_serial` local com o `current_serial` informado no handshake gRPC (`SyncService.CheckState`).
   * Se a diferença for pequena ($\le 50$ revisões), o agente baixa apenas os deltas perdidos (`StreamZoneDeltas`).
   * Se for um nó novo ou muito defasado, o agente executa um `StreamZoneSnapshot` comprimido com **Zstd**, gravando diretamente em uma transação *bulk* do LMDB.
3. **Resolução de Conflitos / Split-Brain:**
   * O Control Plane é sempre a autoridade canônica (*Single Source of Truth*) para zonas do tipo `native`/`master`. Nós de borda nunca aceitam mutações de zona conflitantes fora da sequência de `serial` do Control Plane.

### 4.2. Plano B: Replicação Padrão RFC (AXFR / IXFR + NOTIFY + TSIG)

Essencial para integração com servidores externos (**BIND9**, **PowerDNS**, **Knot DNS**, provedores secundários de ISP):

* **MagicDNS como Master (Hidden Master ou Primary):**
  * Ao atualizar uma zona, o nó `magic-dnsd` designado envia pacotes **DNS NOTIFY** (RFC 1996) para os IPs dos *slaves* configurados.
  * Os *slaves* conectam via TCP (porta 53) autenticados com chave **TSIG** (`HMAC-SHA256` ou `HMAC-SHA512`) e requisitam **IXFR** (transferência incremental usando o histórico de deltas) ou **AXFR** (transferência completa).
* **MagicDNS como Slave (Secondary):**
  * O `magic-dnsd` pode escutar `NOTIFY` de um servidor BIND9 legado, puxar a zona via `IXFR`/`AXFR`, armazená-la no LMDB local e reportar o novo `serial` ao Control Plane para visibilidade no painel.

---

## 5. Engenharia de Otimização Extrema (Alvo: Superar BIND9 e PowerDNS)

Para atingir a meta de $\ge 100.000$ QPS por nó em hardware modesto e latência $p99 < 1\text{ ms}$, o `magic-dnsd` implementa um conjunto rigoroso de otimizações de baixo nível:

### 5.1. Otimizações de Rede e Kernel (Linux)

* **`SO_REUSEPORT` com Arquitetura *Shared-Nothing* por Núcleo:**
  * O daemon instancia $N$ *worker threads* (onde $N$ é o número de núcleos físicos de CPU disponíveis). Cada thread abre seu próprio socket UDP/TCP vinculado à porta `53` com `SO_REUSEPORT` e `IPV6_V6ONLY = 0` (ou sockets dedicados IPv4 e IPv6).
  * O kernel Linux faz o hash do 4-tuple (IP origem, porta origem, IP destino, porta destino) e entrega o pacote diretamente à fila do núcleo correspondente, eliminando contenção de *locks* no `accept`/`recv`.
* **Batching de Syscalls (`recvmmsg` / `sendmmsg`) e `io_uring`:**
  * Em modo padrão Linux, o uso de `recvmmsg` e `sendmmsg` permite ler e enviar lotes de até 64 pacotes UDP em uma única transição de contexto (*syscall*).
  * Em kernels Linux $\ge 5.15$ (ex.: Ubuntu 24.04+, Talos Linux), o modo `io_uring` (*submission/completion ring buffers* compartilhados entre kernel e userspace) reduz drasticamente o *overhead* de I/O de rede.
* **Zero-Copy Packet Parsing e Buffers Pré-Alocados:**
  * Cada *worker thread* mantém um *pool* fixo (*slab*) de buffers de 4096 bytes (tamanho máximo EDNS0). O pacote recebido é decodificado via *slices* (`&[u8]`) diretamente sobre o buffer, e a resposta é montada *in-place* (reaproveitando o cabeçalho e a seção Question), resultando em **zero alocações na *heap*** durante um *cache hit*.

### 5.2. Arquitetura de Cache L1 Lock-Free

* **Cache Sharded / RCU:** O cache L1 em memória utiliza particionamento (*sharding*) por hash do `(view_id, qname, qtype)` para evitar *cache line bouncing* entre núcleos da CPU.
* **Política de Evicção W-TinyLFU:** Utiliza algoritmos modernos de alta taxa de acerto (como implementados na crate `moka`), protegendo o cache contra *cache pollution* causada por ataques de subdomínios aleatórios (*Random Subdomain Attack* / Water Torture).
* **Serve-Stale & Background Prefetching:** Quando um registro popular atinge $90\%$ do seu TTL, a resposta atual é entregue instantaneamente ao cliente ($< 200\text{ }\mu\text{s}$) enquanto uma tarefa assíncrona de baixa prioridade renova o registro no upstream sem bloquear a thread de resposta.

### 5.3. Otimização de IPv6 e Síntese DNS64

* **Lookup Unificado IPv4/IPv6:** domínios ficam em vetor ordenado de hashes de rótulos invertidos; CIDRs (ACL, `recursion.allow`, `rrl.exempt`, concessões de transferência, views e políticas de clientes) ficam em **Patricia de 32 bits e de 128 bits** com compressão de caminho (IPv4 mapeado em IPv6 é normalizado para IPv4). O custo é proporcional ao número de prefixos distintos no caminho do endereço (no máximo 33/129 nós), sem alocação; com 10.000 CIDRs o lookup fica abaixo de 150 ns.
* **DNS64 Fast-Path:** Quando uma rede IPv6-only consulta um registro `AAAA` e o domínio possui apenas `A`, o sintetizador combina o prefixo configurado (ex.: `64:ff9b::/96`) com os 32 bits do endereço IPv4 usando operações *bitwise* diretas em registradores `u128`, sem manipulação de strings.

---

## 6. Protocolo de Benchmark e Validação de Performance

Para validar empiricamente o atingimento das metas frente ao BIND9 e PowerDNS, o repositório incluirá uma suíte reproduzível de benchmarks (`deploy/benchmarks/`):

* **Ferramentas:** `dnsperf` e `flamethrower` rodando em gerador de carga isolado na mesma rede 10GbE.
* **Cenários de Teste Obrigatórios:**
  1. **Autoritativo Puro (100k zonas / 1M registros no LMDB):** Medição de QPS máximo sustentado e latência $p50$, $p95$, $p99$ em IPv4 e IPv6.
  2. **Recursivo Cache Hit (95% hit ratio):** Comparação direta com BIND9 e PowerDNS Recursor no mesmo hardware (4 vCPUs / 4 GB RAM).
  3. **Motor de Filtragem sob Carga (1M domínios bloqueados + 500 Regex):** Medição do *overhead* adicional introduzido pela engine `magic-dns-filter` (meta: incremento de latência $< 50\text{ }\mu\text{s}$).
  4. **Sobrecarga de Atualização (Write Storm):** Disparo de 1.000 atualizações de zona por minuto via NATS enquanto o nó sustenta $50.000$ QPS de leitura, verificando ausência de quedas de pacotes (*zero packet loss*).