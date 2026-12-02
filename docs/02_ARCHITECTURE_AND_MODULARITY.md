# Arquitetura do Sistema e Modularidade: Magic-DNS

**Versão:** 1.0.0  
**Status:** Especificação Técnica  
**Documento Relacionado:** `01_PRD_MAGIC_DNS.md`

---

## 1. Visão Arquitetural Geral

O **Magic-DNS** adota o padrão arquitetural de **Separação Estrita entre Plano de Controle (Control Plane) e Plano de Dados (Data Plane)**. Essa separação garante que a produtividade no desenvolvimento de interfaces ricas, integrações corporativas e regras de negócio (PHP/Laravel + Vue/Inertia) não comprometa em nenhum momento a latência, o throughput e a estabilidade da resolução de pacotes DNS na borda (Rust).

### 1.1. Diagrama de Topologia Macro

```text
                       ┌──────────────────────────────────────────────────┐
                       │             CONTROL PLANE (Web / API)            │
                       │  Laravel 13 (Modular) + Vue 3 + Inertia + Tailwind│
                       └───────────┬──────────────────────────┬───────────┘
                                   │                          │
                     ┌─────────────▼─────────────┐  ┌─────────▼──────────┐
                     │  PostgreSQL (Fonte Única) │  │ NATS / Redis Bus   │
                     │  ULIDs + JSONB + Auditoria│  │ (Eventos & Deltas) │
                     └─────────────┬─────────────┘  └─────────┬──────────┘
                                   │ views contrato (RO)      │
                     ┌─────────────▼─────────────┐            │
                     │ magic-dns-gateway (Rust)  │            │
                     │ gRPC mTLS dos agentes     │            │
                     │ HTTP interno → Laravel    │            │
                     └─────────────┬─────────────┘            │
          ┌────────────────────────┼──────────────────────────┼──────────────────────┐
          │ (gRPC mTLS via gateway)│ (NATS Pub/Sub)           │ (Drivers Modulares)  │
          ▼                        ▼                          ▼                      ▼
┌──────────────────────────────┐                 ┌────────────────────────┐ ┌───────────────────┐
│   DATA PLANE NATIVO (Rust)   │                 │  SERVIDORES LEGADOS /  │ │   FILTROS DE REDE │
│  NS1 / NS2 / NS3 (magic-dnsd)│◄─── AXFR/IXFR ─►│  ENTERPRISE EXTERNOS   │ │   EXTERNOS        │
│  • UDP/TCP/DoH/DoT/DoQ       │     (TSIG)      │  • BIND9 (RNDC/RFC2136)│ │ • AdGuard Home    │
│  • LMDB Local (Zero-Lock)    │                 │  • PowerDNS (REST API) │ │ • Pi-hole (v6 API)│
│  • CLI & TUI via Unix Socket │                 └────────────────────────┘ └───────────────────┘
└──────────────┬───────────────┘
               │ (BGP Anycast / MetalLB / Dual-Stack IPv4 & IPv6)
               ▼
      [ Clientes DNS / ISPs / Redes Corporativas ]
```

### 1.2. Princípios Arquiteturais
1. **Zero Dependência Síncrona no Hot Path:** O agente `magic-dnsd` nunca realiza consultas HTTP ou SQL ao Control Plane para responder a uma query DNS. Tudo é resolvido a partir da RAM e do armazenamento mapeado em memória (LMDB).
2. **Estado Eventualmente Consistente e Convergente:** Toda mudança no Control Plane gera um evento versionado. Caso um nó perca conectividade temporariamente, ele converge automaticamente ao reconectar comparando seu `serial` / `revision_id` local.
3. **Agnosticismo de Engine:** O Control Plane trata o próprio agente `magic-dnsd` como um *Driver* (embora o mais completo). Isso elimina código condicional espalhado (`if ($node->type === 'bind')`) e permite adicionar novos servidores DNS sem tocar no núcleo de negócio.

---

## 2. Stack Tecnológico Detalhado

| Camada | Tecnologia | Versão Alvo | Papel na Arquitetura |
| :--- | :--- | :--- | :--- |
| **Control Plane (Backend)** | PHP / Laravel | PHP 8.4+ / Laravel 13 | API REST, orquestração de drivers, autenticação/RBAC, filas assíncronas e agendadores. |
| **Modularização Backend** | `nwidart/laravel-modules` | v12+ | Isolamento estrito de domínios (Bounded Contexts) dentro do monólito modular. |
| **Control Plane (Frontend)** | Vue 3 + Inertia.js + Tailwind CSS | Vue 3.5 / Inertia v3 / TW v4 | Interface reativa SPA-like sem a complexidade de manter dois projetos desacoplados. |
| **Visualização de Dados** | Apache ECharts | v5+ | Gráficos de séries temporais (QPS, latência, cache hit) e grafos de topologia de nós. |
| **Data Plane (Engine)** | Rust (`tokio`, `hickory-proto` (fora do hot path, ADR-009), `heed`/LMDB) | Edition 2024 | Servidor DNS de alta performance, motor de filtragem e telemetria assíncrona. |
| **Interfaces de Terminal** | Rust (`clap`, `ratatui`) | Latest Stable | Binários `magic-dns-cli` e `magic-dns-tui` comunicando via Unix Socket / gRPC. |
| **Comunicação Interna** | gRPC (`tonic (magic-dns-gateway)`) + NATS | HTTP/2 + mTLS | Sincronização em tempo real (Pub/Sub via NATS) e RPC de controle/snapshot (gRPC). |
| **Banco de Dados Central** | PostgreSQL | 16 / 17+ | Persistência relacional com ULIDs, particionamento de logs e JSONB para metadados. |

---

## 3. Arquitetura Modular do Control Plane (Laravel)

O Control Plane é construído como um **Monólito Modular** orientado a domínio. Módulos não acessam modelos Eloquent uns dos outros diretamente; a comunicação entre módulos ocorre por meio de **Contratos (Interfaces)**, **DTOs (Data Transfer Objects)** e **Eventos de Domínio**.

### 3.1. Estrutura de Diretórios (`control-plane/Modules/`)

```text
Modules/
├── Core/                  # Identidade, RBAC, ULIDs, Settings, Audit Log, Webhooks
│   ├── App/
│   │   ├── Concerns/      # HasUlid, Auditable
│   │   ├── Contracts/
│   │   └── Services/
├── Nodes/                 # Inventário de servidores (NS1, NS2...), Heartbeats, Grupos/Clusters
│   ├── App/
│   │   ├── Models/        # Node, Cluster, NodeCredential
│   │   ├── States/        # Online, Degraded, Offline, Isolated, Maintenance
│   │   └── Jobs/          # PollNodeHealthJob, ReconcileNodeStateJob
├── Zones/                 # Zonas, Registros, Validação RFC, DNSSEC, Snapshots/Rollback
│   ├── App/
│   │   ├── Models/        # Zone, Record, ZoneRevision, DnssecKey, View (Split-Horizon)
│   │   ├── Validators/    # RfcRecordValidator, CnameConflictValidator
│   │   └── Actions/       # UpsertRecordAction, PublishZoneAction, RollbackZoneAction
├── Filtering/             # Blocklists, Regex, Safe Search, Políticas por Cliente/CIDR
│   ├── App/
│   │   ├── Models/        # Blocklist, FilterRule, FilterPolicy, ClientGroup
│   │   └── Jobs/          # FetchExternalBlocklistJob, CompileFilterBundleJob
├── Telemetry/             # Ingestão de Query Logs, Métricas, Detecção de Anomalias, Incidentes
│   ├── App/
│   │   ├── Models/        # QueryLog, Incident, AlertRule, MetricSnapshot
│   │   └── Services/      # AnomalyDetectorService, IncidentManagerService
└── Drivers/               # Adaptadores para Engines DNS (MagicDNS, BIND9, PowerDNS, AdGuard, Pi-hole)
    ├── App/
    │   ├── Contracts/     # DnsEngineDriverInterface, SupportsFilteringInterface, etc.
    │   ├── Registry/      # DriverManager (Factory)
    │   └── Engines/
    │       ├── MagicDns/
    │       ├── PowerDns/
    │       ├── Bind9/
    │       ├── AdGuard/
    │       └── PiHole/
```

### 3.2. Fluxo de Orquestração de Mudanças (Write Path)
Quando um administrador altera um registro DNS na Web UI ou via API REST:
1. O módulo `Zones` valida o registro conforme as RFCs (ex.: IPv6 válido para `AAAA`, sem conflito de `CNAME`).
2. A transação no PostgreSQL salva o registro, incrementa o `SOA Serial` da zona e cria um `ZoneRevision` (snapshot para rollback).
3. O evento `ZoneUpdatedEvent(ZoneId, RevisionId)` é disparado.
4. O módulo `Nodes` identifica todos os nós vinculados àquela zona (ex.: `NS1`, `NS2`, `BIND9-Edge`, `PDNS-Sec`).
5. Para cada nó, um *Job* assíncrono na fila (`sync-high-priority`) invoca o driver correspondente via `DriverManager::for($node)->pushZone($zoneDto)`.
6. O status da sincronização (`pending`, `synced`, `failed`) e o `synced_serial` são atualizados na tabela pivô `node_zone_sync`. Se falhar após *retries* com backoff exponencial, o módulo `Telemetry` abre automaticamente um alerta no **Incident Center**.

---

## 4. Padrão Driver / Adapter (Integração com DNS Existentes)

Nem todos os servidores DNS suportam todas as funcionalidades (por exemplo, o BIND9 não possui conceito nativo de "Safe Search" estilo AdGuard, enquanto o AdGuard não gerencia zonas autoritativas complexas com DNSSEC como o PowerDNS).

Para resolver isso com elegância, utilizamos **Segregação de Interfaces (ISP)** e uma matriz de **Capabilities** declarada por cada driver.

### 4.1. Contratos de Driver (PHP)

```php
<?php

namespace Modules\Drivers\App\Contracts;

use Modules\Drivers\App\DTOs\ConnectionTestResult;
use Modules\Drivers\App\DTOs\NodeHealthDTO;
use Modules\Drivers\App\DTOs\ZoneDTO;
use Modules\Drivers\App\DTOs\SyncResult;

interface DnsEngineDriverInterface
{
    /** Retorna identificador único (ex: 'magic-dns', 'bind9', 'powerdns', 'adguard', 'pihole') */
    public function key(): string;

    /** Declara capacidades suportadas para habilitar/desabilitar recursos dinamicamente na UI */
    public function capabilities(): DriverCapabilitiesDTO;

    /** Valida conectividade, credenciais e versão do servidor remoto */
    public function testConnection(): ConnectionTestResult;

    /** Coleta métricas de saúde, uptime, QPS e estado do cache */
    public function getHealthMetrics(): NodeHealthDTO;

    /** Limpa o cache DNS globalmente ou para um domínio específico */
    public function flushCache(?string $domain = null): bool;
}

interface AuthoritativeDriverInterface extends DnsEngineDriverInterface
{
    public function pushZone(ZoneDTO $zone): SyncResult;
    public function deleteZone(string $zoneName): SyncResult;
    public function pullZones(): array; // Importação de zonas existentes no servidor legado
    public function enableDnssec(string $zoneName, array $options = []): SyncResult;
}

interface FilteringDriverInterface extends DnsEngineDriverInterface
{
    public function syncBlocklists(array $blocklistBundles): SyncResult;
    public function syncFilterPolicies(array $policies): SyncResult;
    public function syncCustomRewrites(array $rewrites): SyncResult;
}
```

### 4.2. Matriz de Implementação por Engine

| Engine / Driver | Protocolo de Comunicação | Autoritativo (Zonas/DNSSEC) | Filtragem (Blocklists/Policies) | Telemetria / Logs | Observações Técnicas |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **MagicDNS (`magic-dnsd`)** | gRPC (mTLS) + NATS Pub/Sub | Completo | Completo | Streaming nativo (Batch + DNSTap) | Suporte 100% nativo a todas as features do PRD, incluindo CLI/TUI e DNS64. |
| **PowerDNS (Auth)** | HTTP REST API (`/api/v1/servers/...`) | Completo | Não aplicável | Estatísticas via API | Suporte excelente a zonas, DNSSEC e metadados; envio de RRsets em lote (*PATCH*). |
| **PowerDNS (Recursor)** | HTTP REST API | Encaminhamento (`forward-zones`) | Limitado (RPZ) | Estatísticas via API | Ideal para gerenciar *forwarders*, cache flush e zonas RPZ de bloqueio. |
| **BIND9** | RNDC + RFC 2136 (DDNS/TSIG) + Agente Leve/SSH opcional | Completo | RPZ (Response Policy Zones) | Statistics Channel (XML/JSON) | Suporta modo *Hidden Master* (MagicDNS envia `NOTIFY` e BIND9 puxa via `IXFR`/`AXFR`). |
| **AdGuard Home** | HTTP REST API (`/control/...`) | Rewrites simples | Completo | Query Log via polling API | Sincroniza listas de filtros, regras customizadas, clientes persistentes e Safe Search. |
| **Pi-hole (v6+)** | HTTP REST API (`/api/...`) | Local DNS / CNAME | Completo | Query Log / Summary API | Gerencia listas (*adlists*), grupos, clientes e registros locais. |

### 4.3. Modos de Operação para Servidores Externos
Ao cadastrar um nó externo (ex.: BIND9 ou PowerDNS), o administrador escolhe o **Modo de Sincronização**:
* **Managed (Master -> External):** O Magic-DNS é a fonte da verdade e sobrescreve as zonas/regras no servidor externo.
* **Import / Discovery (External -> Master):** O Magic-DNS lê as zonas existentes no servidor legado para importação inicial sem risco de sobrescrita.
* **Monitor-Only:** O Magic-DNS apenas coleta métricas de saúde, QPS e alertas sem realizar alterações de escrita no servidor.

---

## 5. Arquitetura Interna do Data Plane (Engine Rust)

A engine do **Magic-DNS** é organizada como um **Cargo Workspace** contendo múltiplos crates desacoplados, permitindo reutilizar tipos de protocolo, lógica de validação e clientes gRPC entre o daemon, a CLI e a TUI.

### 5.1. Estrutura do Workspace Rust (`magicdns-core/`)

```text
magicdns-core/                 # Cargo workspace (raiz Rust)
├── Cargo.toml                 # Definição do workspace
├── crates/
│   ├── magic-dns-proto/       # Código Rust gerado a partir de proto/*.proto (tonic/prost)
│   ├── magic-dns-core/        # Estruturas de domínio, parser DNS zero-copy, RCU cache, LMDB wrapper
│   ├── magic-dns-filter/      # Motor de bloqueio (Domain Trie, Aho-Corasick, Regex Set, CIDR IPv4/v6)
│   ├── magic-dns-gateway/     # Gateway gRPC do Control Plane: mTLS dos agentes, tonic (ADR-008)
│   ├── magic-dns-cli/         # Binário CLI (clap)
│   └── magic-dns-tui/         # Binário TUI (ratatui)
magicdns-server/               # Binário magic-dnsd (daemon do servidor DNS)
```

### 5.2. Pipeline de Processamento de Pacotes (`magic-dnsd`)

Cada consulta DNS recebida percorre um pipeline determinístico e otimizado para minimizar alocações na *heap*:

```text
[ Socket UDP/TCP/DoT/DoH/DoQ (Dual-Stack IPv4/IPv6 + SO_REUSEPORT) ]
        │
        ▼
1. [ Rate Limiter (RRL) & ACL Check ] ──► (Drop / REFUSED / TC=1 se abuso)
        │
        ▼
2. [ Zero-Copy Packet Decoder ] ──► Extrai QNAME, QTYPE, QCLASS, EDNS0, Client IP
        │
        ▼
3. [ Filter Engine (Policies + Blocklists) ] ──► (Match Allowlist -> Segue | Match Denylist -> Sinkhole/NXDOMAIN)
        │
        ▼
4. [ Lock-Free L1 Cache (In-Memory RCU) ] ──► (Cache Hit -> Monta resposta & Envia | Prefetch se TTL < 10%)
        │
        ▼ (Cache Miss)
5. [ Authoritative Lookup (LMDB mmap) ] ──► (Zona Local + Split-Horizon View -> Assina/Retorna)
        │
        ▼ (Não Autoritativo)
6. [ Recursive Resolver / Forwarder ] ──► (Upstream DoH/DoT/UDP, Validação DNSSEC, Síntese DNS64 se aplicável)
        │
        ▼
7. [ Response Builder + L1 Cache Insert ] ──► Envia pacote ao cliente
        │
        ▼ (Canal Lock-Free MPSC — Não bloqueante)
8. [ Telemetry & DNSTap Dispatcher ] ──► Agrupa em batches e envia ao Control Plane / Prometheus / SIEM
```

### 5.3. Detalhes Críticos de Engenharia em Rust

* **Concorrência e I/O:**
  * Múltiplas *worker threads* (1 por núcleo físico de CPU, com opção de *CPU pinning*) executando `SO_REUSEPORT` no Linux para que o próprio kernel distribua os pacotes UDP sem contenção de *locks* no espaço de usuário.
  * Suporte configurável ao runtime assíncrono `tokio` padrão (`epoll`/`kqueue`) com *feature flag* para `io_uring` em kernels Linux modernos ($\ge 5.15$), reduzindo drasticamente o custo de *syscalls* sob cargas acima de $100.000$ QPS.
* **Motor de Filtragem (`magic-dns-filter`):**
  * **Domínios exatos e subdomínios:** vetor ordenado de hashes de rótulos invertidos (ex.: `com.tracker.ads`); cada sufixo do nome consultado é uma busca binária, em tempo $O(L \log N)$ sem alocação, onde $L$ é o número de rótulos.
  * **CIDRs (ACL, `recursion.allow`, `rrl.exempt`, concessões de transferência, views e políticas de cliente):** trie Patricia de 32 bits (IPv4) e de 128 bits (IPv6; IPv4 mapeado em IPv6 normalizado para IPv4), imutável após construída e trocada por `ArcSwap`. Views e políticas guardam o índice de prioridade: vence o menor índice entre os prefixos que casam.
  * **Expressões Regulares:** Compiladas em conjunto usando `regex::RegexSet`, executando todas as regras em uma única passagem sobre o nome do domínio.
  * **Atualização sem Downtime (ArcSwap / RCU):** Quando o Control Plane publica uma nova blocklist, o agente compila a nova Trie em uma *thread* de baixa prioridade e realiza uma troca atômica de ponteiro (`ArcSwap::store`), garantindo zero bloqueio nas *threads* de resolução.
* **Comunicação Local (CLI & TUI):**
  * O daemon `magic-dnsd` expõe um servidor gRPC local em um **Unix Domain Socket** (`/run/magic-dns/daemon.sock`) com permissões restritas (`0660`, grupo `magic-dns`).
  * A CLI e a TUI consomem métricas em tempo real (stream de QPS, alertas, logs ao vivo) e executam comandos locais (`cache flush`, `reload`, `zone dump`) diretamente pelo socket, funcionando mesmo se a rede externa ou o Control Plane estiverem inacessíveis.

---

## 6. Contratos de Comunicação e Segurança

### 6.1. Canais de Comunicação
1. **Control Plane $\leftrightarrow$ Agentes (`magic-dnsd`):**
   * **NATS (Pub/Sub):** Usado para *push* imediato de eventos leves (ex.: `dns.zone.updated`, `dns.filter.updated`, `dns.cache.flush`).
   * **gRPC (HTTP/2 + Protobuf):** Usado para operações *request/response* e transferência de payloads maiores (registro de nó, download de snapshot completo de zona, streaming de lotes de logs de telemetria).
   * **Terminação mTLS:** o mTLS dos agentes termina no `magic-dns-gateway` (ADR-008), que fala com o Laravel por HTTP interno.
2. **Usuários / Automação $\leftrightarrow$ Control Plane:**
   * **Web (Inertia/HTTPS):** Sessões seguras com CSRF e suporte a MFA (TOTP).
   * **API Pública REST (`/api/v1/...`):** Autenticada via Bearer Tokens (Laravel Sanctum) com escopos granulares (ex.: `zones:read`, `records:write`, `nodes:sync`) para uso com Terraform, CI/CD e certbot.

### 6.2. Modelo de Segurança
* **mTLS Obrigatório:** Toda comunicação gRPC e NATS entre o Control Plane e os agentes `magic-dnsd` utiliza **Mutual TLS (mTLS)**. Ao provisionar um nó (`NS1`, `NS2`), um token de uso único (TTL de 15 minutos) permite que o agente gere seu par de chaves localmente e receba um certificado assinado pela CA interna do Control Plane (com rotação automática). O mTLS dos agentes termina no `magic-dns-gateway` (ADR-008), que delega ao Laravel, por HTTP interno, o registro do nó e a assinatura dos certificados; a CA permanece no Control Plane.
* **Isolamento de Privilégios no Daemon:** Após fazer o *bind* nas portas privilegiadas (`53`, `853`, `443`) — ou usando a capability Linux `CAP_NET_BIND_SERVICE` — o `magic-dnsd` executa estritamente sob um usuário não-privilegiado (`magic-dns`).
* **Proteção de Credenciais de Drivers:** Chaves de API do PowerDNS/AdGuard, segredos TSIG e chaves RNDC são armazenados no PostgreSQL com criptografia em repouso (`encrypted` casts do Laravel via AES-256-GCM).