# Architecture Decision Records (ADRs): Magic-DNS

**Versão:** 1.0.0  
**Status:** Registro Vivo de Decisões Arquiteturais  
**Documentos Relacionados:** `01_PRD_MAGIC_DNS.md`, `02_ARCHITECTURE_AND_MODULARITY.md`, `03_DATA_AND_SYNC_SPEC.md`, `04_UI_UX_BLUEPRINT.md`

---

## Índice de Decisões

| ID | Título | Status | Data |
| :--- | :--- | :--- | :--- |
| **ADR-001** | Separação entre Control Plane (Laravel/Vue/Inertia) e Data Plane (Rust) | Aceita | 2026-11-19 |
| **ADR-002** | Arquitetura de Armazenamento Dual-Tier (PostgreSQL + ULIDs / LMDB) | Aceita | 2026-11-19 |
| **ADR-003** | Arquitetura Modular Baseada em Drivers para Engines Externas | Aceita | 2026-11-19 |
| **ADR-004** | Protocolo de Sincronização Híbrido (NATS/gRPC mTLS + AXFR/IXFR) | Aceita | 2026-11-19 |
| **ADR-005** | Operação Omnichannel (CLI, TUI em Ratatui e Web UI via Inertia) | Aceita | 2026-11-19 |
| **ADR-006** | Otimização de Rede Linux (`SO_REUSEPORT`, `io_uring`) e IPv6 First-Class | Aceita | 2026-11-19 |
| **ADR-007** | Telemetria Assíncrona, Logs Particionados e Espelhamento DNSTap | Aceita | 2026-11-19 |
| **ADR-008** | Gateway gRPC em Rust no Control Plane | Aceita | 2026-11-19 |
| **ADR-009** | Wire-format DNS Híbrido no Data Plane (parser próprio + hickory-proto) | Aceita | 2026-11-20 |
| **ADR-010** | Pipeline de replicação: NOTIFY → gateway → NATS, CA interna no Laravel | Aceita | 2026-11-20 |

---

## ADR-001: Separação entre Control Plane (Laravel/Vue/Inertia) e Data Plane (Rust)

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
O **Magic-DNS** possui dois conjuntos de requisitos técnicos diametralmente opostos:
1. Na camada de gestão (*Control Plane*), é necessário iterar rapidamente sobre interfaces ricas (dashboards, grafos de topologia, Incident Center, RBAC, auditoria, integrações com APIs externas e webhooks).
2. Na camada de resolução de nomes (*Data Plane*), o servidor precisa processar dezenas/centenas de milhares de pacotes UDP/TCP/DoH/DoT/DoQ por segundo com latência $p99 < 1\text{ ms}$, consumo mínimo de RAM e segurança rigorosa de memória (sem vulnerabilidades clássicas de *buffer overflow* comuns em C/C++).

### Alternativas Avaliadas
1. **Monólito 100% em Rust (Engine + Web Backend em Axum/Actix):**
   * *Prós:* Linguagem única e binário consolidado.
   * *Contras:* Produtividade significativamente menor para construir recursos corporativos web (RBAC, filas, agendadores, migrations, auditoria, drivers HTTP diversos); acoplamento entre ciclo de vida da interface web e do daemon DNS crítico.
2. **Engine em Go (estilo CoreDNS/AdGuard Home) + Control Plane em Laravel:**
   * *Prós:* Go tem ótima ergonomia para rede e compilação rápida.
   * *Contras:* Pausas do *Garbage Collector (GC)* introduzem *jitter* na latência $p99$ sob cargas extremas e aumentam o consumo de memória RAM ao manter milhões de domínios de blocklists e caches em memória.
3. **Engine em C/C++ (estilo BIND9/PowerDNS) + Control Plane em Laravel:**
   * *Prós:* Máxima performance bruta.
   * *Contras:* Alto risco de vulnerabilidades de memória (CVEs críticos em parsers de rede) e manutenção complexa.

### Decisão
Adotar arquitetura estritamente desacoplada:
* **Data Plane (`magic-dnsd`, CLI e TUI):** Escrito em **Rust** (sem *Garbage Collector*, *memory-safe* em tempo de compilação e performance equivalente a C/C++).
* **Control Plane (Web UI, API REST, Orquestração):** Escrito em **PHP 8.4+ / Laravel 13** (monólito modular com `nwidart/laravel-modules`) + **Vue 3 / Inertia.js v3 / Tailwind CSS v4**.

Nota (ADR-008): o Control Plane inclui um componente Rust de borda (`magic-dns-gateway`); o Laravel segue como única fonte de escrita de domínio.

### Consequências
* **Positivas:**
  * Quedas, atualizações ou deploys no Control Plane têm **zero impacto** na resolução DNS em produção.
  * Velocidade máxima no desenvolvimento de novas telas, integrações e regras de negócio no Laravel.
  * Segurança de memória garantida no parser de pacotes DNS exposto à Internet.
* **Negativas e Mitigações:**
  * *Trade-off:* A equipe precisa manter duas *toolchains* (PHP/Node e Rust) e contratos de comunicação entre elas.
  * *Mitigação:* Uso de **Protocol Buffers (`proto/*.proto`)** como contrato único e fortemente tipado entre Laravel e Rust, versionado no mesmo monorepo.

---

## ADR-002: Arquitetura de Armazenamento Dual-Tier (PostgreSQL + ULIDs / LMDB)

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
Um servidor DNS de alto desempenho não pode depender de consultas de rede a um banco relacional no *hot path* de resolução. Ao mesmo tempo, o Control Plane precisa de integridade referencial, transações ACID, histórico de revisões de zonas, buscas complexas e ordenação cronológica eficiente.

### Alternativas Avaliadas
1. **Consulta direta ao PostgreSQL/MySQL por todos os nós (estilo PowerDNS gpgsql backend):**
   * *Prós:* Simplicidade na consistência de dados.
   * *Contras:* O banco relacional torna-se ponto único de falha (SPOF) e gargalo de latência; exige réplicas de leitura SQL custosas em cada datacenter de borda.
2. **SQLite embarcado nos agentes Rust:**
   * *Prós:* SQL completo e fácil inspeção.
   * *Contras:* *Overhead* do parser SQL e contenção de leitura/escrita inferior ao acesso direto *memory-mapped*.
3. **RocksDB embarcado nos agentes Rust:**
   * *Prós:* Altíssima taxa de escrita (*write-heavy*).
   * *Contras:* *Compactions* em segundo plano geram picos imprevisíveis de latência $p99$ e I/O; carga DNS é $99.9\%$ leitura.
4. **UUID v4 vs. Auto-Increment vs. ULID no PostgreSQL:**
   * *Auto-Increment:* Expõe volume de dados e dificulta geração distribuída.
   * *UUID v4:* Aleatoriedade causa fragmentação severa em índices B-Tree (*index page splits*).

### Decisão
Implementar armazenamento **Dual-Tier**:
* **Tier 1 (Control Plane):** **PostgreSQL 16/17+** utilizando **ULID (`CHAR(26)`)** como chave primária em todas as entidades.
* **Tier 2 (Data Plane / Agentes):** **LMDB** (via crate `heed`) embarcado em cada nó `magic-dnsd`, armazenando RRsets pré-codificados em *wire-format* DNS com chaves de rótulos invertidos (*reversed-label keys*) e desserialização *zero-copy* (`rkyv`).

### Consequências
* **Positivas:**
  * Consultas no agente ocorrem na velocidade da RAM (`mmap`) com *zero-lock* e *cold start* instantâneo após reinicializações.
  * Sobrevivência offline completa dos agentes caso o Control Plane ou o PostgreSQL fiquem indisponíveis.
  * ULIDs garantem chaves ordenáveis no tempo, seguras para exposição em APIs e otimizadas para B-Tree no PostgreSQL.
* **Negativas e Mitigações:**
  * *Trade-off:* Necessidade de manter um mecanismo robusto de sincronização e reconciliação de estado entre PostgreSQL e os arquivos LMDB dos nós.
  * *Mitigação:* Controle rigoroso por `serial` por zona e `node_zone_sync` com reconciliação automática (detalhado na ADR-004).

---

## ADR-003: Arquitetura Modular Baseada em Drivers para Engines Externas

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
Organizações, ISPs e redes corporativas raramente substituem toda a sua infraestrutura DNS de uma só vez. É comum coexistirem servidores legados (**BIND9**, **PowerDNS**) com soluções de filtragem local (**AdGuard Home**, **Pi-hole**). Se o Magic-DNS só funcionasse com seu próprio agente Rust, a barreira de adoção seria alta.

### Alternativas Avaliadas
1. **Suporte exclusivo ao agente `magic-dnsd`:**
   * *Prós:* Escopo mais simples e menor código de integração.
   * *Contras:* Inviabiliza a migração gradual e impede o uso do Magic-DNS como painel unificado de parques heterogêneos.
2. **Lógica condicional por tipo de servidor dentro dos serviços de Zonas/Filtros:**
   * *Prós:* Implementação rápida inicialmente.
   * *Contras:* Alto acoplamento, código frágil e difícil manutenção ao adicionar novos servidores.

### Decisão
Adotar o padrão **Driver / Adapter com Segregação de Interfaces** em um módulo dedicado (`Modules/Drivers/`) no Laravel:
* Todo nó — inclusive o próprio `magic-dnsd` — é operado por meio de contratos segregados (`DnsEngineDriverInterface`, `AuthoritativeDriverInterface`, `FilteringDriverInterface`).
* Cada driver declara um `DriverCapabilitiesDTO`, permitindo que a Web UI habilite ou desabilite dinamicamente funcionalidades (ex.: DNSSEC, Safe Search, RPZ) de acordo com o que o servidor alvo suporta.
* Suporte a três modos de vínculo: `managed` (Control Plane é Master), `import_only` (descoberta/migração) e `monitor_only` (apenas observabilidade).

### Consequências
* **Positivas:**
  * Permite adoção sem fricção (*brownfield*): o administrador conecta seu BIND9/PowerDNS/AdGuard hoje e migra os nós para `magic-dnsd` no seu próprio ritmo.
  * Isolamento total de falhas de APIs de terceiros dentro do respectivo driver.
* **Negativas e Mitigações:**
  * *Trade-off:* Diferenças semânticas entre engines (ex.: formato de registros no PowerDNS vs. BIND9 vs. rewrites no AdGuard) exigem tradutores (*mappers*) bem testados.
  * *Mitigação:* Uso de DTOs canônicos internos no Control Plane e suíte de testes de contrato (*Contract Tests*) executados contra containers Docker reais de BIND9, PowerDNS e AdGuard no CI.

---

## ADR-004: Protocolo de Sincronização Híbrido (NATS/gRPC mTLS + AXFR/IXFR)

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
A replicação DNS clássica (AXFR/IXFR) resolve bem a transferência de registros de zona entre servidores autoritativos, mas não foi projetada para sincronizar blocklists de milhões de domínios, regras Regex, políticas por CIDR IPv6, certificados DoH/DoT ou comandos operacionais (como *cache flush* imediato e isolamento de nó). Por outro lado, abandonar AXFR/IXFR quebraria a interoperabilidade com o ecossistema DNS mundial.

### Alternativas Avaliadas
1. **Apenas Polling HTTP REST (Agentes consultando o Laravel a cada $N$ segundos):**
   * *Prós:* Simples de implementar.
   * *Contras:* Latência de propagação alta, desperdício de CPU/rede com requisições vazias em clusters grandes e dificuldade de notificação em tempo real.
2. **Apenas AXFR/IXFR:**
   * *Prós:* 100% padrão RFC.
   * *Contras:* Não transporta metadados de filtragem, políticas de clientes, configurações de transporte criptografado nem telemetria.

### Decisão
Adotar um modelo de **Sincronização Híbrida em Dois Planos**:
1. **Plano Nativo (Event-Driven via NATS + gRPC com mTLS):**
   * **NATS** entrega notificações de *deltas* (zonas, blocklists, políticas, `cache flush`) em milissegundos para todos os nós `magic-dnsd` conectados.
   * **gRPC (HTTP/2 + Protobuf + Zstd)** é utilizado para transferência de *snapshots* completos, recuperação de deltas perdidos após queda de nó (*reconciliação*), registro inicial e envio de lotes de telemetria.
2. **Plano Padrão RFC (AXFR / IXFR + NOTIFY + TSIG):**
   * Implementado nativamente no `magic-dnsd` para interoperabilidade direta como *Master* ou *Slave* com BIND9, PowerDNS, Knot DNS e provedores secundários externos.

### Consequências
* **Positivas:**
  * Propagação sub-segundo ($< 500\text{ ms}$) em clusters `NS1..NSn` nativos.
  * Interoperabilidade garantida com qualquer servidor DNS compatível com padrões IETF.
  * Segurança criptográfica de ponta a ponta via mTLS (plano nativo) e TSIG HMAC-SHA256/512 (plano RFC).
* **Negativas e Mitigações:**
  * *Trade-off:* Introduz o **NATS** como componente adicional na infraestrutura do Control Plane.
  * *Mitigação:* O NATS é um binário único extremamente leve ($\sim 20\text{ MB}$ RAM), nativo em Kubernetes e trivial de operar; além disso, caso o NATS fique indisponível temporariamente, o agente faz fallback automático para reconciliação periódica via gRPC.

---

## ADR-005: Operação Omnichannel (CLI, TUI em Ratatui e Web UI via Inertia)

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
Sistemas de infraestrutura crítica frequentemente precisam ser diagnosticados ou recuperados quando o próprio DNS ou o acesso HTTP/HTTPS ao painel web está comprometido. Além disso, equipes de DevOps/SRE exigem automação por linha de comando e monitoramento leve via SSH, enquanto analistas e gestores preferem uma interface web moderna e intuitiva.

### Alternativas Avaliadas
1. **Apenas Web UI + API REST:**
   * *Prós:* Menor esforço inicial de desenvolvimento.
   * *Contras:* Experiência ruim em emergências via SSH e falta de ergonomia para operadores de rede experientes.
2. **Web UI como SPA Desacoplada (Vue + API REST separada com Pinia/Vue Router):**
   * *Prós:* Separação total entre frontend e backend.
   * *Contras:* Duplicação de roteamento, validação, autenticação e estado; maior complexidade e peso de manutenção.

### Decisão
Construir três interfaces oficiais complementares:
1. **Web UI com Inertia.js v3 + Vue 3 + Tailwind CSS v4:** Mantém a reatividade e fluidez de uma SPA moderna com roteamento, autenticação e autorização centralizados no Laravel, entregando *bundles* leves com *code-splitting* e *virtual scrolling* para logs.
2. **CLI (`magic-dns-cli` em Rust/Clap):** Binário estático que opera tanto localmente (via Unix Domain Socket do daemon) quanto remotamente (via API do Control Plane).
3. **TUI (`magic-dns-tui` em Rust/Ratatui):** Interface interativa de terminal via SSH conectada por streaming gRPC ao daemon local ou Control Plane, oferecendo gráficos *sparkline*, status de replicação, Incident Center e *live tail* de logs.

### Consequências
* **Positivas:**
  * Resiliência operacional total: mesmo sem acesso ao navegador ou ao Control Plane, o administrador diagnostica e opera qualquer nó via SSH com CLI/TUI.
  * Web UI significativamente mais rápida de desenvolver e mais leve para o navegador do que uma SPA tradicional complexa.
* **Negativas e Mitigações:**
  * *Trade-off:* Manter paridade funcional entre Web, CLI e TUI.
  * *Mitigação:* Reutilização dos mesmos contratos Protobuf (`magic-dns-proto`) entre `magic-dnsd`, `magic-dns-cli` e `magic-dns-tui`, garantindo que novos comandos e métricas fiquem disponíveis imediatamente nas ferramentas de terminal.

---

## ADR-006: Otimização de Rede Linux (`SO_REUSEPORT`, `io_uring`) e IPv6 First-Class

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
Para competir diretamente com — e superar — servidores consolidados como BIND9 e PowerDNS em throughput (meta $\ge 100.000$ QPS por nó em hardware modesto) e latência ($p99 < 1\text{ ms}$), a arquitetura de rede do agente não pode depender de um modelo *single-thread* ou de alocações excessivas na *heap* por pacote. Adicionalmente, redes modernas (ISPs, Cloud, Kubernetes) exigem suporte integral a IPv6.

### Alternativas Avaliadas
1. **Modelo tradicional de socket único com pool de threads competindo por `recvfrom`:**
   * *Prós:* Portabilidade trivial entre sistemas operacionais.
   * *Contras:* Alta contenção de *locks* no kernel Linux e *cache line bouncing* entre núcleos da CPU acima de $30\text{k}$ QPS.
2. **Bypass completo do Kernel via DPDK / XDP (eBPF):**
   * *Prós:* Throughput extremo na casa de milhões de pacotes por segundo.
   * *Contras:* Complexidade operacional altíssima, incompatibilidade com ambientes containerizados/cloud padrão (AWS/GCP/Proxmox/Kubernetes) e necessidade de placas de rede dedicadas.

### Decisão
Adotar otimizações nativas do kernel Linux moderno compatíveis com containers e VMs padrão:
* **Arquitetura *Shared-Nothing* com `SO_REUSEPORT`:** Uma *worker thread* por núcleo físico de CPU, cada uma com seu próprio socket UDP/TCP, delegando o balanceamento de carga ao kernel.
* **Zero-Copy Parsing & Slab Buffers:** Buffers pré-alocados por thread evitando alocações na *heap* em *cache hits*.
* **Batching (`recvmmsg`/`sendmmsg`) e `io_uring` opcional:** Suporte nativo a `tokio` com *feature flag* para `io_uring` em kernels Linux $\ge 5.15$.
* **IPv6 First-Class:** Sockets *dual-stack* nativos (`[::]:53` e `0.0.0.0:53`), árvores Patricia/Radix de 128 bits para ACLs/políticas CIDR IPv6 e síntese **DNS64/NAT64** em *fast-path* `u128`.

### Consequências
* **Positivas:**
  * Excelente relação performance vs. portabilidade: roda em bare-metal, Proxmox VE, Docker e Kubernetes (MetalLB / BGP Anycast) sem exigir drivers de rede especiais.
  * IPv6 tratado com a mesma performance e riqueza de recursos do IPv4 desde o dia 1.
* **Negativas e Mitigações:**
  * *Trade-off:* `io_uring` exige políticas *seccomp* específicas em alguns clusters Kubernetes mais restritivos.
  * *Mitigação:* Detecção automática em *runtime*: se `io_uring` for bloqueado pelo perfil *seccomp* do container, o daemon faz fallback transparente para `epoll` + `recvmmsg` sem falha de inicialização.

---

## ADR-007: Telemetria Assíncrona, Logs Particionados e Espelhamento DNSTap

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
Gravar um registro de log no banco de dados ou em disco de forma síncrona para cada consulta DNS destruiria a performance do servidor (a $50.000$ QPS, seriam 50 mil escritas/segundo). Ainda assim, os usuários precisam de *Query Logs* pesquisáveis na Web UI, detecção de anomalias (DGA/Tunneling) e integração com ferramentas corporativas de segurança (SIEM).

### Alternativas Avaliadas
1. **Logs em arquivo texto (estilo BIND9/dnsmasq) parseados por Filebeat/Logstash:**
   * *Prós:* Padrão tradicional.
   * *Contras:* Alto consumo de CPU na formatação de strings e I/O de disco no agente; exige infraestrutura externa obrigatória de ELK/Loki apenas para ver logs na UI.
2. **Escrita direta síncrona em banco analítico:**
   * *Prós:* Visibilidade instantânea.
   * *Contras:* Acopla a latência de resposta DNS à disponibilidade do banco analítico.

### Decisão
Implementar um pipeline de telemetria **100% assíncrono e não-bloqueante**:
* No agente `magic-dnsd`, os eventos de consulta são enviados para um *ring buffer* lock-free em memória (`MPSC` limitado). Em caso extremo de saturação, o buffer descarta métricas mais antigas (*drop-oldest*) em vez de bloquear a resolução DNS.
* Uma *thread* dedicada comprime os eventos em *batches* (ex.: a cada $1.000$ queries ou $1\text{ segundo}$) e envia via stream gRPC ao Control Plane.
* No Control Plane, a tabela `query_logs` utiliza **particionamento nativo por tempo no PostgreSQL** (com retenção configurável via `DROP TABLE` de partições antigas, sem *VACUUM* pesado), mantendo uma interface plugável para exportação para **ClickHouse / TimescaleDB** em ambientes de ISP.
* Suporte nativo no agente a **DNSTap** (Unix Socket/TCP) e endpoint **Prometheus (`/metrics`)**.

### Consequências
* **Positivas:**
  * Zero impacto mensurável na latência $p99$ de resolução DNS, mesmo sob ataques de negação de serviço (DoS).
  * Experiência *out-of-the-box* completa sem obrigar o usuário a instalar Elasticsearch ou ClickHouse em ambientes pequenos/médios, mas escalável para grandes volumes.
* **Negativas e Mitigações:**
  * *Trade-off:* Pequeno atraso ($\sim 1\text{ s}$) entre a ocorrência da consulta e sua aparição no histórico persistido da Web UI (embora o *Live Tail* na TUI e Web receba via streaming quase imediato).
  * *Mitigação:* Comunicação clara na UI indicando o modo *Live Stream* vs. *Histórico Consolidado*.

---

## ADR-008: Gateway gRPC em Rust no Control Plane

* **Status:** Aceita
* **Data:** 2026-11-19

### Contexto
O PHP-FPM não serve gRPC, pois o protocolo depende de HTTP/2 com trailers e streaming. A ADR-004 exige gRPC com mTLS para registro de nó, `CheckState`, `StreamZoneSnapshot`, `StreamZoneDeltas` e streaming de telemetria. O Control Plane precisa continuar sendo a única fonte de escrita de domínio.

### Alternativas Avaliadas
* **(A) RoadRunner + roadrunner-grpc em workers PHP:**
  * *Prós:* Permanece no ecossistema PHP e reaproveita o Laravel.
  * *Contras:* Troca o runtime PHP, streaming incerto, telemetria passaria por workers PHP.
* **(C) HTTPS + protobuf servido pelo Laravel:**
  * *Prós:* Mais simples, sem novo processo.
  * *Contras:* Desvia da ADR-004 e escala mal para telemetria.
* **(D) Somente NATS/Object Store:**
  * *Prós:* Reaproveita o NATS já previsto na ADR-004.
  * *Contras:* Desvia da ADR-004; cliente NATS PHP imaturo.

### Decisão
Criar um novo binário Rust, `magic-dns-gateway` (tonic), no Cargo workspace, em `magicdns-core/crates/magic-dns-gateway`, que:
* termina o mTLS gRPC dos agentes;
* atende `CheckState`, `StreamZoneSnapshot` e `StreamZoneDeltas` lendo o PostgreSQL diretamente por **views versionadas (contrato)**, com uma role somente leitura;
* grava lotes de telemetria em `query_logs` via `COPY`;
* delega ao Laravel, por HTTP interno, o registro de nó e a assinatura de certificados.

O Laravel continua dono da CA e de toda escrita de domínio.

### Consequências
* **Positivas:**
  * ADR-004 preservada sem ressalvas.
  * Tipos compartilhados via `magic-dns-proto`, com servidor e cliente em Rust.
  * Telemetria fora do PHP.
  * Runtime do Laravel inalterado, sem `ext-grpc`.
* **Negativas e Mitigações:**
  * *Trade-off:* O schema do PostgreSQL ganha um segundo leitor.
  * *Mitigação:* Views versionadas tratadas como contrato e testadas no CI.
  * *Trade-off:* Mais um processo para implantar e monitorar.
  * *Mitigação:* Binário estático e sem estado, fora do hot path; se cair, os agentes seguem resolvendo pelo LMDB.
  * *Trade-off:* Exceção explícita à regra de fronteira entre módulos.
  * *Mitigação:* Exceção registrada nesta ADR, aprovada pelo usuário.

---

## ADR-009: Wire-format DNS Híbrido no Data Plane (parser próprio + hickory-proto)

* **Status:** Aceita
* **Data:** 2026-11-20

### Contexto
A documentação listava `hickory-dns` na stack do Data Plane. Porém, a ADR-006 e a seção 5.1 de `03_DATA_AND_SYNC_SPEC.md` exigem decoder *zero-copy*, resposta montada *in-place* e zero alocação na *heap* em *cache hit*, com RRsets pré-codificados em *wire-format* no LMDB (`rkyv`, ADR-002).

### Alternativas Avaliadas
1. **(A) `hickory-proto` em tudo:** `Message` aloca e re-serializa a cada pacote, o que viola a ADR-006.
2. **(B) Híbrido:** adotada, ver Decisão.
3. **(C) Implementação 100% própria:** DNSSEC, TSIG, AXFR e recursão do zero, com risco muito alto nas Ondas 5 e 8.
4. **(D) `hickory-server` / `hickory-resolver` como base:** conflita com o armazenamento LMDB (ADR-002) e com a exigência de zero alocação.

### Decisão
Adotar a abordagem **híbrida (B)**:
* **No hot path (código próprio e pequeno em `magic-dns-core::wire`):**
  * `parse_query(&[u8])`: valida header, question (com QNAME validado) e OPT/EDNS0;
  * `ResponseWriter` *in-place*: reusa header e question, copia o RDATA pré-codificado e comprime nomes por ponteiro para o QNAME;
  * FORMERR para entrada malformada; TC=1 ao exceder o limite UDP/EDNS.
* **Fora do hot path:** `hickory-proto` para conversão texto→wire na ingestão e, nas ondas futuras, DNSSEC, TSIG, AXFR/IXFR e cliente de recursão.
* Tipos do hickory nunca trafegam no caminho de *cache hit* nem no lookup autoritativo.

### Consequências
* **Positivas:**
  * Cumpre a ADR-006 no caminho crítico.
  * Superfície própria pequena e fuzzável.
  * Reaproveita o hickory onde a complexidade é alta.
* **Negativas e Mitigações:**
  * *Trade-off:* Duas formas de lidar com wire-format no projeto.
  * *Mitigação:* Fronteira explícita no módulo `wire`, teste diferencial (respostas próprias decodificadas pelo hickory) e fuzzing do parser.
  * *Trade-off:* Decisão reversível.
  * *Mitigação:* Se o benchmark mostrar que a alternativa (A) atinge as metas, a decisão é revisada.

---

## ADR-010: Pipeline de replicação: NOTIFY → gateway → NATS, CA interna no Laravel

* **Status:** Aceita
* **Data:** 2026-11-20

### Contexto
A ADR-004 define deltas por NATS e catch-up/snapshot por gRPC com mTLS; a ADR-008 colocou o servidor gRPC num gateway em Rust. Faltava decidir quem publica os deltas, onde fica a CA e como nós e gateway se autenticam (detalhes em `docs/07_CONTRATO_INTERNO.md`).

### Alternativas Avaliadas
* **Laravel publicando no NATS** com cliente PHP: cliente imaturo e acoplamento do domínio ao transporte.
* **Gateway fazendo polling** de `zone_revisions`: latência maior e carga constante no banco.
* **CA no gateway (rcgen)** ou **CA externa (step-ca)**: mais um segredo/serviço fora do Control Plane.
* **NATS NKeys/JWT**: segundo sistema de identidade paralelo aos certificados de nó.

### Decisão
* O Laravel emite `pg_notify('magicdns_zone_changed', …)` após o commit de cada revisão (e na exclusão); o gateway escuta (`LISTEN`), calcula o delta entre as duas últimas revisões pelas views contrato e publica `ZoneDelta` no NATS. Comandos operacionais seguem o mesmo caminho (`magicdns_node_command`).
* A CA interna (EC P-256) vive no Laravel, com a chave criptografada no banco. O gateway obtém o próprio certificado e intermedeia registro, renovação e heartbeat dos nós por uma API interna autenticada com HMAC.
* Nós se registram com token de uso único (TTL 15 min), geram a chave localmente e passam a usar mTLS no gRPC e no NATS (somente assinatura). O `node_id` é o CN do certificado e o gateway só atende nós cadastrados e não isolados.
* Catch-up: `CheckState` decide entre deltas (≤ 50 revisões, `StreamZoneDeltas`) e snapshot; perda de mensagens NATS é tolerada.
* Certificados de nó valem 30 dias (renovação automática a 1/3 do fim); certificados de servidor (gateway, NATS) valem 365 dias.

### Consequências
* **Positivas:** propagação medida em ~4 ms em dev; nenhum cliente NATS/gRPC no PHP; uma única identidade (certificado) por nó; o Laravel continua dono de toda escrita de domínio e da CA.
* **Negativas e Mitigações:**
  * *Trade-off:* NOTIFY não é durável — mensagens perdidas se o gateway estiver fora. *Mitigação:* reconciliação periódica por `CheckState` (30 s com NATS, 5 s sem).
  * *Trade-off:* certificados montados em DER no PHP. *Mitigação:* verificação com `openssl verify -x509_strict` e testes de registro.
  * *Trade-off:* um nó isolado ainda recebe deltas pelo NATS até o certificado expirar (o NATS não consulta o estado do nó). *Mitigação:* o gateway nega gRPC a nós isolados em até 15 s; revogação no NATS (`verify_and_map` por nó) fica como pendência de revisão.
