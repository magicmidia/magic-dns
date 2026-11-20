# Product Requirements Document (PRD): Magic-DNS

**Versão:** 1.0.0  
**Status:** Aprovado para Desenvolvimento  
**Arquitetura:** Híbrida & Modular (Rust Data Plane + Laravel/Vue/Inertia Control Plane)  
**Público-Alvo:** Engenheiros de Infraestrutura, Administradores de Redes, ISPs, Equipes de DevOps/SRE e Homelabs Avançados.

---

## 1. Visão Geral e Proposta de Valor

### 1.1. O Problema
O mercado atual de servidores DNS é profundamente fragmentado em dois extremos que raramente conversam bem entre si:
1. **Servidores Enterprise Tradicionais (BIND9, PowerDNS, Knot DNS):** Possuem altíssima estabilidade, conformidade rigorosa com RFCs e grande capacidade de QPS (*Queries Per Second*), mas carecem de interfaces modernas de gestão, telemetria em tempo real amigável, filtragem avançada de ameaças/anúncios e exigem alta curva de aprendizado para orquestração multi-nó.
2. **Servidores de Filtragem e Rede Local (Pi-hole, AdGuard Home, Technitium DNS):** Oferecem excelentes painéis web, bloqueio de rastreadores/anúncios e suporte facilitado a DNS criptografado (DoH/DoT), mas enfrentam limitações severas de escalabilidade horizontal (NS1/NS2/NS3 sincronizados), alta disponibilidade em clusters críticos, integração com parques legados e performance extrema sob cargas massivas.

### 1.2. A Solução: Magic-DNS
O **Magic-DNS** é uma plataforma modular de resolução e orquestração DNS de próxima geração. Ele une o melhor dos dois mundos através de duas frentes integradas:
* **Engine Própria em Rust (`magic-dnsd`):** Um servidor DNS híbrido (Autoritativo + Recursivo + Filtragem) projetado para segurança de memória, latência na casa de microssegundos, suporte nativo a IPv6 e throughput capaz de rivalizar ou superar o BIND9 e o PowerDNS.
* **Control Plane Unificado e Agnóstico (Laravel + Vue + Inertia):** Uma camada de gerenciamento modular que não apenas controla nativamente clusters de agentes `magic-dnsd`, mas também **se integra a servidores DNS já existentes na infraestrutura** (BIND9, PowerDNS Authoritative/Recursor, AdGuard Home, Pi-hole, entre outros) através de drivers dedicados.

### 1.3. Pilares Estratégicos do Produto
1. **Performance Extrema:** Resolução *in-memory* / *mmap* sem gargalos de banco relacional no caminho crítico (*hot path*).
2. **Modularidade e Adoção Gradual:** Pode ser adotado inicialmente como painel centralizador para um parque BIND9/PowerDNS/AdGuard já existente, permitindo migrar os nós para a engine Rust progressivamente.
3. **Operação Omnichannel:** Gestão completa e paritária por meio de **Web UI**, **CLI** (automação/emergência) e **TUI** (monitoramento e operação interativa via SSH).
4. **IPv6 First-Class Citizen:** Suporte nativo *dual-stack*, políticas baseadas em CIDR IPv6 e síntese DNS64/NAT64 sem adaptações secundárias.
5. **Resiliência Total:** A indisponibilidade do Control Plane nunca interrompe a resolução de nomes na borda.

---

## 2. Personas e Casos de Uso

| Persona | Perfil | Necessidades Principais | Interface Preferida |
| :--- | :--- | :--- | :--- |
| **SRE / Engenheiro de Redes (ISP/Enterprise)** | Opera clusters multi-datacenter (NS1, NS2, NS3...) com milhares de zonas e alto QPS. | Zero downtime, replicação instantânea, failover automático, suporte a BGP Anycast, DNSSEC, AXFR/IXFR e diagnóstico rápido via SSH. | TUI + CLI + API |
| **Administrador de Infraestrutura / DevOps** | Gerencia ambientes híbridos (cloud + on-premises) com BIND9 legado e novos clusters Kubernetes. | Painel único para visualizar topologia, criar registros via Terraform/API, gerenciar incidentes e versionar zonas com rollback. | Web UI + API / CLI |
| **Analista de Segurança (SecOps)** | Monitora tráfego DNS em busca de exfiltração, malware, domínios DGA e aplica políticas corporativas. | Blocklists centralizadas, regras Regex, espelhamento DNSTap para SIEM, logs pesquisáveis em alta velocidade e alertas de anomalias. | Web UI (Logs & Incident Center) |
| **Administrador de Rede Local / Prosumer** | Gerencia escritórios ou redes domésticas avançadas buscando privacidade e velocidade. | Bloqueio de anúncios/rastreadores, Safe Search, controle parental por grupo/dispositivo, DoH/DoT/DoQ e interface limpa. | Web UI |

---

## 3. Escopo Funcional Detalhado

### 3.1. Módulo de Gestão de Zonas e Registros (Autoritativo)
Inspirado na robustez do **BIND9** e **PowerDNS**:
* **Tipos de Zonas Suportadas:** `Native` (sincronizada pelo Magic-DNS), `Master` (Primary), `Slave` (Secondary via AXFR/IXFR), `Forward` (encaminhamento condicional por domínio) e `Stub`.
* **Tipos de Registros Suportados:** `A`, `AAAA`, `CNAME`, `ALIAS`/`ANAME` (flattening no apex da zona), `MX`, `TXT`, `SRV`, `CAA`, `NAPTR`, `PTR` (suporte automatizado para reverso IPv4 `in-addr.arpa` e IPv6 `ip6.arpa`), `SOA`, `NS`, `DS`, `DNSKEY`, `TLSA`, `SSHFP`, `HTTPS` e `SVCB`.
* **Validação e Integridade:** Validação rigorosa de sintaxe conforme RFCs antes da persistência (ex.: detecção de conflito `CNAME` com outros registros no mesmo nó, validação de TTL, formato de endereços IPv4/IPv6).
* **Versionamento e Rollback:** Cada alteração de zona incrementa o `SOA Serial` (formato `YYYYMMDDnn` ou timestamp) e grava um snapshot da zona, permitindo *diff* visual e *rollback* em 1 clique.
* **Importação e Exportação:** Importação e exportação nativas em formato padrão BIND Zone File (RFC 1035) e JSON/YAML.
* **Split-Horizon DNS (Views):** Capacidade de retornar respostas diferentes para a mesma zona dependendo da sub-rede IPv4/IPv6 de origem do cliente (ex.: rede interna vs. externa).

### 3.2. Módulo de Resolução Recursiva e Encaminhamento
Inspirado em **Unbound**, **PowerDNS Recursor** e **Technitium DNS**:
* **Resolução Completa:** Capacidade de atuar como *Full Recursive Resolver* (consultando diretamente os *Root Servers* com *QNAME Minimization* — RFC 7816) ou como *Conditional Forwarder* para servidores upstream (Cloudflare, Quad9, DNS corporativo).
* **Cache Inteligente:**
  * Suporte a *Serve Stale* (RFC 8767): entrega registros expirados em caso de falha nos servidores autoritativos de origem, garantindo resiliência.
  * *Prefetching*: renovação proativa de registros populares antes do vencimento do TTL.
  * *Negative Caching* (RFC 2308) configurável para respostas `NXDOMAIN` e `NODATA`.
* **DNS64 / NAT64:** Síntese automática de registros `AAAA` a partir de registros `A` utilizando prefixo configurável (ex.: `64:ff9b::/96`) para redes exclusivamente IPv6.

### 3.3. Módulo de Segurança, DNSSEC e Criptografia de Transporte
* **DNSSEC Autoritativo:** Assinatura automática de zonas (algoritmos `ECDSAP256SHA256` / `ED25519`), geração e rotação automatizada de chaves KSK/ZSK e suporte a `NSEC` / `NSEC3`.
* **DNSSEC Recursivo:** Validação criptográfica completa de assinaturas em consultas recursivas com sinalização de status (`AD`, `CD`, `SERVFAIL` em caso de *bogus*).
* **Protocolos Criptografados (Inbound & Outbound):**
  * **DoT** (DNS-over-TLS — porta 853).
  * **DoH** (DNS-over-HTTPS — HTTP/2 e HTTP/3).
  * **DoQ** (DNS-over-QUIC — RFC 9250).
  * Gestão automática de certificados TLS (integração com ACME / Let's Encrypt ou certificados customizados).
* **Proteção contra Abuso:**
  * **RRL (Response Rate Limiting):** Mitigação nativa contra ataques de amplificação e reflexão DNS.
  * **ACLs Granulares:** Controle de permissão de recursão, transferência de zona (AXFR/IXFR) e acesso por CIDR IPv4/IPv6 e chaves **TSIG**.

### 3.4. Módulo de Filtragem, Privacidade e Políticas de Acesso
Inspirado em **Pi-hole** e **AdGuard Home**:
* **Motor de Blocklists de Alta Velocidade:** Ingestão automática e agendada de listas externas nos formatos `Hosts`, `Domains`, `Adblock Plus` e `RPZ` (Response Policy Zones), suportando milhões de domínios sem degradação perceptível de latência.
* **Regras Customizadas e Regex:** Suporte a *Allowlists* (prioridade máxima), *Denylists* exatas, *Wildcards* e Expressões Regulares compiladas na engine Rust.
* **Políticas por Cliente / Grupo:** Aplicação diferenciada de filtros por endereço IPv4, IPv6, CIDR, endereço MAC (quando na mesma camada 2) ou *Client ID* (via DoH/DoT).
* **Safe Search e Serviços:** Regras pré-configuradas para forçar *Safe Search* (Google, Bing, YouTube, DuckDuckGo) e bloqueio rápido por categoria/serviço (redes sociais, jogos, streaming, rastreadores) com agendamento por horário.
* **Modos de Bloqueio Configuráveis:** Resposta `0.0.0.0` / `::`, `NXDOMAIN`, `REFUSED` ou IP customizado (página de aviso/sinkhole).

### 3.5. Módulo de Orquestração Multi-Nó e Drivers Externos
* **Gestão de Cluster Nativo (`NS1`, `NS2`, `NS3`...):**
  * Provisionamento simplificado de novos nós via token de registro.
  * Sincronização em tempo real (sub-segundo) de zonas, registros, blocklists e políticas.
  * Monitoramento contínuo de *heartbeat*, *lag* de replicação, uso de CPU/RAM/Cache e saúde de sockets.
* **Integração Modular com Servidores DNS Existentes (Drivers):**
  * **MagicDNS (Nativo):** Controle total via gRPC/NATS.
  * **BIND9:** Integração via RNDC, Dynamic Updates (RFC 2136 com TSIG), transferência AXFR/IXFR e leitura do canal de estatísticas.
  * **PowerDNS (Authoritative & Recursor):** Integração nativa via HTTP REST API oficial.
  * **AdGuard Home:** Integração via REST API para gerenciamento de filtros, rewrites e logs.
  * **Pi-hole:** Integração via API v6 para gestão de blocklists, registros locais e telemetria.
  * **Extensibilidade:** Interface padronizada que permite à comunidade ou equipe interna adicionar novos drivers (ex.: Technitium, CoreDNS, Knot DNS, Cloudflare/Route53) sem alterar o núcleo do sistema.

### 3.6. Módulo de Telemetria, Logs e Gestão de Falhas (Incident Center)
* **Query Logs em Alta Velocidade:** Captura assíncrona em *batches* na engine Rust para não impactar a resolução. Registro de timestamp, cliente (IPv4/IPv6), domínio consultado, tipo de registro, resposta/RCODE, tempo de resposta (ms/us), origem (Cache, Autoritativo, Upstream, Bloqueado) e regra aplicada.
* **Detecção de Ameaças e Anomalias:**
  * Identificação básica de padrões suspeitos: picos anormais de `NXDOMAIN` (possível DGA), subdomínios excessivamente longos com alta entropia (possível *DNS Tunneling*) e consultas em rajada por um único cliente.
  * Suporte a **DNSTap** para streaming de tráfego bruto a sistemas externos de SIEM/IDS.
* **Gestão de Falhas (Incident Center):**
  * Geração automática de alertas por severidade (`INFO`, `WARN`, `CRIT`) para perda de *heartbeat*, falha de sincronização de zona, expiração próxima de chave DNSSEC/certificado TLS, esgotamento de cache ou queda de *upstream*.
  * Fluxo de tratamento: Reconhecimento (*ACK*), isolamento temporário de nó, visualização do *trace* de logs pré-incidente e resolução documentada.
  * Notificações externas via Webhooks, Slack, Discord, Telegram, E-mail e PagerDuty.
* **Observabilidade Padrão de Mercado:** Exposição de métricas no formato **Prometheus** (`/metrics`) em todos os agentes e no Control Plane.

### 3.7. Interfaces de Interação (Omnichannel)
1. **Web UI (Laravel + Inertia + Vue 3 + Tailwind):** Interface moderna, responsiva, leve, com Dark Mode nativo, gráficos em tempo real, visualização topológica de replicação, *Command Palette* (`Ctrl + K`) e visualizador de logs virtualizado.
2. **CLI (`magic-dns-cli`):** Binário nativo em Rust para operações administrativas, automação em pipelines/Ansible e recuperação de emergência sem dependência do navegador.
3. **TUI (`magic-dns-tui`):** Interface gráfica de terminal em Rust (estilo `htop`/`k9s`) acessível via SSH, exibindo QPS em tempo real, gráficos *sparkline*, status de replicação, alertas ativos com *ACK* rápido e *tail* de logs filtrável.

---

## 4. Requisitos Não-Funcionais (RNFs)

| Categoria | Requisito | Meta / Critério de Aceite |
| :--- | :--- | :--- |
| **Performance (Throughput)** | Capacidade de resposta da engine Rust em hardware commodity (4 vCPUs, 4 GB RAM). | $\ge 100.000$ QPS em cache hit UDP (IPv4/IPv6) por nó, visando superar BIND9 em cenários equivalentes. |
| **Latência** | Tempo de processamento interno do agente em cache hit / zona local. | $p99 < 1\text{ ms}$ (alvo médio na casa de $100\text{ }\mu\text{s}$ a $300\text{ }\mu\text{s}$). |
| **Consumo de Recursos** | Eficiência de memória do agente `magic-dnsd`. | Consumo base em repouso $< 50\text{ MB}$ RAM; carregamento de 1 milhão de domínios de blocklist $< 250\text{ MB}$ RAM. |
| **Disponibilidade & Resiliência** | Operação autônoma da borda em caso de queda do Control Plane. | $100\%$ de continuidade na resolução DNS e filtragem com persistência local (LMDB) mesmo com o Control Plane offline por dias. |
| **Escalabilidade** | Expansão horizontal de nós e volume de zonas. | Suporte a dezenas de nós sincronizados (`NS1..NSn`) e $> 100.000$ zonas gerenciadas no Control Plane. |
| **Segurança** | Proteção do Control Plane e comunicação entre nós. | RBAC granular, MFA (2FA), criptografia mTLS no gRPC/NATS, auditoria imutável de ações e chaves primárias em **ULID**. |
| **Portabilidade & Deploy** | Facilidade de implantação em diversos ambientes. | Binários estáticos (Linux x86_64 e ARM64), imagens Docker distroless/minimalistas e Helm Charts para Kubernetes (suporte a MetalLB/BGP Anycast). |
| **Interoperabilidade** | Conformidade com padrões abertos da Internet. | Aderência estrita às RFCs fundamentais de DNS (1034, 1035, 2136, 2181, 4033-4035, 6891 EDNS0, 7858 DoT, 8484 DoH, 9250 DoQ). |

---

## 5. Fora de Escopo (Versão 1.0)

Para garantir foco e entrega consistente na versão inicial (v1.0), os seguintes itens ficam explicitamente fora do escopo inicial, podendo ser avaliados para versões futuras (v2.0+):
* Servidor DHCP integrado (foco exclusivo em DNS na v1.0; integrações futuras podem consumir leases DHCP via API/hook).
* GeoDNS avançado baseado em ASN/Latência ativa com healthcheck HTTP global (na v1.0 haverá apenas *Split-Horizon* por CIDR).
* Multi-tenancy SaaS com faturamento/billing embutido (na v1.0 o controle de acesso será baseado em Organizações/Equipes e RBAC interno).
* Aplicativo móvel nativo (a Web UI responsiva atenderá o acesso via dispositivos móveis).

---

## 6. Métricas de Sucesso do Produto (KPIs)

1. **Benchmark de Performance:** Alcançar latência $p99$ menor e QPS igual ou superior ao BIND9 e PowerDNS em suíte automatizada de testes com `dnsperf` e `flamethrower`.
2. **Tempo de Propagação Interna:** Propagação de alteração de registro do Control Plane para 100% dos nós `magic-dnsd` online em $< 500\text{ ms}$.
3. **Tempo de Provisionamento (Time-to-First-Query):** Subir um novo nó `magic-dnsd` ou conectar um servidor BIND9/PowerDNS/AdGuard existente em menos de 5 minutos.
4. **Estabilidade (MTBF):** Zero *panics* ou vazamentos de memória (*memory leaks*) no agente Rust em testes de estresse contínuo de 72 horas sob alta carga.

---

## 7. Glossário de Referência

* **Control Plane:** Camada de gerenciamento, configuração, autenticação, persistência relacional e visualização (Laravel + Vue + Inertia + PostgreSQL).
* **Data Plane:** Camada de execução responsável por receber e responder pacotes DNS em altíssima velocidade (Agente Rust `magic-dnsd` + LMDB).
* **AXFR / IXFR:** Protocolos padrão para Transferência de Zona Completa (*Full*) e Incremental (*Incremental*) entre servidores DNS.
* **TSIG:** *Transaction Signature* — mecanismo criptográfico simétrico para autenticar transferências de zona e atualizações dinâmicas.
* **ULID:** *Universally Unique Lexicographically Sortable Identifier* — identificador de 128 bits ordenável cronologicamente, usado como chave primária no banco relacional.
* **DNSTap:** Protocolo binário flexível de alta performance para registro e streaming de eventos DNS sem sobrecarga de texto.