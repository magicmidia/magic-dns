# Blueprint de Interfaces e Experiência do Usuário (CLI, TUI & Web UI): Magic-DNS

**Versão:** 1.0.0

**Status:** Especificação de Produto e Design

**Documentos Relacionados:** `01_PRD_MAGIC_DNS.md`, `02_ARCHITECTURE_AND_MODULARITY.md`, `03_DATA_AND_SYNC_SPEC.md`

## 1. Filosofia Omnichannel e Princípios de Design

O **Magic-DNS** é uma infraestrutura crítica de rede. Administradores não podem depender exclusivamente de um navegador web quando há uma degradação severa de rede, nem devem ser obrigados a editar arquivos de texto complexos para tarefas rotineiras de governança.

Por isso, o sistema oferece **três interfaces de primeira classe** que compartilham semântica, terminologia e permissões:

1. **CLI (`magic-dns-cli`):** Orientada a automação, pipelines CI/CD, Ansible, scripts de emergência e diagnósticos rápidos.
2. **TUI (`magic-dns-tui`):** Orientada a operação interativa em tempo real via SSH, oferecendo gráficos *sparkline*, visualização de replicação, *Incident Center* e *tail* de logs com consumo irrisório de banda e CPU.
3. **Web UI (Laravel 13 + Inertia v3 + Vue 3 + Tailwind CSS v4):** Interface moderna, limpa e extremamente leve (renderização híbrida via Inertia, sem *bundles* SPA pesados), ideal para visão topológica de clusters, gestão visual de zonas/blocklists, auditoria e análise de séries temporais.

---

## 2. Especificação da CLI (`magic-dns-cli`)

Construída em **Rust** utilizando a crate **`clap`** (v4+). A CLI opera em dois modos transparentes:

* **Modo Local (Padrão):** Conecta-se diretamente ao daemon local via Unix Domain Socket (`/run/magic-dns/daemon.sock`). Funciona mesmo sem rede externa ou com o Control Plane offline.
* **Modo Remoto (Control Plane):** Conecta-se à API gRPC/REST do Control Plane (ex.: `--remote https://dns-ctrl.corp.local --token $TOKEN`) para gerenciar o cluster inteiro (`NS1`, `NS2`, `BIND9`, `PowerDNS`, `AdGuard`).

### 2.1. Convenções Globais
* **Flags Globais:** `--format <table|json|yaml|plain>`, `--quiet`, `--verbose`, `--node <name>`, `--socket <path>`.
* **Códigos de Saída (Exit Codes):** `0` (Sucesso), `1` (Erro genérico), `2` (Erro de validação/sintaxe RFC), `3` (Erro de conectividade/socket), `4` (Falha de sincronização/driver).
* **Autocompletar Nativo:** Suporte a geração de scripts de *completion* para `bash`, `zsh`, `fish` e `powershell` (`magic-dns-cli completions zsh`).

### 2.2. Árvore de Comandos Principais

```bash
# 1. Status do Daemon, Saúde e Diagnóstico
magic-dns-cli status [--watch]
magic-dns-cli health check --all-nodes
magic-dns-cli diag trace api.corp.local AAAA --client 2001:db8::50   # Simula pipeline completo (ACL -> Filtro -> Cache -> Auth)

# 2. Gestão de Nós e Drivers Externos
magic-dns-cli node list
magic-dns-cli node inspect ns2.edge.corp
magic-dns-cli node isolate ns3.edge.corp --reason "Manutenção kernel"
magic-dns-cli node test-driver bind9-legacy

# 3. Gestão de Zonas e Registros
magic-dns-cli zone list [--view internal_lan]
magic-dns-cli zone add corp.local --type native --dnssec
magic-dns-cli zone import corp.local ./corp.local.zone --format bind
magic-dns-cli zone export corp.local --format bind > backup.zone
magic-dns-cli zone rollback corp.local --serial 2026111901

magic-dns-cli record add corp.local api AAAA 2001:db8::10 --ttl 300
magic-dns-cli record list corp.local --type AAAA
magic-dns-cli record delete corp.local api AAAA 2001:db8::10

# 4. Replicação e Cache
magic-dns-cli sync status [--zone corp.local]
magic-dns-cli sync force --node ns2.edge.corp [--full-snapshot]
magic-dns-cli cache stats
magic-dns-cli cache flush [--domain example.com | --all]

# 5. Filtragem e Blocklists
magic-dns-cli filter stats
magic-dns-cli filter test ads.tracker.com --client 192.168.10.45
magic-dns-cli filter blocklist update --all
magic-dns-cli filter rule add --action deny --type regex '.*\.telemetry\.corp$'

# 6. Incidentes e Logs
magic-dns-cli incident list --status open
magic-dns-cli incident ack 01JDF8X9K2M3N4P5Q6R7S8T9V0
magic-dns-cli logs tail --rcode NXDOMAIN --client 2001:db8::/48
```

---

## 3. Especificação da TUI (`magic-dns-tui`)

Construída em **Rust** utilizando **`ratatui`** + **`crossterm`**. Conecta-se por streaming gRPC (via Unix Socket local ou mTLS remoto) com taxa de atualização configurável (padrão: `250ms` para métricas, tempo real para logs/alertas).

### 3.1. Mapa de Navegação e Atalhos Globais

* **Abas Principais:** `[1] Overview` | `[2] Zonas & Dados` | `[3] Replicação & Nós` | `[4] Falhas (Incidents)` | `[5] Query Logs` | `[6] Filtros`
* **Navegação:** `Tab` / `Shift+Tab` (alterna painéis), `j/k` ou `↑/↓` (move seleção), `Enter` (detalhes/drawer), `/` (busca/filtro regex instantâneo), `Esc` (fecha modal/limpa filtro).
* **Ações Rápidas:** `F1` (Ajuda), `F2` (ACK no Alerta selecionado), `F5` (Forçar Sync / Refresh), `F6` (Flush Cache), `Space` (Pausar/Retomar stream de logs), `q` (Sair).

### 3.2. Wireframe Principal — Aba `[1] Overview` & `[4] Falhas`

```text
┌───────────────────────────────────────────────────────────────────────────────────┐
│ 🟢 MAGIC-DNS v1.0 | NS1 (Master/Anycast) | QPS: 42.8k | Cache: 96.4% | RAM: 94MB  │
├──────────┬────────────────────────────────────────────────────────────────────────┤
│ [1] Ovr  │ ⚠️ ALERTAS ATIVOS (Incident Center) — 2 Abertos                        │
│ [2] Zon  │ ────────────────────────────────────────────────────────────────────── │
│ [3] Rep  │ > [CRIT] NS3-EDGE: Perda de heartbeat há 2m 14s (último: 19:01:46)     │
│ [4] Flh* │   [WARN] BIND9-EXT: Lag de replicação IXFR acima do limite (480ms)     │
│ [5] Log  ├───────────────────────────────────┬────────────────────────────────────┤
│ [6] Flt  │ 🔄 REPLICAÇÃO DO CLUSTER          │ 📊 QPS TEMPO REAL (IPv4 ▓ / IPv6 ▒)│
│          │ ───────────────────────────────── │ ────────────────────────────────── │
│ ──────── │ NS1 -> NS2 (NATS)  [████████]100% │ 50k │       ╭─╮   ╭╮               │
│ CPU: 14% │  Lag: 4ms   | Serial: 2026111904  │     │     ╭─╯ ╰─╮╭╯╰╮  ╭─╮         │
│ IO: uring│ NS1 -> NS3 (NATS)  [░░░░░░░░] ERR │ 25k │   ╭─╯     ╰╯  ╰──╯ ╰─╮       │
│ v4: 24.1k│  Timeout    | Retry #4 em 12s     │     │ ──╯                  ╰──     │
│ v6: 18.7k│ NS1 -> BIND9 (IXFR)[███████░] 92% │  0k └──────────────────────────────│
│ Blk: 11% │  Lag: 480ms | TSIG: hmac-sha256   │ p50: 140µs | p99: 680µs | Drop: 0% │
│          │ NS1 -> PDNS (REST) [████████]100% │                                    │
├──────────┴───────────────────────────────────┴────────────────────────────────────┤
│ [F1] Help  [F2] ACK Alert  [F5] Force Sync  [F6] Flush Cache  [/] Filtrar  [Q]    │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 3.3. Wireframe — Aba `[5] Query Logs` (Stream em Tempo Real)

```text
┌───────────────────────────────────────────────────────────────────────────────────┐
│ 🟢 MAGIC-DNS v1.0 | LIVE QUERY LOGS [STREAMING] | Filtro: /blocked|AAAA/          │
├──────────┬────────────────────────────────────────────────────────────────────────┤
│ [1] Ovr  │ TIME     CLIENT              TYPE  QNAME                     SRC   LAT │
│ [2] Zon  │ ────────────────────────────────────────────────────────────────────── │
│ [3] Rep  │ 19:04:12 2001:db8:10::42     AAAA  api.corp.local.           AUTH  110µ│
│ [4] Flh  │ 19:04:12 192.168.10.15       A     telemetry.ads.example.    BLK   045µ│
│ [5] Log* │ 19:04:12 2001:db8:10::88     HTTPS cloudflare.com.           CACHE 130µ│
│ [6] Flt  │ 19:04:13 10.20.0.5           AAAA  metrics.tracker.net.      BLK   052µ│
│          │ 19:04:13 2001:db8:10::42     AAAA  git.internal.corp.        CACHE 098µ│
│          │ 19:04:13 192.168.10.22       TXT   _dmarc.partner.com.       UPSTR 14ms│
├──────────┴────────────────────────────────────────────────────────────────────────┤
│ [Space] Pausar  [/] Regex  [b] Só Bloqueados  [e] Só Erros  [Enter] Inspecionar   │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 3.4. Comportamento e Paleta ANSI
* **Semântica de Cores:** Verde (`ONLINE` / `NOERROR` / `SYNCED`), Ciano (`CACHE` / `IPv6`), Amarelo (`WARN` / `UPSTREAM` / `NXDOMAIN`), Vermelho (`CRIT` / `BLOCKED` / `SERVFAIL` / `OFFLINE`).
* **Degradação Graciosa:** Detecta automaticamente terminais sem *TrueColor* (fallback para 16/256 cores ANSI) e redimensiona painéis dinamicamente (`Resize` event), ocultando gráficos secundários em telas estreitas (`< 80` colunas).

---

## 4. Especificação da Web UI (Control Plane)

Construída com **Laravel 13 + Inertia.js v3 + Vue 3 (Composition API) + Tailwind CSS v4 + Apache ECharts**.

### 4.1. Princípios de Design e Performance Web
* **Estética "Bento Box Técnico":** Grid modular com bordas sutis (`1px`), alto contraste tipográfico (*Inter* para UI e *JetBrains Mono* para IPs, FQDNs, serials e logs) e **Dark Mode nativo** (com suporte a Light Mode).
* **Leveza Garantida:**
  * *Code-splitting* por página via Vite/Inertia (cada tela carrega apenas seus componentes).
  * **Virtual Scrolling** obrigatório em tabelas de registros extensas ($> 500$ linhas) e no visualizador de *Query Logs* (suporta milhões de registros sem travar o DOM).
  * Atualizações em tempo real via **Server-Sent Events (SSE)** ou **Laravel Reverb (WebSockets)** com *throttling* de 1 segundo para gráficos, evitando re-renderizações excessivas.
* **Command Palette Global (`Ctrl + K` / `Cmd + K`):** Busca unificada que permite saltar instantaneamente para qualquer zona, registro IP/FQDN, nó (`NS1`, `BIND9`), incidente ou ação rápida (`Flush Cache`, `Adicionar Registro`).

### 4.2. App Shell (Estrutura Global)
* **Sidebar Esquerda (Colapsável para ícones):**
  * *Operação:* Overview, Topologia & Replicação, Incident Center (badge vermelho com contador de alertas abertos), Query Logs.
  * *DNS & Rede:* Zonas & Registros, Views (Split-Horizon), DNSSEC & Chaves, Nós & Drivers.
  * *Segurança & Filtros:* Blocklists, Políticas & Clientes, Regras Customizadas (Regex).
  * *Sistema:* Auditoria, Usuários/RBAC, Tokens API, Configurações.
* **Top Bar (Header Fixo — 56px):**
  * Seletor de Cluster/Ambiente (`Todos os Clusters`, `Edge Produção`, `Escritório HQ`).
  * Barra de busca rápida (`Ctrl + K`).
  * Indicador pulsante de saúde do Cluster + Sino de Incidentes + Alternador Dark/Light + Menu do Usuário.

---

### 4.3. Especificação Detalhada das Telas Web

#### Tela 1: Overview (Dashboard Principal)
Focada em resposta imediata à pergunta *"O DNS está saudável, rápido e protegido agora?"*.

* **Faixa 1 — 4 Cards de KPI (com variação percentual nas últimas 24h):**
  1. **Saúde do Cluster:** `6 / 6 Nós Online` (barra de status segmentada por nó: MagicDNS, BIND9, PowerDNS, AdGuard).
  2. **Throughput Global:** `84.2k QPS` (mini-breakdown: `54% IPv4` / `46% IPv6`).
  3. **Eficiência & Bloqueio:** `95.8% Cache Hit` | `12.4% Bloqueadas`.
  4. **Falhas Ativas:** `2 Incidentes` (`1 CRIT`, `1 WARN`) — clicável direto para o *Incident Center*.
* **Faixa 2 — Gráfico Principal de Séries Temporais (ECharts):**
  * Eixo X: Janela selecionável (`15m`, `1h`, `6h`, `24h`, `7d`).
  * Séries empilháveis/alternáveis: QPS Total, Cache Hit, Autoritativo, Upstream, Bloqueadas e Erros (`SERVFAIL`/`NXDOMAIN`).
  * Linha secundária opcional de **Latência $p99$** (em $\mu\text{s}$/ms).
* **Faixa 3 — Grid Bento (3 Colunas):**
  * *Top 10 Domínios Consultados* (com botão rápido de "Bloquear" ou "Inspecionar").
  * *Top 10 Domínios Bloqueados* (com indicação da blocklist/regra acionada).
  * *Top 10 Clientes Ativos (IPv4 / IPv6)* (com destaque para clientes com anomalia de `NXDOMAIN`).

#### Tela 2: Topologia, Nós e Replicação
Visualização em fluxo do estado de sincronização de todo o parque DNS (nativo e legado).

* **Canvas Principal (Grafo Interativo ECharts / SVG leve):**
  * Nó central: **Control Plane (PostgreSQL + NATS)**.
  * Nós conectados em anel/árvore: `NS1 (MagicDNS)`, `NS2 (MagicDNS)`, `NS3 (MagicDNS)`, `BIND9-ISP (IXFR/TSIG)`, `PowerDNS-Auth (REST)`, `AdGuard-HQ (REST)`.
  * **Indicadores Visuais nas Arestas:**
    * Linha verde animada (fluxo contínuo): sincronizado (`Lag < 100ms`).
    * Linha amarela tracejada: lag elevado ou sincronizando.
    * Linha vermelha pulsante com ícone de quebra: falha de replicação ou perda de heartbeat.
* **Drawer Lateral (Slide-over ao clicar em um Nó):**
  * Metadados: Driver, Versão, IPv4/IPv6, Role, Uptime, CPU/RAM, QPS atual, Cache Hit.
  * Tabela de Zonas no Nó: `Zona | Serial Local | Serial Master | Status | Lag`.
  * Ações Diretas: `[ Forçar Ressincronização ]`, `[ Flush Cache ]`, `[ Testar Driver ]`, `[ Isolar Nó ]`.

#### Tela 3: Gestão de Zonas e Registros
Projetada para velocidade de edição sem erros de sintaxe.

* **Lista de Zonas:** Busca instantânea, filtro por *View (Split-Horizon)*, tipo (`Native`, `Master`, `Slave`, `Forward`), badge de status **DNSSEC** (cadeado verde/cinza) e indicador de sincronização (`6/6 nós`).
* **Editor de Registros (Dentro da Zona):**
  * **Barra de Adição Rápida no Topo:** Formulário inline (Tipo, Nome, Conteúdo, TTL, Prioridade) com validação em tempo real (ex.: valida sintaxe IPv6 antes de habilitar o botão Salvar).
  * **Tabela de Registros Virtualizada:** Edição inline, toggle rápido de `Habilitado/Desabilitado`, filtro por tipo (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`, `CAA`).
  * **Abas Secundárias da Zona:**
    * *Histórico & Rollback:* Lista de `zone_revisions` com *Diff visual* estilo Git (verde/vermelho) e botão `[ Restaurar esta versão ]`.
    * *DNSSEC:* Status das chaves KSK/ZSK, visualização e cópia em 1 clique do registro `DS` para cadastro no registrador de domínio.
    * *Importar / Exportar:* Upload/paste de arquivo BIND Zone File (RFC 1035) com *preview* do diff antes de aplicar.

#### Tela 4: Drivers & Integrações Externas
Catálogo modular que evidencia a capacidade do Magic-DNS de orquestrar parques heterogêneos.

* **Cards de Drivers Disponíveis:** `MagicDNS Agent (Nativo)`, `BIND9`, `PowerDNS Auth`, `PowerDNS Recursor`, `AdGuard Home`, `Pi-hole v6`.
* **Wizard de Conexão (3 Passos):**
  1. *Seleção do Driver & Modo:* (`Managed`, `Import/Discovery` ou `Monitor-Only`).
  2. *Credenciais & Endpoint:* Formulário dinâmico conforme o driver (ex.: para MagicDNS gera o comando `curl | sh` + token mTLS único; para BIND9 solicita IP, chave RNDC e chave TSIG; para PowerDNS/AdGuard solicita URL e API Key).
  3. *Validação & Capabilities:* Executa `testConnection()`, exibe a matriz de recursos suportados (checkboxes verdes/cinzas) e permite importar zonas existentes imediatamente.

#### Tela 5: Filtragem, Blocklists e Políticas
Inspirada na praticidade do AdGuard Home e Pi-hole, mas preparada para redes IPv4/IPv6 corporativas.

* **Aba Blocklists:** Cards/tabela com URL da lista, formato (`Hosts`, `Adblock`, `RPZ`), contagem de regras, última atualização, SHA-256 e botão `[ Atualizar Agora ]`. Catálogo com listas curadas recomendadas em 1 clique.
* **Aba Políticas por Cliente / CIDR:** Matriz de regras com prioridade arrastável (*drag-and-drop*). Cada política define: CIDRs IPv4, CIDRs IPv6, MACs, listas vinculadas, modo de bloqueio (`0.0.0.0/::`, `NXDOMAIN`, Sinkhole), *Safe Search* e agendamento semanal.
* **Aba Regras Customizadas & Simulador:** Editor de *Allowlists*, *Denylists* e *Regex* acompanhado de uma caixa **"Testar Domínio"** (informa instantaneamente qual política/regra seria acionada para um par `Domínio + IP do Cliente`).

#### Tela 6: Incident Center (Gestão de Falhas)
Layout *Split-View* (estilo Inbox técnica) otimizado para triagem rápida sob pressão.

* **Coluna Esquerda (Fila de Incidentes):**
  * Filtros rápidos: `Abertos`, `Reconhecidos (ACK)`, `Resolvidos` | Severidade: `CRIT`, `WARN`, `INFO`.
  * Cards compactos mostrando severidade, título, nó/zona afetado e tempo decorrido (`há 4m`).
* **Coluna Direita (Detalhes e Ação):**
  * **Header do Incidente:** Título, status atual e botões de ação imediata: `[ Reconhecer (ACK) ]`, `[ Isolar Nó ]`, `[ Forçar Sync ]`, `[ Marcar Resolvido ]`.
  * **Timeline do Evento:** Sequência cronológica (ex.: `19:01:46 Heartbeat perdido` $\rightarrow$ `19:02:16 Retry #1 falhou` $\rightarrow$ `19:02:46 Alerta CRIT aberto e enviado ao Slack`).
  * **Trace Contextual:** Bloco terminal somente leitura com os últimos 5 minutos de logs do nó/driver antes da falha.

#### Tela 7: Logs Centralizados (Query Logs)
Experiência estilo IDE/Observabilidade para investigação profunda.

* **Barra de Filtros Combináveis (Query Builder):**
  * Busca por domínio (exato ou wildcard), IP/CIDR cliente (IPv4/IPv6), Nó, Tipo (`A`, `AAAA`, `TXT`...), RCODE (`NOERROR`, `NXDOMAIN`, `SERVFAIL`), Origem (`CACHE`, `AUTH`, `UPSTREAM`, `BLOCKED`), Protocolo (`UDP`, `TCP`, `DoT`, `DoH`, `DoQ`) e intervalo de tempo.
  * Toggle `[ Live Tail ]` para streaming contínuo.
* **Tabela Virtualizada (Fonte Monospace):**
  * Colunas: `Timestamp | Nó | Cliente | Protocolo | Tipo | Domínio | RCODE | Origem | Latência`.
  * *Highlight* visual por status (linhas bloqueadas com sutil borda esquerda vermelha; `SERVFAIL` destacado em âmbar).
  * **Ação em 1 clique por linha:** Ao expandir uma linha, exibe a resposta completa (IPs retornados, regra de blocklist que bloqueou) e botões rápidos `[ Permitir Domínio ]`, `[ Bloquear Domínio ]` e `[ Filtrar este Cliente ]`.

---

## 5. Acessibilidade, Responsividade e Internacionalização

* **Atalhos de Teclado Consistentes:** Navegação via teclado suportada nas tabelas e modais da Web UI (`Ctrl + K` busca global, `Escape` fecha drawers, `/` foca o campo de filtro da tela atual).
* **Responsividade Mobile/Tablet:** Embora o uso primário seja Desktop, as telas de **Overview**, **Incident Center** e **Status de Nós** adaptam-se em coluna única para permitir que um SRE em plantão verifique alertas, faça *ACK* e execute *Rollback* ou *Flush Cache* diretamente pelo celular.
* **Idiomas (i18n):** Estrutura preparada desde o início para **Português (pt-BR)** e **Inglês (en-US)** via arquivos JSON de tradução no Laravel/Vue.