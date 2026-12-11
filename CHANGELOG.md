# Changelog

Todas as mudanças relevantes deste projeto são documentadas aqui.
Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento [SemVer](https://semver.org/lang/pt-BR/).
Ondas concluídas geram `0.X.0`; correções geram `0.0.X`; `1.0.0` somente com autorização.

## [Não lançado]

## [0.13.2] - 2026-12-11

Correção: o projeto passa a ser publicado em [github.com/magicmidia/magic-dns](https://github.com/magicmidia/magic-dns).

### Alterado
- **Instalação de nós:** o endereço padrão dos binários (`release_base_url`) aponta para as releases de `github.com/magicmidia/magic-dns`. Uma instalação que ainda usa o endereço provisório anterior é atualizada por migração; um endereço trocado pelo administrador é mantido.
- **Licença:** MIT em nome de MagicMidia - Soluções em TI.
- **Releases:** cada versão tem tag `vX.Y.Z` e GitHub Release com as notas deste arquivo; a `main` local acompanha a `main` do GitHub.

## [0.13.1] - 2026-12-03

Correção: provider Terraform e coleção Ansible validados de verdade (compilação, testes, sanity e uso contra um Control Plane em contêiner).

### Corrigido
- **Ansible:** `filter_policy` com horário (`schedule`) acusava mudança a cada execução, porque a API devolve os sete dias (os sem horário como `[]`).
- **Ansible:** `record` com `state: absent` falhava quando a zona já não existia; agora não faz nada (`changed: false`).
- **Ansible:** os módulos usam `urllib.parse` da biblioteca padrão em vez de `ansible.module_utils.six` (obsoleto, removido no ansible-core 2.24).
- **Ansible:** a coleção passa no `ansible-test sanity` (autor `MagicDNS Team (@magicdns)` nos módulos; licença MIT declarada no arquivo de exceções do sanity).

### Alterado
- **CI:** o workflow `integrations.yml` roda o `ansible-test sanity` da coleção, com o ansible-core fixo em 2.22 (o arquivo de exceções vale por versão).

## [0.13.0] - 2026-12-03

Onda 12 — Completude da documentação original (docs/16).

### Notas de upgrade
- Container: o papel `migrate` agora também roda o seeder de papéis e permissões. Em instalação bare-metal, após `migrate`, rode `php artisan db:seed --class='Modules\Core\Database\Seeders\CoreDatabaseSeeder' --force` (docs/15).
- PostgreSQL deixa de ser obrigatório: MySQL e SQLite são aceitos. TimescaleDB, particionamento nativo e alguns recursos seguem exclusivos do PostgreSQL e mostram aviso.
- Com `auto_rotate` ligado, a KSK das zonas DNSSEC passa a girar sozinha por Double-DS (padrão `ksk_method = double_ds`); confira `ksk_rotation_days` das zonas.
- Padrões novos do nó: `soa_check_secs` = 60 s (o secundário confere o SOA do primário nesse intervalo, além do NOTIFY; antes era o refresh do SOA, em geral 3600 s) e `timeout_secs` = 120 s por AXFR/IXFR recebido (antes 600 s; `0` mantém 600 s).
- A seção `logging` da configuração do nó exige `anonymize_ip` no PUT: clientes da API que enviarem a seção sem o campo recebem 422.
- Tamanho do cache do resolvedor (`cache_entries` e o novo `cache_max_mb`, padrão 0 = desligado) vindo do Control Plane passa a valer só após reiniciar o nó.
- URLs de Configurações renomeadas para uma palavra: `zone-defaults` → `zones`, `dnssec-policy` → `dnssec`, `zone-transfers` → `transfers`, `log-retention` → `logs`, `backup-restore` → `backup`; `resolution` é nova. Links com os nomes antigos deixam de abrir.
- O `webhook_url` das notificações virou um webhook assinado inscrito em todos os eventos (migração automática). Enquanto o segredo não for definido, ele sai sem assinatura.
- O `also_notify` de transferência passa a ser único (seção global, com sobreposição por cluster e nó); o valor existente foi migrado.
- O interruptor "permitir destinos internos" (padrão ligado) substitui `TELEMETRY_ALLOW_PRIVATE_HOSTS`; "Verificar atualizações" só aparece com `MAGICDNS_UPDATE_URL` definido (vazio por padrão), e sem URL nada sai do servidor.
- A chave do tema no navegador mudou para `magicdns:theme`: a escolha anterior de cada usuário é perdida uma vez.
- Restaurar backup (assistente ou tela de backup) recusa arquivo gerado com outra `APP_KEY` e exige o mesmo driver de banco.

### Adicionado
- **DNS/nó:** zona `master` (apelido de zona nativa com transferência ligada); IXFR incremental como primário e secundário, com volta para AXFR; RFC 2136: o nó aceita UPDATE com TSIG e encaminha ao Control Plane.
- **DNS/nó:** log de consultas com anonimização do IP do cliente no próprio nó (IPv4 /24, IPv6 /48), também no dnstap; "ignorar monitoramento" descarta a consulta de teste do monitoramento do servidor.
- **DNS/nó:** limite do cache do resolvedor em MiB (`[recursion] cache_max_mb`), em Configurações › Resolução (nó, cluster ou global).
- **DNS/nó:** certificado TLS escolhido por transporte (DoT, DoH, DoQ e XoT); o cluster vence o global, certificados vencidos são ignorados e a troca acontece sem reiniciar o nó.
- **DNS/nó:** RPZ exportada responde SOA e NS aos clientes autorizados a transferi-la (com TSIG quando a consulta vem assinada), para que secundários BIND a atualizem.
- **DNS/nó:** views com herança opcional da `default` (padrão) ou isoladas; upstream DoQ e DoH/3 com reuso de conexão; NATS com auth callout respondido pelo gateway (JWT de 300 s), nó isolado desconectado e `node isolate --reason` na API, CLI e Web.
- **Zonas e DNSSEC:** rotação automática de KSK por Double-DS (padrão): a KSK nova nasce em estado "só DS", o DS vai ao pai (por EPP ou instrução na página da zona) e as chaves trocam após `wait_for_ds` ou 7 dias.
- **Zonas e DNSSEC:** política DNSSEC por zona (algoritmos 8, 13 e 15; CSK ou KSK+ZSK; NSEC ou NSEC3; CDS; DS SHA-256 e SHA-384), rotação imediata, KSK em HSM PKCS#11 ou offline, RRSIG importados e cliente EPP genérico para envio de DS.
- **Zonas e DNSSEC:** publicação em duas etapas com aprovação em zonas críticas; classes de zona; modelos de registros.
- **Zonas e DNSSEC:** TSIG na criação da zona e rotação de chave; período de rotação TSIG editável em Configurações › Segurança DNS.
- **Zonas e DNSSEC:** importação AXFR com TSIG, opção de substituir a zona e de ignorar SOA e NS; Replicações como aba própria, com política completa, e card de replicação na zona.
- **Zonas e DNSSEC:** zona com abas por classe e criação com modelo, publicação, zona crítica e TSIG na hora; registros com faixa de pendentes, aprovação, rascunho e prévia.
- **Zonas e DNSSEC:** vínculo zona↔cluster (padrão: todos), seletor global de cluster na top bar lembrado por usuário, e API de zonas com `PUT`, `update-grants` e CRUD de clusters.
- **Filtragem:** ação por blocklist no nó (`nxdomain`, `nodata`, `redirect` ou `log_only`); a primeira lista que bloqueia decide.
- **Filtragem:** modo `log_only` ("Somente registrar"): responde normalmente, marca a consulta no query log e não interrompe a avaliação (a ação por lista acima inclui esse modo).
- **Filtragem:** ordem das listas RPZ editável (subir e descer); a RPZ exportada segue a ação de cada lista.
- **Filtragem:** aba DNS interno em Filtragem, com interruptor por lista e listas por AXFR; "zonas internas" no magic-dnsd vira atalho para ela.
- **Filtragem:** `POST /api/v1/filtering/blocklists/refresh` enfileira o download de todas as listas habilitadas; o simulador e `/api/v1/filtering/test` mostram a ação da lista (`source.list_action`).
- **Telemetria e logs:** logs do sistema ao vivo e históricos (filtros, histograma, exportação); Configurações › Logs e retenção: retenção e SIEM por syslog (TLS, HTTP ou arquivo) em JSON, CEF ou RFC 5424, com teste; formulário do log de consultas dos servidores com escopo.
- **Telemetria e logs:** Overview com blocos de dashboard (período de 24 h, 7 d ou 30 d), mini-topologia, saúde, vencimentos, distribuições, segurança, alterações e comparação com o período anterior.
- **Telemetria e logs:** Incident Center com filtro por categoria e assunto; consultas DNS, registro de acessos e auditoria exportáveis em CSV.
- **Telemetria e logs:** resumo semanal por e-mail (opt-in), toda segunda às 08:00 no fuso da instância, respeitando o escopo de cada usuário.
- **Contas e acesso:** login por SSO SAML 2.0 e 2º fator por chave de segurança (`laravel/passkeys`).
- **Contas e acesso:** sessões, histórico de acesso e GeoIP local (DB-IP Lite); política de senha e de acesso.
- **Contas e acesso:** usuários com convite de 72 h, suspensão, expiração e zonas; abas Perfis e Permissões com edição inline; administrador revoga tokens.
- **Contas e acesso:** Meu perfil com chaves de segurança, preferências, zonas favoritas e tokens com expiração e escopo.
- **Contas e acesso:** papéis `zone_manager` e `auditor`; matriz de permissões por perfil.
- **Contas e acesso:** auditoria com selo "Cadeia íntegra", "Verificar agora" e exportação CSV.
- **Contas e acesso:** central de notificações para nó fora do ar, falha de replicação, vencimento de certificados TLS e de chaves DNSSEC/TSIG, pedido de aprovação de publicação, backup concluído e backup falho.
- **Configurações:** Geral mostra o banco ativo e os recursos exclusivos do PostgreSQL que estão desligados.
- **Configurações:** nome da organização, URL pública, ambiente, fuso, idioma e tema padrão, e as preferências pessoais (densidade, página inicial, linhas por página, formato de data, notificações do navegador) passam a valer no painel.
- **Configurações:** verificação diária de atualizações por `MAGICDNS_UPDATE_URL`, com aviso discreto no rodapé.
- **Configurações:** backup local, S3 e SFTP, com cifragem, download e restauração pela Web (pede a senha).
- **Integrações:** provider Terraform em `integrations/terraform-provider-magicdns` com recursos de zona, registro, view, política de filtragem e token de API; data sources de zona e de nós; importação.
- **Integrações:** coleção Ansible `magicdns.dns` com módulos `zone`, `record`, `zone_info`, `filter_policy` e `api_token`, com check mode e diff.
- **Integrações:** Zabbix (envio por `history.push`, Zabbix 7.0+), Grafana (fonte Prometheus e painel), Microsoft Teams e Elasticsearch.
- **Integrações:** Integrações & APIs com quatro abas; token de API com o segredo mostrado uma vez; webhooks assinados com novas tentativas; eventos da central de notificações chegam aos webhooks inscritos.
- **Integrações:** APIs públicas de consulta em `/public/v1` (rascunho até publicar) e tokens de API via `/api/v1/tokens` (permissão `tokens:manage`).
- **Deploy:** workflow `integrations.yml` (provider Go e coleção Ansible); job de integração roda o teste de contrato de query logs contra o TimescaleDB.
- **Deploy:** stack E2E (`deploy/dev/e2e`, `magicdns:e2e:seed`, teste `e2e_sync` com `MAGICDNS_E2E=1`) cobre configuração do nó, IXFR entre nós, permissões NATS e troca de vínculo de cluster.
- **Deploy:** benchmark cenário 2 iterativo (raiz → TLD → autoritativo, em três BIND) e cenário 4 pelo caminho real; imagem do Control Plane com `pdo_mysql` e `pdo_sqlite`, e script de instalação.
- **Painel:** paleta de comandos encontra nós pelo IP; Topologia mostra o tempo de atividade do nó e detalhes na gaveta; Servidores DNS lista todos os nós, incluindo magic-dnsd, com estado, IPv4, QPS e latência.
- **CLI/TUI:** `magic-dnsd --register` aceita o token por stdin ou variável de ambiente (instalação Kubernetes com `--token-stdin`).
- **CLI/TUI:** `health check` verifica o LMDB com uso real (MiB usados e `map_size`) e falha a partir de 90%.
- **CLI/TUI:** Incident Center local e remoto (F2 = reconhecer), e tempo de atividade do nó na TUI.

### Alterado
- **DNS/nó:** `transfer.max_concurrent` (a saída excedente recebe REFUSED), `timeout_secs` e `soa_check_secs` da configuração do nó passam a valer ao mudar a configuração; "AXFR completo semanal" força o AXFR de domingo mesmo sem mudança de serial.
- **DNS/nó:** EDE (RFC 8914): 18 Prohibited para recusas por ACL, zona de catálogo e classe CH; 20 Not Authoritative; 22 No Reachable Authority; 9, 10 e 12 quando o validador DNSSEC identifica a parte ausente. Bloqueios por lista e por regra seguem com EDE 15 (Blocked).
- **DNS/nó:** função "recursivo" num magic-dnsd liga e desliga a recursão do nó.
- **Zonas e DNSSEC:** a rotação de ZSK segue `zsk_method` (pré-publicação ou assinatura dupla); o alerta `dnssec_resign_late` considera a validade e a antecedência da política DNSSEC da zona.
- **Zonas e DNSSEC:** a ACL de transferência e a chave TSIG padrão valem para toda zona nativa sem valor próprio; alterá-las republica as zonas afetadas.
- **Painel:** datas e horários seguem idioma, fuso e formato escolhidos pelo usuário.

### Corrigido
- **DNS/nó:** sessão NATS reabre ao fechar o cliente, com conexão nomeada `magic-dnsd/<node_id>`; falha ao abrir DoT, DoH ou DoQ vira aviso no log, sem derrubar o DNS comum.
- **DNS/nó:** correção de ALIAS em views isoladas.
- **Zonas e DNSSEC:** a re-assinatura de zonas DNSSEC segue o ponto de re-assinatura da política; o alerta de re-assinatura atrasada usa a política da zona.
- **Filtragem:** atualização periódica de listas de bloqueio funciona também em MySQL e SQLite.
- **CLI/TUI:** TUI remota atualiza as abas Zonas e Filtros no ciclo de 2 s; `magic-dns-cli zones` mostra zonas de catálogo como `catalog` (antes `native`).
- **Banco:** correção de fuso horário com MySQL.
- **Painel:** toast de erro volta a aparecer nos formulários; remover servidor deixa de responder 404 e volta à lista; o formulário de servidor preserva as referências `acl:`.

### Segurança
- **Contas e acesso:** SAML valida assinatura, emissor, destinatário e janela de tempo, com proteção contra repetição de 24 h.
- **Contas e acesso:** com "registrar leituras sensíveis" ligado, exportações (auditoria, acessos, consultas, logs do sistema) e download de backup entram na auditoria.
- **Integrações:** com "permitir destinos internos" desligado, webhooks, canais e integrações recusam hosts que resolvem para endereços privados, loopback, link-local ou unique-local, na validação e no envio (IP fixado, sem DNS rebinding).

## [0.12.1] - 2026-11-20

Rodada de hardening pós-0.12.0 (sem funcionalidade nova).

### Notas de upgrade
- Helm: `networkPolicy.enabled` existe e vem **desligado** na série 0.12.x; antes de ligar, ajuste o seletor do ingress, o namespace do Prometheus e as saídas extras dos nós (docs/15 §5.1).
- Secundárias com NSEC3 acima de 150 iterações continuam assinadas, mas as respostas negativas saem sem prova NSEC3 (aviso no log).
- `DELETE /api/v1/zones/{zone}` pode responder 200 com `meta.warnings` (PTR mantido sem permissão na zona reversa); sem aviso continua 204.
- O RNDC (driver BIND9) recusa respostas com relógio do BIND mais de 300 s fora.

### Adicionado
- Fuzzing contínuo (`fuzz/`, cargo-fuzz) para o parser, o caminho autoritativo, o encoder de RDATA e o mapeamento de snapshots.
- Views na administração local: `zone list` mostra a view, `record list --view`, `diag --client` responde pela view do cliente.
- Helm: NetworkPolicies opcionais, modo `nodes.unprivilegedPorts`, PDBs, checksum/Reloader de segredos; DS de drivers externos na página da zona.

### Alterado
- Imagens fixadas por versão e digest; seccomp `RuntimeDefault`, sem token de service account, root somente leitura no Control Plane; Ingress bloqueia `/internal` e `/metrics`; monitor do NATS só no loopback.
- Reverb do navegador configurado em runtime (meta `reverb-config`, só com endpoint público).

### Corrigido
- Falha de TLS na partida não derruba mais o DNS comum (só desliga DoT/DoH/DoQ); certificado RSA < 2048 recusado no upload e no nó; par chave×certificado inconsistente nunca é aplicado.
- ALIAS: NODATA com SOA e TTL do registro ALIAS respeitado; zonas sem ALIAS sem leituras extras; cache negativo curto para bogus e falhas de alvo.
- RRL atômico e truncamento só com cabeçalho; AXFR de entrada limitado a 512 MiB; `[acl] deny` vale para AXFR/IXFR; NSEC em delegação insegura com bit RRSIG; provas NSEC3 com opt-out.
- Gateway entrega a mesma assinatura a todos os nós por serial e prefere certificado TLS válido.
- Activity log sem entradas vazias de estado; certificado com validade distante; PTR removido com a zona; import/rollback preservam comentário e vínculo PTR; validação de SvcParam (`\`, `mandatory`).
- Control Plane não subia no Kubernetes com `drop: [ALL]` (capability do `frankenphp`).

### Segurança
- Ações de nó a partir de incidentes autorizadas pelo nó (escopo de equipe); RNDC com anti-replay e teto de 1 MiB; contagem de zonas por view respeita o escopo; segredos marcados `#[SensitiveParameter]`.
## [0.12.0] - 2026-11-20

Onda 11 — Performance e deploy.

### Adicionado
- Data path UDP shared-nothing: workers `SO_REUSEPORT` com runtime próprio, `recvmmsg`/`sendmmsg` em lote, pinning de CPU e `io_uring` opcional com fallback automático.
- Reinício sem downtime (listeners `SO_REUSEPORT`, dreno de 2 s, units blue/green e `magic-dnsd-reload`).
- Binários estáticos x86_64/aarch64, imagens distroless, Control Plane em FrankenPHP/Octane, Helm chart completo (MetalLB/BGP Anycast) e `docs/15_DEPLOY.md`.
- Suíte de benchmarks dos 4 cenários (`deploy/benchmarks`) contra BIND9 e PowerDNS, carregador de dados e soak test.

### Alterado
- `magic-dnsd` usa o alocador `mimalloc`; `map_size_mb` padrão 4096.

### Corrigido
- Misses recursivos não ficam mais sem CPU atrás do laço de recepção na saturação.
- Contador de incidentes compartilhado pelo Inertia não some mais sob Octane; gateway encerra limpo com SIGTERM; URLs `https://` atrás de proxy (`TRUSTED_PROXIES`).
- Worker UDP parado encerra o nó para o supervisor reiniciar (nunca fica surdo em UDP); erros persistentes de socket com backoff.
- `magic-dnsd-reload` seguro contra interrupção.

### Segurança
- Helm: `trustedProxies` vazio por padrão (evita `X-Forwarded-For` forjado burlando limites de login); `existingSecret` obrigatório em GitOps documentado.

## [0.11.0] - 2026-11-20

Onda 10 — Zonas avançadas e UX.

### Adicionado
- Contrato `docs/14_ZONAS_AVANCADAS.md`.
- Split-horizon ponta a ponta: views por CIDR com prioridade (Web/API), contrato `gw_v1_views`, seleção da view no nó pelo IP do cliente (sobreposta à `default`), AXFR/NOTIFY por view.
- Histórico com diff estilo Git e rollback em 1 clique (Web, API e `magic-dns-cli zone rollback`).
- Tipos SRV, CAA, PTR, NAPTR, DS, DNSKEY, TLSA, SSHFP, SVCB, HTTPS e ALIAS (flattening no nó); PTR automático em zonas reversas.
- Importação BIND/JSON/YAML com preview do diff e exportação nos três formatos (Web, API e `magic-dns-cli zone import/export`).
- OpenAPI em `/docs/api`, filtros/ordenação nos índices da API, Command Palette (Ctrl+K), atalhos de teclado, página de Auditoria (`GET /api/v1/audit`) e layout mobile das telas críticas.

### Alterado
- API v1 responde 400 para filtro ou ordenação desconhecidos.

### Corrigido
- Drivers PowerDNS/BIND enviam SRV com a prioridade; só zonas da view `default` podem ser vinculadas a nós externos.
- Nó não perde zonas quando a sincronização chega sem views e mantém o split-horizon após reinício sem Control Plane; zonas forward/stub de views não-default não compartilham cache; ALIAS com alvo local responde do próprio nó e tem limite próprio de concorrência.
- Importação BIND não trunca arquivos grandes em silêncio e recusa arquivo de outra zona ou 100% inválido.

### Segurança
- Escrita de views exige permissão global; PTR automático respeita a permissão na zona reversa; rollback/importação exigem permissão de registros.

## [0.10.0] - 2026-11-20

Onda 9 — Drivers externos.

### Adicionado
- Contrato `docs/13_DRIVERS.md` e módulo `Drivers` (contratos, capabilities, `DriverManager`, modos `managed`/`import_only`/`monitor_only`).
- Nós externos com zonas vinculadas, sincronização em fila com retry e incidente `driver_sync`, poll de saúde e importação de zonas com preview.
- Drivers PowerDNS Auth (diferença de RRsets, DNSSEC, importação) e PowerDNS Recursor (zonas forward/stub); testes de contrato contra containers reais.
- Driver BIND9: RFC 2136 com TSIG (modo dinâmico) ou secundário de um nó MagicDNS (hidden master), RNDC nativo, statistics-channel e agente SSH que mantém um include de zonas com validação e rollback.
- Drivers AdGuard Home e Pi-hole v6: registros locais das zonas vinculadas, blocklists, regras, clientes/grupos e Safe Search, preservando o que não é gerido pelo MagicDNS.

### Segurança
- Endpoints de driver sem redirecionamento, sem userinfo e sem link-local/metadados (conexão fixada no IP verificado); erros não ecoam o corpo remoto; credenciais nunca vão para a sessão.
- Vincular zona a nó externo exige permissão de escrita na zona.

### Corrigido
- Importar + vincular não apaga mais no servidor os registros que a importação não trouxe (zonas com avisos não são vinculadas).
- Escritas no mesmo nó externo serializadas; push antigo não sobrescreve o novo; exclusão atrasada não remove zona revinculada.
- Tela 4 "Drivers & Integrações" (catálogo e wizard em 3 passos), ações de driver na página do nó, API v1 de nós externos e `magic-dns-cli node test-driver`.

## [0.9.0] - 2026-11-20

Onda 8 — Segurança, DNSSEC e transportes cifrados.

### Adicionado
- Contrato `docs/12_SEGURANCA.md` (KEK, DNSSEC, validação, TSIG/transferências, DoT/DoH/DoQ, ACME, Client ID, ACL e RRL).
- DNSSEC autoritativo: chaves KSK/ZSK (ECDSAP256SHA256 e ED25519) cifradas no PostgreSQL, rotação automática da ZSK (90 dias), troca manual da KSK, NSEC/NSEC3, re-assinatura periódica e DS na Web/API; assinatura central no gateway e respostas com RRSIG/NSEC(3) no nó (bit DO).
- Validação DNSSEC no resolvedor recursivo (`dnssec_validation`) em toda consulta com CD=0: AD em respostas seguras, SERVFAIL em bogus, CD respeitado; limites de trabalho contra KeyTrap.
- Chaves TSIG, AXFR/IXFR como master (ACL por CIDR + TSIG, NOTIFY para `also_notify`) e zonas slave puxadas por cada nó (refresh/retry/expire, NOTIFY dos masters).
- DoT (853/TCP), DoH (HTTP/2 e HTTP/3 na mesma porta) e DoQ (853/UDP) no `magic-dnsd`, com certificado local ou do Control Plane (ACME DNS-01 com Let's Encrypt ou upload customizado), trocado sem reinício.
- Client ID nas políticas de filtragem (`/dns-query/<id>` no DoH, primeiro rótulo do SNI no DoT/DoQ); query logs e DNSTap registram `dot`/`doh`/`doq`.
- `[acl]` (allow/deny por CIDR) e `[rrl]` (Response Rate Limiting em UDP com slip TC=1) no nó; métricas `magicdns_rrl_dropped_total`/`magicdns_rrl_slipped_total`.
- Web: cards DNSSEC e Transferência na zona, páginas Chaves TSIG e Certificados TLS; permissão `security.manage`.
- Equipes com papéis e escopo por cluster/zona (policies em zonas, nós e clusters; listas e API v1 filtradas pelo escopo); usuários podem ter só acesso por equipe.

### Segurança
- Cabeçalhos de segurança (CSP com nonce, HSTS em HTTPS, nosniff, Referrer-Policy, Permissions-Policy), limite de taxa em ações sensíveis, cookie de sessão seguro em HTTPS e teste que garante autorização em todas as rotas.
- Auditoria de troca de papel, rotação de KSK, emissão de token de registro e renovação de certificado.

### Corrigido
- Prova de negação DNSSEC (NXDOMAIN com NSEC3/NSEC) não repete mais o mesmo registro.
- AXFR com TSIG em zonas com várias mensagens (2ª em diante assinada pela RFC 8945 §5.3.1) e mensagens limitadas por tamanho.
- Desligar DNSSEC remove do nó DNSKEY/RRSIG/NSEC3 (força snapshot); job de re-assinatura não para numa zona com erro.
- QUIC pede Retry sob carga (Initials forjados não esgotam conexões) e HTTP/2 do DoH limita streams por conexão.
## [0.8.0] - 2026-11-20

Onda 7 — Telemetria e Incident Center.

### Adicionado
- Contrato `docs/11_TELEMETRIA.md`; `log_mode` por política (IP completo, truncado /24 e /48, ou não registrado).
- `magic-dnsd`: query logs assíncronos (fila lock-free com descarte do mais antigo, lotes de 1 s / 1.000 eventos), sinal de alta entropia (tunneling), endpoint Prometheus `/metrics`, DNSTap (Frame Streams, Unix/TCP) e live tail local (`magic-dns-cli logs tail`, aba Query Logs da TUI).
- Gateway: `TelemetryService.PushQueryLogs` com `COPY` em `query_logs` e aviso `magicdns_query_logs`; armazenamento plugável.
- Módulo `Telemetry` (Control Plane): `query_logs` particionada por dia com retenção (7 dias), Overview com KPIs, séries e top 10, Query Logs virtualizado com Live Tail via Reverb, Incident Center (ACK, resolução, linha do tempo, trace, ações no nó), detectores (heartbeat, sync, NXDOMAIN/DGA, tunneling, rajadas, blocklists), notificações (Webhook com HMAC, Slack, Discord, Telegram, E-mail, PagerDuty) e `/metrics` com token.
- API v1: `/logs`, `/incidents` (+ ack/resolve); CLI `incident list|ack|resolve`; aba Filtros na TUI.

### Segurança
- Segredos de canais de notificação fora de logs e de `failed_jobs`; DNSTap respeita a anonimização da política; `trace_logs` segue a retenção; guarda SSRF recusa 6to4/Teredo/IPv4-compatível.

### Corrigido
- Live Tail da Web não congela mais com tráfego alto (o evento do Reverb leva só um sinal) e não perde linhas que chegam fora de ordem.
- Limites de alerta iguais a zero (abriam um incidente por cliente) recusados; cursor com deslocamento limitado.
- Gateway corrige horários de nós com relógio adiantado/atrasado; stream local de logs encerra com o cliente.

## [0.7.0] - 2026-11-20

Onda 6 — Filtragem e políticas.

### Adicionado
- Contrato de filtragem `docs/10_FILTRAGEM.md` (semântica, lista normalizada, bundle, views, NATS e simulador).
- Crate `magic-dns-filter`: listas compiladas em hashes ordenados (1M domínios ≈ 8 MB, ~250 ns por consulta), regras allow/deny exatas, curinga e regex (`RegexSet`), políticas por CIDR IPv4/IPv6, MAC e agenda semanal, Safe Search e modos de bloqueio.
- `magic-dnsd`: filtragem antes do cache e das zonas locais, troca atômica do motor (`ArcSwap`), bundle e listas persistidos no LMDB (boot sem Control Plane), download só de listas alteradas com conferência de SHA-256, MAC via tabela ARP (Linux).
- Gateway: `GetFilterBundle`, `StreamBlocklist`, revisão de filtragem no `CheckState` e `magicdns_filter_changed` → NATS `magicdns.filter.updated`.
- Módulo `Filtering` (Control Plane): blocklists (hosts, domains, Adblock, RPZ) com ETag/SHA-256, agendamento e catálogo curado; políticas com prioridade por arrastar; regras globais e por política; serviços bloqueados; Safe Search; agenda com fuso; simulador "Testar domínio"; API v1 `/filtering/*`.
- CLI `filter test` (local ou `--remote`) e `filter stats`; contadores de bloqueio/Safe Search no `status` e na TUI; `diag trace` com a etapa de filtro real.

### Segurança
- Download de blocklists só para endereços públicos, com IP fixado (sem DNS rebinding), redirecionamentos reverificados, limite de tamanho sobre os bytes descompactados e erros de rede sem detalhes internos.

### Corrigido
- Política não salvava com listas vazias (MACs, serviços) pelo formulário.
- Regex aceitas pela Web mas ignoradas pelos nós (sintaxe só do PCRE) agora são recusadas na validação.
- Empate de prioridade entre políticas resolvido igual no simulador e nos nós.
- Nó não regrava as listas a cada revisão; compilação fora das threads assíncronas.
- `diag trace` mostra a resposta real das reescritas de Safe Search.
## [0.6.0] - 2026-11-20

Onda 5 — Recursão, forwarder e cache.

> Atualize os nós com o Control Plane acessível: o formato do LMDB mudou e o nó ressincroniza todas as zonas no primeiro start.

### Adicionado
- Crate `magic-dns-resolver`: resolvedor iterativo próprio sobre `hickory-proto` (QNAME minimization, referências com glue, CNAME, NXDOMAIN RFC 8020), encaminhamento UDP/TCP/DoT/DoH, cache L1 W-TinyLFU (`moka`) com negative caching, serve-stale e prefetch, e DNS64.
- `magic-dnsd`: seção `[recursion]` (ACL de clientes, forwarders globais, tamanho do cache, serve-stale, DNS64, limite de resoluções simultâneas); cache hit respondido no próprio buffer, miss resolvido fora do hot path.
- Zonas `forward` e `stub` (`docs/09_ZONAS_FORWARD_STUB.md`) na Web e na API v1, replicadas aos nós com tipo e destinos.
- Estatísticas de cache (entradas, hits, misses) no `status`, `cache stats` da CLI, TUI e na Web (via heartbeat); limpeza de cache por domínio ou total pela CLI/TUI e pela Web/API (comando NATS `cache_flush`).
- `diag trace` mostra as etapas reais: autoritativo → cache → recursão.

### Alterado
- Formato do LMDB versão 3 (tipo de zona e destinos): o nó recria a base local e ressincroniza no upgrade.
- Dependências Rust centralizadas em `[workspace.dependencies]`.
- Consultas com RD=0 e ANY/AXFR/IXFR não disparam recursão (REFUSED fora das zonas locais).

### Segurança
- Recursão só para clientes em `[recursion] allow` (padrão: apenas loopback); fora dela o nó continua só-autoritativo.
- Cada resolução tem prazo total de 6 s e há limite de resoluções e prefetches simultâneos (sem fan-out ilimitado).

### Corrigido
- Zonas stub: porta dos masters preservada, referências abaixo do apex seguidas e nunca recorre à Internet quando não há master utilizável.
- Edição de SOA bloqueada em zonas forward/stub; esquema dos destinos normalizado (`TLS://` → `tls://`).
- Cache: expiração reiniciada após prefetch, TTL negativo limitado a 3 h e limpeza do cache quando uma zona muda no nó.
## [0.5.0] - 2026-11-20

Onda 4 — API pública, CLI, TUI e supervisão.

### Adicionado
- API pública `/api/v1` (`docs/08_API_V1.md`) com tokens Sanctum (habilidades + RBAC) e gestão de tokens no Perfil.
- `AdminService` local no `magic-dnsd` (Unix socket 0660 ou loopback TCP) com status, contadores, zonas/registros locais, sync forçado, diagnóstico e stream de estatísticas.
- `magic-dns-cli`: modos local e remoto, saídas table/json/yaml/plain, exit codes 0–4 e completions.
- `magic-dns-tui`: visão geral com QPS em tempo real, zonas e registros, replicação.
- Supervisão: unit systemd com hardening, `sysusers.d`, `tmpfiles.d` e configuração de produção.

### Alterado
- `magic-dnsd --register` apenas registra o nó e sai.
- Encerramento limpo em SIGTERM; falha do socket de administração não derruba o DNS.

### Corrigido
- Tokens de API falhavam ao serem criados (chave ULID sem gerador no modelo do Sanctum).
- Lint `assert_is_empty` do Rust 1.100 (CI com toolchain estável mais nova).

## [0.4.0] - 2026-11-20

Onda 3 — Replicação nativa e topologia.

### Adicionado
- ADR-010 e contrato interno (`docs/07_CONTRATO_INTERNO.md`).
- Módulo Nodes: clusters, nós com estados, `node_zone_sync`, tokens de registro, CA interna e API interna `/internal/v1` autenticada por HMAC.
- Tela de Topologia & Replicação (grafo ECharts, filtro por cluster, drawer com zonas e ações: ressincronizar, isolar/reativar, manutenção, remover).
- Gateway com TLS e mTLS, registro/heartbeat/renovação de nós, `StreamZoneDeltas` e publicação de deltas e comandos no NATS a partir de `LISTEN/NOTIFY`.
- `magic-dnsd`: registro por token (`--register`), mTLS, heartbeat, renovação de certificado, assinatura NATS e aplicação incremental de deltas no LMDB.
- NATS de desenvolvimento com mTLS obrigatório; subcomando `magic-dns-gateway issue-cert`.

### Segurança
- Gateway só atende RPCs de dados de nós cadastrados e não isolados.
- Rate limit na API interna (registro: 10/min).
- Identidade do nó gravada de forma atômica; certificados de servidor de 365 dias e de nó de 30 dias com renovação automática.

## [0.3.0] - 2026-11-20

Onda 2 — `magic-dnsd` mínimo e fatia vertical (Control Plane → gateway → daemon).

### Adicionado
- ADR-009: tratamento híbrido do wire-format (parser e writer próprios no hot path, `hickory-proto` fora dele).
- `magic-dns-core`: parser de consultas zero-copy (EDNS0), `ResponseWriter` in-place com compressão por ponteiro e truncamento, codificação texto→wire, armazenamento LMDB (heed + rkyv) com chaves por zona e resolução autoritativa (NOERROR, NODATA, NXDOMAIN com SOA, CNAME, referral com glue, ANY via HINFO RFC 8482, BADVERS).
- `magic-dns-gateway`: `CheckState` e `StreamZoneSnapshot` com Zstd, lendo as views contrato `gw_v1_*` do PostgreSQL.
- `magic-dnsd`: listeners UDP/TCP dual-stack, configuração TOML e sincronização por polling, com resposta a partir do LMDB local mesmo com o Control Plane fora do ar.
- Views contrato `gw_v1_zone_snapshot`/`gw_v1_zone_revisions` e role `magicdns_gateway_ro` com testes de contrato.
- Testes diferenciais contra o hickory, casos de borda e fuzz determinístico do parser.
- `docs/06_DECISOES_DAS_ONDAS.md` com as decisões aprovadas para as ondas 2 a 11.

### Segurança
- TCP com limite de 512 conexões, timeouts de leitura/escrita e accept resiliente.
- Trava: o nó recusa apagar 100% das zonas locais por um `CheckState`.
- Sincronização zona a zona: uma zona inválida não bloqueia as demais.

## [0.2.0] - 2026-11-20

Onda 1 — Contrato proto, Core e Zonas.

### Adicionado
- ADR-008: gateway gRPC em Rust (`magic-dns-gateway`) lendo views contrato do PostgreSQL; docs 02/03/05 atualizados.
- Contrato `proto/magicdns/v1` (`SyncService`, `NodeService`) e geração Rust em `magic-dns-proto` com `protox` (sem `protoc`).
- CI no GitHub Actions para PHP/Vue (Pint, Larastan, typecheck, build, Pest em PostgreSQL) e Rust (fmt, clippy, testes).
- Módulo Core: chaves ULID (usuários, tokens, permissões, auditoria, settings), papéis Administrador/Operador/Leitor, login com MFA TOTP, perfil, telas de Usuários e Configurações, comando `magicdns:user:create`.
- Módulo Zones: zonas nativas com SOA editável, registros A/AAAA/CNAME/NS/MX/TXT com validação RFC, serial `YYYYMMDDnn`, revisões com snapshot e diff, NS automático no apex, eventos `ZoneUpdatedEvent`/`ZoneDeletedEvent`.
- Web UI: App Shell com tema claro/escuro, telas de autenticação, lista de zonas e editor de registros com validação em tempo real; traduções pt-BR/en.

### Corrigido
- Diff de revisões contava registros inalterados como alterados (JSONB reordena chaves).
- Alternador de tema não trocava as cores (`prefersdark` do FlyonUI).

## [0.1.0] - 2026-11-19

Onda 0 — Fundação do monorepo e ferramental.

### Adicionado
- Monorepo com `magicdns-web`, `magicdns-server`, `magicdns-core`, `proto/` e `deploy/`.
- Cargo workspace (Rust edition 2024) com os crates `magic-dns-proto`, `magic-dns-core`, `magic-dns-filter`, `magic-dns-cli`, `magic-dns-tui` e `magic-dnsd` (esqueletos).
- Control Plane em Laravel 13 com Inertia v3, Vue 3.5 + TypeScript, Tailwind v4, FlyonUI (temas `magicdns` e `magicdns-dark`), Geist/Geist Mono, Lucide, ECharts, TanStack Virtual, VueUse e i18n (pt-BR/en).
- Pacotes Laravel: Sanctum, Fortify, Horizon, Reverb, nwidart/laravel-modules e Spatie (permission, activitylog, data, query-builder, model-states, settings, health, backup).
- Qualidade: Pest, Larastan (nível 6), Pint, Rector; clippy pedantic e rustfmt no Rust.
- Infra de desenvolvimento (Podman/Docker Compose): PostgreSQL 18 (porta 5433, com banco `magicdns_test`), Redis 8, NATS 2 com JetStream.
- Testes Pest rodando no PostgreSQL (`magicdns_test`), incluindo a suíte `Modules/*/tests`.
- Ferramental de IA: `CLAUDE.md` por subprojeto, `AGENTS.md`, regras em `.claude/rules/`, skills do projeto, plugin superpowers, MCPs (Laravel Boost, Context7, GitHub).

### Segurança
- Fortify sem cadastro público e sem passkeys; MFA TOTP mantido.
- Echo/Reverb só é carregado quando configurado (evita erro com chave vazia e reduz o bundle inicial).
- `ROADMAP.md` com 12 ondas, `CHANGELOG.md`, `VERSION`, licença MIT.

### Alterado
- Documentos de especificação renomeados para `docs/01..05_*.md`, alinhando as referências cruzadas.
- Identidade visual extraída para `docs/design/identity/`.
