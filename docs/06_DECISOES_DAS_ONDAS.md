# Decisões aprovadas por onda

Registro das decisões tomadas pelo usuário antes da execução autônoma das ondas (2026-11-20).
Decisões maiores viram ADR em `05_ADRS.md` quando a onda for implementada.

## Regras de execução

- Seguir de onda em onda sem parar: ao fim de cada onda, revisão do Fable → correções → merge na `main` → tag `vX.Y.0` → próxima onda.
- Escolhas técnicas menores não cobertas aqui: adotar a opção recomendada, registrar (ADR/CHANGELOG) e seguir; decisões grandes e imprevistas ficam listadas em "Pendentes de revisão" no fim deste arquivo, sem travar a onda.
- Itens impossíveis de validar nesta máquina (stress de 72 h, 10GbE, BGP Anycast real): implementar, rodar versão reduzida local e marcar no ROADMAP como "validação pendente em hardware real".
- Após a 0.12.0: rodada de hardening (correções/revisão geral) sem mudar a versão maior. 1.0.0 só com autorização. Nada é enviado ao GitHub sem pedido.

## Onda 2 — correções da revisão

- Chaves do LMDB prefixadas pelo apex da zona (e view reservada): pai e filha no mesmo nó suportados; formato em disco muda (resync reconstrói).
- Trava de segurança: o nó recusa um `CheckState` que mande apagar 100% das zonas locais, loga alerta e mantém os dados.

## Onda 3 — Replicação e nós

- Deltas no NATS: Laravel faz `NOTIFY` no PostgreSQL após o commit; o `magic-dns-gateway` (async-nats) escuta, monta o delta e publica.
- CA interna no Laravel (extensão openssl do PHP, chave da CA criptografada no banco); gateway chama o Laravel por HTTP interno autenticado com HMAC compartilhado.
- NATS autenticado por mTLS com a CA interna (mesmos certificados de nó), permissões de subject por nó/cluster.
- Módulo `Nodes` no Laravel (vindo da Onda 2).

## Onda 4 — CLI, TUI e supervisão

- API pública `/api/v1` (zonas, registros, nós; Sanctum com escopos) antecipada para a Onda 4; CLI/TUI remotas usam essa API.

## Onda 5 — Recursão

- Resolvedor iterativo próprio sobre `hickory-proto` (QNAME minimization, serve-stale, prefetch), fora do hot path.

## Onda 6 — Filtragem

- Catálogo curado (desligado por padrão): HaGeZi (Multi/Pro/TIF), OISD (small/big), StevenBlack hosts, 1Hosts.
- Control Plane baixa/normaliza as listas (ETag, SHA-256); gateway distribui o bundle; cada nó compila a trie e troca via `ArcSwap`.

## Onda 7 — Telemetria

- IP completo do cliente por padrão, com opção por política de truncar (/24 IPv4, /48 IPv6) ou não registrar.
- Retenção padrão de 7 dias (partições diárias), configurável.
- Notificações: Webhook, E-mail, Slack, Discord, Telegram e PagerDuty.

## Onda 8 — Segurança

- TLS/QUIC: `rustls` + `quinn` (DoT, DoH HTTP/2 e HTTP/3, DoQ).
- DNSSEC: assinatura central no gateway; chaves no PostgreSQL criptografadas; nós recebem RRsets assinados.
- ACME centralizado no Control Plane (DNS-01 na própria zona), certificados distribuídos aos nós pelo gateway.
- Uma organização por instalação, várias equipes com papéis e escopo por cluster/zona.

## Onda 9 — Drivers

- BIND9: RFC 2136 + TSIG, AXFR/IXFR hidden master, RNDC, statistics-channel **e** agente via SSH para editar `named.conf` (criar/remover zonas).

## Onda 10 — Zonas avançadas e UX

- OpenAPI gerado automaticamente com `dedoc/scramble`, página de docs protegida por login.

## Onda 11 — Performance e deploy

- Control Plane em FrankenPHP (Octane) com Horizon e Reverb; Helm chart completo (Control Plane, gateway, NATS, nós; PostgreSQL/Redis externos ou subcharts opcionais).

## Onda 12 — Completude da documentação original (2026-12-02)

Testes em hardware real, testes longos (soak de 72 h) e ARM ficam **fora do Roadmap**. Contrato completo em
`docs/16_COMPLETUDE.md` (§1 e §8.1).

- Zona `master` = apelido de zona nativa com transferência ligada (exige `transfer_allow`).
- IXFR incremental como primário e secundário (journal curto, fallback AXFR).
- RFC 2136: o nó aceita UPDATE com TSIG e encaminha ao Control Plane, que publica a revisão.
- Patricia/Radix para CIDRs; blocklists seguem em hashes ordenados.
- Seletor global de cluster na top bar, lembrado por usuário.
- `node isolate --reason` (API, CLI, Web; auditoria e timeline).
- RPZ nos drivers BIND9 e PowerDNS Recursor.
- Adaptador TimescaleDB para query logs (compressão após 2 dias, perfil `timescale`).
- Upstream DoQ e DoH/3 com reuso de conexão.
- Vínculo zona↔cluster (padrão: todos), subjects NATS por cluster.
- Incident Center na TUI: local e remoto (F2 = ACK).
- Todas as telas extras do mock de identidade entram; navegação do blueprint com as telas encaixadas.
- Views com opção "herdar da default" (padrão) ou isolada.
- NATS: auth callout respondido pelo gateway (JWT 300 s), nó isolado desconectado.
- SSO SAML com `socialiteproviders/saml2`; WebAuthn só como 2º fator (`laragear/webauthn`).
- WebAuthn via `laravel/passkeys` (decisão do usuário, 2026-12-03): substitui `laragear/webauthn`, ainda só como 2º fator (nunca login sem senha).
- `socialiteproviders/saml2` aceito com Guzzle 7 (decisão do usuário).
- Backup local, S3 e SFTP; HSM PKCS#11 (`cryptoki`) e KSK offline; cliente EPP genérico só para DS.
- **PostgreSQL deixa de ser obrigatório**: padrão continua PostgreSQL, mas MySQL e SQLite são aceitos (gateway multi-banco com `sqlx`, polling no lugar de `pg_notify`); TimescaleDB e particionamento nativo só no PostgreSQL, com aviso.
- Drivers novos Unbound e Genérico RFC; papéis `zone_manager` e `auditor`.
- Provider Terraform e coleção Ansible como projetos do monorepo.
- Relato de problema abre issue pré-preenchida em `MAGICDNS_ISSUE_TRACKER_URL`; telemetria anônima opt-in só com `MAGICDNS_TELEMETRY_URL`; GeoIP local com DB-IP Lite.
- **"Verificar atualizações" por URL configurável** (decisão do usuário, 2026-12-03): `MAGICDNS_UPDATE_URL` (vazio por padrão) responde JSON `{"version", "url"}`. Sem URL, a opção some do assistente e de Configurações › Geral e nada sai do servidor. Com URL e a opção ligada, `magicdns:updates:check` consulta uma vez por dia (timeout curto, respeitando "permitir destinos internos"), compara com o `VERSION` e guarda a última versão; havendo versão mais nova, o rodapé do menu mostra um aviso discreto com o link.
- APIs públicas de consulta por roteador dinâmico em `/public/v1` (rascunho até publicar).
- Webhook de notificação unificado aos Webhooks assinados (decisão do usuário, 2026-12-03): sai o `webhook_url` das configurações de notificação; os eventos da central de notificações (`Notifier::send`) chegam aos webhooks inscritos neles, assinados e com novas tentativas. Um `webhook_url` existente vira um webhook inscrito em todos os eventos de notificação; a tela de Notificações aponta para Integrações & APIs › Webhooks.
- Interruptor **"permitir destinos internos"** (decisão do usuário, 2026-12-03; padrão **ligado**), compartilhado por webhooks, canais de notificação e integrações (Zabbix, Grafana, Elasticsearch, exportação de logs HTTP e syslog): desligado, recusa hosts que resolvem para endereços privados, loopback, link-local ou unique-local, na validação e no envio (resolve uma vez e fixa o IP, sem DNS rebinding). Substitui `TELEMETRY_ALLOW_PRIVATE_HOSTS`.
- **URLs de uma palavra** nas Configurações (decisão do usuário, 2026-12-03): `/settings/zones` (era `zone-defaults`), `/settings/dnssec` (era `dnssec-policy`), `/settings/transfers` (era `zone-transfers`), `/settings/logs` (era `log-retention`), `/settings/backup` (era `backup-restore`) e a página nova `/settings/resolution` (Resolução e cache); `/settings/dns-security` fica. A rota genérica `settings/{grupo}` do Core só atende os grupos que ela edita (classes com `rules()`), então a ordem de registro dos módulos não importa mais. Nomes de rota mantidos.
- **Um único also-notify padrão** (decisão do usuário, 2026-12-03): é o `also_notify` da seção `transfer` de C6 (global, com sobreposição por cluster/nó), editado em Configurações › Transferências; os nós o aplicam a toda zona e a zona de catálogo o lê. Sai `TransferSettings.also_notify`; o valor existente foi migrado para a seção global (criada com os padrões do magic-dnsd quando não existia).
- **Reescritas: a política vem primeiro** (confirmado pelo usuário, 2026-12-03): a precedência descrita em `docs/10` continua valendo.
- **Função "recursivo" liga a recursão no magic-dnsd** (decisão do usuário, 2026-12-03): no formulário de servidor, declarar a função `recursive` num nó magic-dnsd grava `recursion.enabled = true` no escopo do nó; retirá-la grava `false`. Só age quando o conjunto de funções muda, pelo mesmo caminho das seções de nó (seção guardada com as referências `acl:` intactas, `NodeConfigSavedEvent`). Drivers externos não mudam.
- **"Zonas internas" no magic-dnsd é um link** (decisão do usuário, 2026-12-03): no passo Resolução e na página do servidor, um magic-dnsd mostra um link para Filtragem › DNS interno (`/filtering/internal-dns`) em vez do campo; em drivers externos o campo segue informativo.
- **Zona stub segue só UDP/TCP** (decisão do usuário, 2026-12-03): `docs/16` alinhado ao `docs/09`; DoQ e DoH/3 ficam só nos upstreams do resolvedor.
- **Rotação automática de KSK** (decisão do usuário, 2026-12-03): Double-DS é o padrão (`ksk_method = double_ds`, RFC 7583 §3.3.2): a KSK nova nasce em estado "só DS", o DS vai ao pai antes da troca e a antiga é aposentada depois. Double-Signature também gira sozinha. Com `wait_for_ds` desligado, a espera é fixa de 7 dias.
- **Log de consultas no nó** (decisão do usuário, 2026-12-03): formulário completo (nível, amostragem, ignorar monitoramento) e anonimização do IP feita no próprio nó (IPv4 /24, IPv6 /48).
- **Restaurar backup no assistente de instalação** (decisão do usuário, 2026-12-03): o assistente aceita o envio do arquivo de backup.
- **Desejáveis da revisão final do Fable** (decisão do usuário, 2026-12-03): todos os desejáveis pequenos e médios entram na onda, inclusive o E2E (B13) e o magic-dnsd no formulário de servidor (M-SRV).
- **Resumo semanal por e-mail** (decisão do usuário, 2026-12-03): implementado, opt-in, toda segunda às 08:00.
- **Notificação "Backup falhou"** (decisão do usuário, 2026-12-03): ligada para administradores, como "Backup concluído".
- **`cache_max_mb` padrão 0** (decisão do usuário, 2026-12-03): limite do cache do resolvedor por bytes começa desligado.
- **Cartão do banco de dados em Configurações › Geral** (definido na revisão da onda, 2026-12-03): não existe página "Sistema".
- **EDE em bloqueios por lista** (correção da revisão da onda, 2026-12-03): bloqueios seguem com EDE 15 (Blocked); o código 17 é opt-in do cliente (RFC 8914).
- Tudo sai numa única versão, 0.13.0.

## Hardening 0.13.1 (2026-12-03)

- **Autor dos módulos Ansible** (decisão do usuário, 2026-12-03): `MagicDNS Team (@magicdns)`, exigido pelo `ansible-test sanity`.
- **`ansible-test sanity` no CI** (decisão do usuário, 2026-12-03): roda no job da coleção em `integrations.yml`, com ansible-core fixo em 2.22 (`tests/sanity/ignore-2.22.txt` só vale para essa versão; ao subir o ansible-core, renomeie o arquivo).
- **`record` ausente em zona inexistente** (correção da rodada, 2026-12-03): `state: absent` numa zona que não existe é sucesso sem mudança, como nos demais módulos `absent`.
- Provider Terraform (apply, alteração, substituição de token, re-plan sem diferenças e destroy) e coleção Ansible (duas execuções idênticas sem mudança) validados contra o Control Plane da imagem de contêiner.

## Correção 0.13.2 (2026-12-11)

- **Repositório oficial** (decisão do usuário, 2026-12-11): `github.com/magicmidia/magic-dns` (remoto `origin`). A `main` local deve estar sempre alinhada com a `main` do GitHub.
- **Numeração mantida** (decisão do usuário, 2026-12-11): Onda N = `0.(N+1).0`, correções `0.0.X`, `1.0.0` só quando o usuário declarar o escopo concluído.
- **Primeira publicação** (decisão do usuário, 2026-12-11): a `main` do GitHub, que só tinha o commit inicial com a licença, foi sobrescrita pelo histórico local (force-push autorizado só nesta vez); tags, branches `wave/*` e `hardening/*` e uma GitHub Release por versão (notas do CHANGELOG, sem binários).
- **Licença** (decisão do usuário, 2026-12-11): MIT, "Copyright (c) 2026 MagicMidia - Soluções em TI".
- **URL de download dos nós** (decisão do usuário, 2026-12-11): `release_base_url` passa a `https://github.com/magicmidia/magic-dns/releases/download`. O caminho do módulo Go do provider Terraform não muda.


_(decisões tomadas de forma autônoma que merecem revisão do usuário)_

- Onda 12: provider Terraform em Go (`terraform-plugin-framework`) em `integrations/terraform-provider-magicdns` e coleção Ansible `magicdns.dns` em `integrations/ansible-collection`.
- Onda 12 (C29): Zabbix recebe os valores por `history.push` da API JSON-RPC (exige Zabbix 7.0+; itens do tipo trapper); hosts de nós/zonas removidos não são apagados no Zabbix. Grafana ganhou o campo opcional `prometheus_url` (Prometheus que coleta os nós e o `/metrics`; o `/metrics` do Control Plane não responde PromQL): sem ele, só a pasta e o painel são provisionados e o cartão mostra "Informe a URL do Prometheus para criar a fonte de dados".
- Onda 12 (C37/A12, ação por lista): `log_only` não interrompe a avaliação (uma lista posterior que bloqueia ainda bloqueia) e suas exceções `@@` são ignoradas; a marca vai no `flags` bit 1 do query log (não um novo `source`), e `errors_and_blocks` também registra essas consultas; `redirect` usa os endereços `custom_ip` da política (ou os padrões) mesmo se o modo dela for outro; na exportação RPZ, listas `log_only` ficam fora com aviso (em vez de `rpz-passthru.`); ação desconhecida invalida o bundle. O simulador da Web segue a mesma semântica; os query logs ganham `log_only` e o filtro "Somente registrar".

### Onda 2
- `heed` fixado em 0.22 (a 0.23 mudou a API de bancos para tipos com lifetime).
- `rkyv` com feature `unaligned` (o LMDB não garante alinhamento dos valores).
- Porta 1053 no exemplo de dev (5353 é do mDNS no Windows).

### Onda 3
- ACK de sincronização por nó feito via **heartbeat** (seriais locais a cada 10 s, atualizando `node_zone_sync`), e não por um subject NATS de ACK.
- Deltas publicados num subject global `magicdns.zone.delta` (todas as zonas vão para todos os nós nesta fase), em vez de `magicdns.cluster.{id}.zone.delta`; por cluster quando houver vínculo zona↔cluster.
- Certificados montados em DER pelo próprio PHP (`openssl_csr_sign` copia o subject do CSR e não permite CN = node ULID); CSRs precisam ser SHA-256 (ECDSA P-256 ou RSA).
- `nodes.endpoint` anulável (o `magic-dnsd` conecta de saída ao gateway e não expõe endpoint).
- Gateway → Laravel por HTTP com HMAC; HTTPS interno fica para o deploy (Onda 11).
- `reqwest` com `rustls-no-provider` + provider `ring` (evita toolchain cmake/NASM do aws-lc no Windows).
- NATS: senha do usuário `gateway` fixa apenas no `nats.conf` de dev; nós entram como `no_auth_user` somente-assinatura após mTLS.
- O nó precisa do `ca.pem` da CA interna antes do registro (`sync.ca_file`), para autenticar o gateway (sem TOFU).
- Revisão do Fable (Onda 3), resolvido de forma autônoma:
  - Gateway só atende RPCs de dados de nós cadastrados e não isolados (cache de 15 s). **Pendente:** revogação no NATS — um nó isolado ainda recebe deltas pelo NATS até o certificado (30 dias) expirar; alternativa é `verify_and_map` por nó com reload do NATS.
  - Certificados de servidor (gateway/NATS) com validade de 365 dias, em vez de rotação automática com reload; rotação operacional documentada.
  - Trava "não apagar 100% das zonas" só vale a partir de 2 zonas locais (com 1 zona, excluí-la é operação normal).
  - **Pendente:** permissões NATS por nó (hoje todo nó assina `magicdns.>`, inclusive comandos de outros nós; os comandos atuais são só `resync`, inofensivos).
  - `--register` sempre reregistra (recuperação de nó perdido); exclusão de nó na UI; escrita atômica da identidade.
  - Seletor de cluster como filtro na tela de Topologia (não na top bar global, pois só nós têm cluster hoje).
  - `PollNodeHealthJob` e fila `sync-high-priority` não foram criados: a saúde chega por heartbeat (push) e a propagação por NOTIFY → NATS, sem jobs de fila.
  - E2E automatizado com gateway + NATS no CI fica para o hardening (exige containers e certificados no runner).

### Onda 4
- `magic-dnsd --register <token>` apenas registra e sai (roda como o usuário do serviço antes do primeiro start); diretórios criados por `tmpfiles.d`.
- **Reload sem downtime adiado para a Onda 11** (sobreposição de processos com `SO_REUSEPORT`); nesta onda: shutdown limpo em SIGTERM e reinício em milissegundos (LMDB local).
- Healthcheck = `magic-dns-cli status --quiet` (sem watchdog do systemd por ora).
- Falha ao abrir o socket de administração vira aviso (o DNS continua no ar).
- API admin por TCP loopback sem autenticação, só para dev sem Unix socket; em produção usar o socket 0660.
- Removida a flag `node isolate --reason` (a API não registra motivo); motivo do isolamento entra com o Incident Center (Onda 7).
- Criação de token de API não pede reconfirmação de senha (a página de Perfil já exige `password.confirm`).
- **Adiados do blueprint §2/§3:** flags globais `--verbose`/`--node`, `health check --all-nodes`, `zone import/export/rollback` (Onda 10, com import/export BIND), busca `/` e modo remoto na TUI (hardening).
- Binding por nome de nó só nas rotas `/api/*`; rotas internas usam apenas o ULID.
- `yaml` via `serde_yaml` 0.9 (marcado como descontinuado, porém estável).

### Onda 5
- Recursão **ligada por padrão**, mas só para clientes em `[recursion] allow` (padrão: **só loopback**; redes internas entram explicitamente na configuração — atrás de SNAT/balanceador, origem privada pode ser cliente da Internet; ajuste após a revisão do Fable). Fora da ACL o nó continua só-autoritativo (REFUSED, RA=0): nunca resolver aberto. ACL completa por política chega na Onda 8.
- Cache L1 só para respostas recursivas/encaminhadas; zonas locais continuam lidas direto do LMDB. Chave = hash 64 bits de (QNAME minúsculo, QTYPE) com conferência do nome; TTL máximo 1 dia; TTL 0 não é cacheado; negativo = min(TTL do SOA, minimum), limitado a 3 h, e o SOA entregue ao cliente leva esse TTL (RFC 2308 §5).
- Serve-stale (RFC 8767): janela padrão de 1 dia, respostas stale com TTL 30 s. Prefetch quando resta < 10% do TTL.
- Proteção contra inundação: até 4096 resoluções simultâneas (`max_inflight`); acima disso, SERVFAIL imediato. Cada resolução tem prazo total de 6 s (depois disso: resposta stale ou SERVFAIL). Prefetch limitado a 256 atualizações simultâneas, uma por entrada.
- Iterativo: IPv4 primeiro, orçamento de 64 consultas por resolução, até 6 servidores por etapa, cadeia de CNAME até 8. QNAME minimization com consultas A nos rótulos intermediários (RFC 9156). Root hints embutidos só IPv4.
- **Sem validação DNSSEC no resolvedor** (assinatura está na Onda 8; validação não está no Roadmap).
- DoT/DoH com as raízes da Mozilla (`webpki-roots`); sem CA própria por forwarder.
- DNS64 vale para todas as consultas AAAA recursivas quando há prefixo (sem lista de exclusão nem por cliente).
- Zona stub: consulta os masters sem RD (mantendo a porta configurada) a partir do apex da zona e segue referências abaixo dele; se nenhum master for utilizável, SERVFAIL (nunca cai para a Internet); CNAME para fora da zona segue pela raiz.
- Formato do LMDB passou para a versão 3 (tipo de zona + destinos): no upgrade o nó apaga a base local e ressincroniza. **Atualize os nós com o Control Plane acessível** (sem ele, o nó fica sem zonas até a ressincronização).
- Zonas forward/stub: SOA padrão `localhost.`/`hostmaster@localhost`, sem NS no apex, sem registros e sem edição de SOA; stub aceita só `IP` e `IP:porta` (sem `tcp://`). Edição de destinos só pela Web (sem rota na API v1 por ora).
- Web: estatísticas de cache chegam pelo heartbeat (granularidade de 10 s); limpeza de cache é um comando NATS sem confirmação de execução (como o `resync`).
- **Validação pendente em hardware real:** desempenho do cache/recursão sob carga e resolução iterativa a partir da Internet real em produção (aqui validado só em dev, com hierarquia local de testes e consultas reais pontuais).
- Consultas com RD=0 e meta-tipos (ANY, AXFR, IXFR) nunca vão ao upstream: REFUSED fora das zonas locais (evita cache snooping e buscas inúteis).
- Mudança ou remoção de zona no nó limpa o cache sob o nome da zona (respostas do forwarder antigo não persistem até o TTL).
- Esquema dos destinos normalizado para minúsculas na Web (TLS:// → 	ls://).
- Nodes usa o helper DomainName do módulo Zones para validar o domínio do flush (helper sem estado, não é model).
- Heartbeat com cache malformado → 422 (como os demais campos); heartbeat sem cache zera as estatísticas guardadas; formulário de flush só aparece para nós com recursão ligada.
- **Adiados (hardening):** limite do cache por bytes (hoje por entradas), coalescência de misses idênticos, fallback da QNAME minimization (RFC 9156 §3), reuso de conexão DoT/DoH e resolução do host DoH sem o resolvedor do sistema, CNAME/NS que apontam para zonas locais, flush remoto e criação de zonas forward/stub pela CLI, edição de destinos pela API v1.

### Onda 6
- Contrato único em `docs/10_FILTRAGEM.md` (semântica, lista normalizada, bundle, views, NATS, simulador); Web e nó seguem a mesma precedência: allow → deny → reescrita → exceção de lista → lista.
- **Estrutura no nó:** em vez de uma radix trie, cada lista vira um vetor ordenado de hashes FNV-1a 64 bits dos domínios, consultado por sufixo do QNAME (mesma semântica "domínio + subdomínios"). 1M domínios ≈ 8 MB e ~250 ns por consulta (meta: < 250 MB e < 50 µs); o vetor é o próprio snapshot `filter_blob` no LMDB. Colisão de hash (≈ 1M/2⁶⁴) só poderia bloquear um nome a mais.
- CIDR das políticas por varredura linear em ordem de prioridade (poucas políticas); Patricia/radix se houver milhares de CIDRs.
- Entradas de blocklist sempre casam domínio + subdomínios (inclusive formato hosts); `*.d` em regra = só subdomínios, `d` em regra wildcard = domínio + subdomínios; regex sem âncora implícita (sintaxe da crate `regex`, validada na Web).
- Política sem alvos vale para todos; nenhuma política casou → só regras globais com `default_block_mode` (fixo em `zero_ip` na configuração, sem tela por ora). Agenda: fora das janelas a política é ignorada (a próxima pode casar).
- Agenda convertida para UTC com os deslocamentos da semana corrente; o bundle é recompilado a cada hora para acompanhar horário de verão (sem nova revisão se nada mudou).
- Resposta de bloqueio com TTL 10 s; Safe Search por CNAME + registros do alvo (sem recursão para o cliente: só o CNAME).
- MAC só para clientes IPv4 no mesmo segmento (tabela ARP do Linux, atualizada a cada 30 s e só quando alguma política usa MAC). **Client ID (DoH/DoT) fica para a Onda 8**, junto com DoH/DoT no nó.
- Listas: o Control Plane baixa (até 100 MB, 120 s), normaliza e guarda o texto no PostgreSQL (TOAST comprime); o gateway entrega em blocos de 50.000 linhas e o nó confere o SHA-256 antes de compilar. Download com 0 entradas válidas conta como erro e mantém o conteúdo anterior.
- Nova revisão só quando o bundle compilado muda; ids de listas ainda não baixadas são omitidos das políticas no bundle (e ignorados pelo nó, se aparecerem).
- Catálogo curado entra **desabilitado** (HaGeZi Multi Normal/Pro/TIF, OISD small/big, StevenBlack unified, 1Hosts Lite), com URLs editáveis.
- Regex rejeitada na Web também para construções sem suporte na crate `regex` (lookaround, backreference, grupos atômicos, recursão, `\K`).
- Simulador da Web devolve também `source.blocklist {id, name}` e aceita `mac` opcional.
- **Validação pendente em hardware real:** meta de 1M domínios / < 50 µs medida só em benchmark local; ARP/MAC só validável em Linux com clientes na mesma L2.
- Revisão do Fable (Onda 6), resolvido de forma autônoma:
  - **Proteção SSRF no download de listas:** só endereços públicos (privados, loopback, link-local, CGNAT, ULA e NAT64 recusados, inclusive IPv4 mapeado em IPv6), conexão fixada no IP verificado (sem DNS rebinding), redirecionamentos (até 3) reverificados e erro de rede guardado de forma genérica (detalhe só no log). Espelhos internos: `FILTERING_ALLOW_PRIVATE_HOSTS=true` explícito.
  - Limite de 100 MB conta os bytes já descompactados (gzip não estoura o disco).
  - Regex: a Web recusa também sintaxe só do PCRE (comentários, verbos, branch reset, quantificadores possessivos, escapes de letra fora do conjunto da crate `regex`), para o simulador e o nó decidirem igual.
  - Empate de prioridade resolvido por ordem de bytes do nome nos dois lados (`COLLATE "C"`).
  - Nó grava só listas novas/alteradas e apaga as obsoletas (edição de regra não regrava as listas); decodificação, hash e compilação em threads de bloqueio.
- **Adiados (hardening):** CLI `filter blocklist update` / `filter rule add` (remotos, docs/04 §2), aba de filtros na TUI, edição do `default_block_mode` pela Web, exibir na Web os avisos de regras ignoradas pelos nós, punycode no `filter test` local do nó (a Web já converte IDN).

### Onda 7
- Contrato único em `docs/11_TELEMETRIA.md`; `log_mode` por política no bundle de filtragem (`full` padrão, `truncate` /24 e /48, `none`).
- Coluna `source` em `query_logs` (docs/11) em vez de `resolution_source` (docs/03); origens `auth`, `cache`, `upstream`, `blocked`, `rewrite`; `flags` bit 0 = rótulo de alta entropia (≥ 24 caracteres, ≥ 3,8 bits), calculado no nó fora do caminho crítico.
- Nó: fila `ArrayQueue` (crate `crossbeam-queue`) de 16.384 eventos de tamanho fixo, drop-oldest; envio a cada 1 s ou 1.000 eventos por gRPC unário com zstd (não stream contínuo); gateway fora → lote descartado e contado (`magicdns_telemetry_dropped_total`).
- Gateway grava com `COPY` em texto (sem dependência de tipos binários) e avisa por `pg_notify('magicdns_query_logs')`; lotes acima de 10.000 linhas são recusados. Leitura/gravação plugáveis (`QueryLogRepository` no Laravel, `QueryLogSink` no gateway); ClickHouse/Timescale não implementados.
- Partições diárias UTC criadas como tabela e anexadas (move linhas da partição `default`); retenção `N` dias completos (padrão 7, 1–365), editável no Incident Center › Alertas (Admin).
- Live Tail da Web: `php artisan telemetry:live` (LISTEN → Reverb, ≤ 1 evento/s); a página busca as linhas novas com os próprios filtros; sem WebSocket, polling a cada 5 s. CLI/TUI: stream local do nó (`AdminService.StreamQueryLogs`), atraso ≤ 1 s.
- Overview: cache hit = cache / (cache + upstream) e % bloqueadas nos últimos 5 min; QPS do último minuto; atualização por polling de 30 s; sem a variação de 24 h do blueprint (adiado).
- Incidentes com spatie model-states (open → acknowledged → resolved); deduplicação por fingerprint; escalonamento de severidade a cada 30 min sem ACK (1 dia para blocklists); notificações na abertura, escalonamento e resolução (ACK não notifica); 3 tentativas com backoff 30 s / 120 s.
- Webhooks genéricos com HMAC (segredo ≥ 16) e guarda SSRF com IP fixado; Slack/Discord/Telegram/PagerDuty só nos hosts oficiais; segredos nunca vão ao navegador.
- `/metrics` do Control Plane com token Bearer (sem token → 404; token errado → 401), limitado a 60/min. Métricas do nó em dois contadores: `queries_total{transport}` e `responses_total{rcode}`.
- DNSTap só com `CLIENT_RESPONSE` (o pacote de consulta é reescrito no buffer); cópia por consulta apenas quando habilitado.
- TUI: abas Query Logs e Filtros ativas; Incident Center na TUI fica para o modo remoto (hardening).
- Operador: `telemetry.view` + `incidents.manage`; ações de isolar/sincronizar no incidente exigem também `nodes.manage`; canais e regras de alerta só Admin.
- **Validação pendente em hardware real:** impacto do pipeline sob carga alta (fila, COPY por segundo) e DNSTap com coletor real (fstrm_capture/dnstap-read) — validado aqui só com coletor de teste.
- Revisão do Fable (Onda 7), resolvido de forma autônoma:
  - Live Tail via Reverb leva só um sinal `{count, until}` (o lote de linhas estourava o limite de 10 kB de mensagem do Reverb acima de ~35 consultas/s e congelava a tela); a página olha 5 s para trás e descarta repetidas.
  - **DNSTap segue o `log_mode` da política** (truncado, ou sem endereço/porta em `none`), coerente com a decisão de "não registrar": exportações para SIEM também respeitam a anonimização.
  - Segredos de canais (token do Telegram, URLs de Slack/Discord) não vão mais para `laravel.log` nem `failed_jobs`.
  - Limites de alerta precisam ser > 0 (zero abria um incidente por cliente a cada minuto); cursor de query logs com deslocamento máximo de 10.000.
  - Gateway troca `logged_at` com desvio > 5 min pelo horário de recepção; nó limita cada envio a 5 s.
  - `trace_logs` de incidentes segue a retenção dos query logs (apagado após N dias).
  - `PublicUrl` recusa também 6to4, Teredo e IPv4-compatível.
  - Stream local de logs encerra quando o cliente desconecta; DNSTap zera o backoff após sessão aceita.
- **Adiados (hardening):** variação de 24 h nos KPIs, IPs da resposta nos query logs (o contrato não registra respostas), teste automatizado do `telemetry:live`. (`composer run dev` já inclui `schedule:work`.)

### Onda 8
- Contrato único em `docs/12_SEGURANCA.md`. Segredos (chaves DNSSEC privadas, TSIG, chave TLS) com uma KEK AES-256-GCM compartilhada entre Laravel e gateway (`MAGICDNS_SECRETS_KEY` = `MAGICDNS_GATEWAY_SECRETS_KEY`), AAD por finalidade e id da linha; a chave da conta ACME usa o `encrypted` do Laravel (APP_KEY), pois só o Control Plane a usa.
- DNSSEC: gateway assina o snapshot inteiro (hickory-proto `dnssec-ring`); zonas assinadas vão **só por snapshot** (delta marcado `snapshot_required`). Chave `published` fica no DNSKEY sem assinar; ZSK antiga volta a `published` com `inactive_at` e só vira `retired` 2 dias depois; na troca de KSK as duas ficam `active` até a confirmação. Re-assinatura por job de hora em hora para zonas cuja última revisão tem ≥ 3 dias. Troca de algoritmo recusada com DNSSEC ligado (desligar e religar; sem rollover de algoritmo).
- Estados de chaves e certificados como enums (sem spatie/model-states). TSIG/DNSSEC/transferência no módulo Zones; TLS/ACME no Nodes (ACME cria o TXT pelo contrato `ChallengeRecords`); sem módulo "Security".
- Transferências: `transfer_allow` até 64 CIDRs, `also_notify` até 8 destinos; TSIG ≥ 16 bytes; excluir chave TSIG em uso → 422. IXFR respondido com a zona inteira (RFC 1995 §4). XoT (AXFR sobre DoT) aceito.
- Zona slave: sonda de SOA sem TSIG (a transferência leva TSIG); expirou → a zona é retirada do nó (sem SERVFAIL) até o próximo AXFR. Sem UI para escolher a chave TSIG ao criar a slave (feito depois pelo card Transferência ou pela API).
- ACME: espera de propagação até todos os nós da zona reportarem o serial do desafio ou 180 s; polling síncrono no job (até 900 s); conta registrada com `termsOfServiceAgreed` sem tela de aceite; renovação diária a 30 dias do fim, mantendo o certificado antigo até o novo ser salvo.
- Nó: certificado TLS consultado na partida e a cada 6 h (não pelo `tls_serial` do heartbeat), troca sem reinício e cópia local em `<storage>/tls` para servir sem o Control Plane. DoH em `hyper` (HTTP/2 + 1.1) e `h3`/`h3-quinn` (HTTP/3) com `Alt-Svc`; DoQ em `quinn` com ALPN `doq`. Limites fixos: 512 conexões TLS por listener; 256 conexões QUIC × 16 streams. Sem `Cache-Control` derivado do TTL nas respostas DoH.
- Client ID: primeiro rótulo do SNI sempre é candidato (só tem efeito se uma política o listar); no DoH, só pelo caminho. Query logs passam a registrar `dot`/`doh`/`doq`; as métricas `queries_total{transport}` contam esses como `tcp`.
- RRL com janela fixa de 1 s numa tabela lock-free de 65.536 contadores (em vez da janela de 15 s do contrato inicial); ACL de consultas antes de NOTIFY e filtros.
- Equipes e RBAC: papel da equipe reaproveita `admin|operator|viewer`, mas só concede as 5 permissões com escopo (`zones.view/manage`, `records.manage`, `nodes.view/manage`); o resto (filtragem, telemetria, incidentes, segurança, usuários, configurações) é só global. Usuário pode não ter papel global ("só equipes"). Página própria `/teams` (gate `users.manage`).
- **Escopo de cluster → zonas:** não há vínculo zona↔cluster no modelo; a zona conta como do cluster quando algum nó dele a reporta em `node_zone_sync`. Como hoje todo nó recebe todas as zonas, **escopo de cluster equivale a quase todas as zonas sincronizadas por ele** — use escopo de zona para restringir. Vínculo zona↔cluster explícito fica para quando a distribuição por cluster existir.
- `team_user` com chave composta (sem ULID, como `model_has_roles`); `team_scopes.scope_id` sem FK (outro módulo): escopos de itens excluídos ficam órfãos e somem da UI.
- `can:<permissão>` sem modelo passa se o papel global ou alguma equipe concede; por recurso valem as policies (fora do escopo → 403). Criar zona e criar/excluir cluster exigem permissão global; token de registro de nó para um cluster pode ser emitido pela equipe com `nodes.manage` nele (sem cluster → global); nós sem cluster só para permissão global.
- Hardening: middleware de cabeçalhos (CSP com nonce do Vite, `style-src 'unsafe-inline'` por estilos do Vue/Inertia, `connect-src` do Reverb, `frame-ancestors 'none'`, nosniff, Referrer-Policy, Permissions-Policy mínima, HSTS só em HTTPS; sem CSP no Horizon); limitador `sensitive` 10/min por usuário (tokens de API, tokens de registro, emissão/upload/renovação TLS); API 600/min e login 5/min mantidos; cookie de sessão `secure` quando `APP_URL` é https; teste que falha se alguma rota não pública não tiver autenticação + autorização (com lista de exceções explícita). Vite em `localhost` (CSP não aceita `[::1]`).
- **Adiados (hardening):** checagem por nó em `IncidentController::nodeAction` (hoje só gate global, seguro porque `incidents.manage` é só global); seletores da página Equipes carregam todas as zonas/clusters numa prop; diálogo de token na Topologia lista clusters visíveis (não só os gerenciáveis); certificado com validade muito distante (ex.: ano 4096) é recusado como "expirado" no upload; CSP não verificado com o Vite dev server.
- **Validação pendente em hardware real:** DNSSEC validado por resolvedores públicos com DS publicado no registro; ACME contra Let's Encrypt real (testado com CA falsa); DoT/DoH/DoQ com clientes reais (testado com clientes Rust no teste ponta a ponta); RRL sob ataque real.
- Revisão do Fable (Onda 8), resolvido de forma autônoma:
  - **AXFR com TSIG em várias mensagens** assinava a 2ª em diante no formato da 1ª (transferência de zona real nunca completava); corrigido pela RFC 8945 §5.3.1 e mensagens cortadas por tamanho (~32 KiB), não por contagem. Teste com 1.500 registros.
  - **Validação recursiva sempre que CD=0** (antes só para quem mandava DO/AD): segue a RFC 4035 e o item "SERVFAIL em bogus" do Roadmap; custo de latência no primeiro lookup de cada zona. Bogus ainda não tem cache negativo (cada consulta refaz a busca) — hardening.
  - Limites contra KeyTrap (CVE-2023-50387) no validador; sem AD em resposta stale; CNAME sob DNAME conferido.
  - QUIC pede Retry (prova de endereço) quando metade dos 256 slots está ocupada; HTTP/2 do DoH com 16 streams por conexão e cabeçalhos ≤ 16 KiB.
  - Desligar DNSSEC força snapshot (o delta deixava DNSKEY/RRSIG/NSEC3 antigos no nó).
  - Job de re-assinatura isola erro por zona (uma zona quebrada não impede as outras).
  - Gateway recusa servir zona que referencia chave TSIG inexistente (falha fechada).
  - AXFR de entrada com prazo total de 10 min e sem nomes fora da zona.
- **Pendentes (hardening), apontados pelo Fable:** incidente quando uma zona assinada passa de ~7 dias sem re-assinatura; aposentadoria da ZSK antiga em 2 dias fixos mesmo com TTL de registro maior (usar o maior TTL da zona ou teto de TTL em zona assinada); teto de iterações NSEC3 em zona slave servida (> 150 → tratar como não assinada) e prova com opt-out; limite por bytes no AXFR de entrada; `[acl] deny` não vale para AXFR/IXFR (só `transfer_allow`); RRL: truncamento com pergunta malformada devolve a resposta inteira e contador com load/store perde incrementos sob concorrência; bitmap NSEC em delegação insegura sem o bit RRSIG; seleção de certificado TLS ignora validade (do cluster vencido ganha do global válido), nó não confere chave × certificado nem RSA < 2048; cada nó recebe assinaturas diferentes para o mesmo serial (cachear o snapshot assinado por zona/serial no gateway); teto por IP nas conexões QUIC.

### Onda 9
- Contrato em `docs/13_DRIVERS.md`. Módulo `Drivers` só como biblioteca (contratos, DTOs, `DriverManager`, engines), sem Eloquent; jobs, listeners, telas e API ficam no módulo `Nodes`. Tela 4 em `/drivers`.
- Nó externo reaproveita `nodes` (`driver_type`, `sync_mode`, `endpoint`, `credentials_encrypted`), nasce `pending` com `role = external` e fica online no primeiro poll de saúde (**a cada 30 s**, não 60 s, para não empatar com os limites de offline/heartbeat). Sem edição de credenciais (recriar o nó). O wizard salva o nó no passo 2 e testa no 3.
- Vínculo zona ↔ nó externo = linha em `node_zone_sync` (+ coluna `details` jsonb, p. ex. DS do PowerDNS). Vincular só em `managed`; importar em qualquer modo (vincular as importadas exige `managed`); importar exige `zones.manage` global. A trava "nunca escrever" de `import_only`/`monitor_only` fica num só lugar (`DriverManager::for(write: true)`).
- Push único por nó+zona, pula se já `synced` com serial ≥ (forçado no ressincronizar manual); 4xx ou zona incompatível falham sem retry; backoff 10/30/60/120 s. Falha final → `failed` + incidente `driver_sync` (warn, escalona em 30 min); `sync_failed` passou a valer só para nós nativos. Falha final de delete só vai ao log/atividade. Excluir nó externo não remove as zonas do servidor dele.
- Eventos/contratos novos: `ZoneDeletingEvent` (antes da cascata de `node_zone_sync`), `FilterBundlePublishedEvent`, `ZoneImport`, `FilterBundles`. `POST /nodes/{node}/test` exige `nodes:write` (usa as credenciais guardadas).
- **PowerDNS Auth:** em `managed`, RRsets que o MagicDNS não tem são apagados (inclusive SRV/CAA) — **importe antes de vincular** um servidor com dados próprios; TTL do SOA = `minimum`; DNSSEC = um CSK ECDSA P-256 + `api_rectify`, DS só SHA-256, mostrado na página do nó; desligar DNSSEC no MagicDNS não desliga no PowerDNS; flush sem domínio limpa o apex de cada zona. **Recursor:** destinos `tcp://`/`tls://`/`https://` recusados (sem rebaixar); porta 53 explícita.
- Importação: zona slave do servidor entra como nativa; NS do apex importado substitui o automático; tempos do SOA copiados, serial não; gera 2 revisões.
- Testes de contrato com imagens PowerDNS Auth 4.9.18 (mínima suportada) e Recursor 5.4.9; ACME e escopo "cluster → zonas" passam a considerar vínculos de nós externos.
- **BIND9:** `pear/net_dns2` está abandonado → `mikepultz/netdns2` 2.0.8 (mesmo pacote, renomeado) só para montar/ler mensagens; **TSIG, AXFR multi-mensagem e transporte TCP em código próprio** (a lib não valida TSIG de respostas comprimidas do BIND e codifica errado RNAME com ponto); `phpseclib` 3.0.59 (versões anteriores bloqueadas por avisos de segurança). RNDC nativo (ISCCC/HMAC-SHA256) para `reconfig`/`reload`/`flush`/`refresh`/`retransfer`; SSH só lê/grava arquivos e roda `named-checkconf`/`named-checkzone` (rollback do include se falhar).
- BIND9: um host por nó (`endpoint` = statistics-channel; DNS/RNDC/SSH no mesmo host, portas configuráveis); `source_node` como texto `IP[:porta]` + `bind_address` opcional; uma chave TSIG por nó (definida no `named.conf`; no modo secundário criada/reaproveitada em `tsig_keys` pelo contrato novo `ZoneTransferPeers` do Zones); include com uma linha `zone` por zona (o resto é preservado); zona nova recebe o arquivo completo; zona presente fora do include é atualizada por UPDATE e nunca removida; secundário: push = `rndc refresh` (retransfer se o serial do BIND passou o do MagicDNS), sem esperar a transferência; DNS sempre por TCP; QPS = delta de `opcodes.QUERY` entre coletas; SSH testado só em `managed`; AXFR recusado na importação = zona vazia com aviso; **DNSSEC desligado** (sem inline-signing).
- **AdGuard/Pi-hole:** entrada gerenciada = nome dentro da zona vinculada (fora de cortes de delegação), sem conjunto rastreado; tipos sem equivalente (MX/TXT/SRV, curingas no Pi-hole) viram um aviso agregado; TTL só no CNAME do Pi-hole; avisos em `SyncResult`, `node_zone_sync.details` e atividade (**não exibidos na UI/API ainda**).
- Filtros nos dois: prioridade por política (alvo já usado é descartado; primeira política sem alvos = catch-all); `schedule` e `block_mode` por política viram aviso; `default_block_mode` vira o modo global do servidor quando há equivalente. AdGuard: listas `MagicDNS: <nome>` (globais — aviso quando a política tem listas), regras num bloco delimitado das user rules com `$important` e `client=`, clientes persistentes com ids = CIDRs + MACs + Client IDs, Safe Search nativo só com rewrites na política, `cache_clear`. Pi-hole: listas com comentário `[MagicDNS:<id>]`, gravity só quando há lista nunca baixada, grupo `magicdns_<id>` + cliente por CIDR/MAC, curinga → regex, Client ID/Safe Search viram aviso, uma sessão por operação com logout, DNS local num único `PATCH /api/config`, flush = `restartdns`; senha de app precisa de `app_sudo` para o DNS local.
- Imagens de contrato: AdGuard Home v1.0.0, Pi-hole 2026.11.0, BIND 9.20.31 (imagem própria com sshd), PowerDNS Auth 4.9.18, Recursor 5.4.9. Chaves e senhas só nos arquivos de dev em `deploy/dev/drivers/`.
- **Validação pendente em hardware real:** BIND secundário a partir de um `magic-dnsd` real (validado com PowerDNS como primário); AdGuard 0.107.x antigo; parques grandes (milhares de zonas/regras).
- **Adiados (hardening):** exibir avisos de sync na UI/API; DS na página da zona; edição de credenciais de nó externo; zonas aninhadas sem delegação no mesmo AdGuard/Pi-hole disputam nomes; BIND recusa zona cujo NS interno não tem endereço (falha sem retry com a mensagem do `named-checkzone`); TXT com `\` no UPDATE não testado contra o BIND; query logs de engines externos.
- Revisão do Fable (Onda 9), resolvido de forma autônoma:
  - **"Importar + vincular" não vincula zona que teve avisos na importação** (o diff do modo `managed` apagaria no servidor os registros descartados, p. ex. SRV/CAA/PTR); ela volta como "importada, não vinculada" com o motivo, e a tela explica. Vincular depois é manual e consciente.
  - Escritas por nó serializadas (`WithoutOverlapping` compartilhado entre push, delete e filtros); push usa sempre a revisão publicada atual e `synced_serial` nunca diminui; delete atrasado não apaga zona revinculada.
  - Vincular zona exige permissão de escrita na zona (o vínculo do BIND secundário altera `transfer_allow`/TSIG da zona).
  - Endpoints de driver: sem redirects, sem userinfo, link-local/metadata recusados (privados continuam permitidos); erros não ecoam o corpo da resposta remota. Credenciais nunca vão para a sessão em erro de validação.
  - TSIG valida com o fudge recebido; rollback do include do BIND se o `rndc reconfig` falhar; ressincronização forçada não é engolida por um job comum; `enableDnssec` sem sucesso vira aviso; portas dos contêineres de dev só em 127.0.0.1.
- **Pendentes (hardening), apontados pelo Fable:** RNDC sem anti-replay da resposta (`_rpl`, `_nonce`, `_tim`/`_exp`) e sem teto de tamanho; um poll falho já derruba o nó (o Pi-hole reinicia o FTL a cada push de DNS local — exigir 2 falhas seguidas, `tries`/`timeout`/unicidade no poll); `IpNetwork` usado pelo Zones vive no Filtering (mover para Core); acessos `DB::table` a `zones` pelo Nodes marcados como shortcut.

### Onda 10
- Contrato em `docs/14_ZONAS_AVANCADAS.md`. **Views sobrepõem a `default`**: se a view do cliente não tem zona que cubra o QNAME, responde a `default` (o admin só duplica o que muda); a alternativa seria views isoladas como no BIND. View escolhida por menor `priority` (depois nome); a view `default` é reconhecida pelo nome `default`, não tem CIDRs e não pode ser renomeada/excluída; demais views 1–256 CIDRs, prioridade 0–65535. View de uma zona fixa após a criação. Views não são escopadas por equipe.
- Propagação de views: trigger no banco (`pg_notify('magicdns_views_changed', '{}')`, entregue no commit) → gateway → NATS `magicdns.views.updated` → nó roda `CheckState`, que traz `gw_v1_views`. O nó mapeia `view_id` → índice `u16` persistido no LMDB (índice nunca reutilizado); AXFR e NOTIFY também seguem a view (com a mesma sobreposição).
- API: `{zone}` por FQDN resolve só na view `default` (outras views pelo ULID). Drivers externos só vinculam zonas da view `default` (erro claro ao tentar outra).
- ALIAS: flattening no nó pelo próprio resolvedor (vale para qualquer cliente, não só os com recursão; sem resolvedor no nó → SERVFAIL); tipo privado 65401 no LMDB, nunca respondido, transferido ou listado; proibido em zona com DNSSEC (inclusive habilitar DNSSEC com ALIAS desabilitado) e recusado também pelo gateway. Exportado como ALIAS (o BIND não carrega esse tipo).
- Tipos novos com `content` em apresentação; prioridade só em coluna própria para MX/SRV; hex em maiúsculas (DS/TLSA/SSHFP), CAA com tag minúscula e `iodef` `mailto:`/http(s), SVCB/HTTPS sem aspas e chaves validadas. DNSKEY digitado à mão não marca a zona como assinada no nó (só os do assinador, em forma RFC 3597).
- PTR automático na zona `*.arpa` nativa mais específica da mesma view, com o TTL do A/AAAA; vínculo em `records.ptr_for_record_id`; adota PTR existente não vinculado; excluir a zona do A remove os PTRs vinculados (ou os desvincula com aviso sem permissão na zona reversa — hardening 0.12.1).
- Diff: `revisions/{serial}/diff?against=X` mostra de X para `serial` (padrão: contra a mais recente). Rollback restaura SOA, destinos e transferência, não DNSSEC/TSIG; 422 se algum registro antigo não passa mais na validação.
- Import/rollback compartilham o `RecordReplacer`: registros desabilitados ficam intactos, iguais mantêm a linha; sem NS no apex do arquivo mantém os atuais (aviso); inválidos viram aviso. Import com `dry_run` **verdadeiro por padrão**, até 5 MB; ignora DNSKEY/RRSIG/NSEC/NSEC3/NSEC3PARAM/CDS/CDNSKEY e classes ≠ IN; zona nova gera 2 revisões. Export com donos relativos (`@`), só registros habilitados. `symfony/yaml` promovido a dependência de produção (YAML).
- UX: palette como diálogo no topo (Ctrl/⌘+K abre/fecha), resultados de zonas/nós primeiro, ações por URL (`/zones?create=1`, `/zones/{id}?record=new`), "limpar cache" com confirmação limpa o cache inteiro; atalhos `g` esperam 1 s pela segunda tecla e não disparam em campos de texto nem com diálogo aberto. Busca da palette por endpoint da sessão web (`/palette/search`, 120/min) via contratos `ZoneSearch`/`NodeSearch`.
- OpenAPI com Scramble (Stoplight Elements via unpkg, CSP relaxada só em `/docs/api`); extrator próprio documenta corpos `laravel-data`. **Filtro/ordenação desconhecidos agora → 400** (antes eram ignorados).
- Auditoria: `/audit` e `GET /api/v1/audit` (`audit:read` = `users.manage`), 25/página na Web e 50 na API, objeto mostrado como tipo + fim do ULID. Mobile: menu em gaveta abaixo de 1024 px (`lg`; a identidade cita 900 px), tabelas rolam dentro do card.
- **Adiados (hardening):** síntese de curingas (`*`) no nó (RFC 4592); entradas "updated" vazias de nós no activity log; formulário de filtros de Query Logs recolhível no celular; filtro por view e fluxo de PTR verificados só por testes (não no navegador).
- Revisão do Fable (Onda 10), resolvido de forma autônoma:
  - **Nó nunca inventa índice de view**: índices só nascem de uma lista completa (com `default`); snapshot de view ainda desconhecida espera o próximo ciclo; resposta sem views = Control Plane anterior à Onda 10 (tudo na `default`); gateway falha o `CheckState` em erro de leitura das views (só tabela inexistente vira lista vazia). Estado das views (mapa, contador, tabela de CIDRs) persistido no LMDB — reinício sem Control Plane mantém o split-horizon.
  - Zonas forward/stub de views não-default resolvem fora do cache compartilhado (nada vaza entre views).
  - ALIAS: alvo em zona local respondido direto do LMDB (na view do cliente, depois `default`; sem laço); alvos remotos com semáforo próprio de 64 (não esgota a recursão) e fallback para a resposta expirada; laços recusados no Control Plane.
  - Parser BIND não trunca em silêncio (falha clara, tokens ≤ 4.096 caracteres, caracteres fora da gramática recusados); importação recusa arquivo de outra zona e arquivo 100% inválido; até 50.000 registros por importação.
  - PTR automático só onde o usuário pode gerenciar a zona reversa (senão aviso); PTR existente com outro alvo não é adotado; **desabilitar o A/AAAA desabilita o PTR vinculado** (reabilitar o religa; `ptr: false` remove). `DELETE` de registro pode responder 200 com avisos.
  - Escrita de views exige `zones.manage` **global**; rollback e importação exigem também `records.manage`/`records:write`.
  - Conteúdo normalizado para o nó: base64 canônico com padding (DNSKEY, `ech`), SvcParams ordenados, `keyNNNNN` só 7–65534, valores sem branco/aspas/`;`/parênteses. Fixture compartilhada `docs/fixtures/record_types.json` testada nos dois lados.
- **Pendentes (hardening), apontados pelo Fable:** NODATA do ALIAS sem SOA na autoridade e sem o TTL do próprio ALIAS; consulta A/AAAA autoritativa faz 1–2 leituras LMDB a mais por causa do ALIAS; admin `list_records`/`diag` só olham a view `default` e `list_zones` não mostra a view; import/rollback perdem vínculo PTR e comentário de registros alterados; barra invertida em valores de SvcParam e presença das chaves listadas em `mandatory` não verificadas; cache negativo curto para falha de ALIAS.

### Onda 11
- **Data path UDP**: um socket `SO_REUSEPORT` + runtime tokio de thread única por worker (`[server] workers`, 0 = um por CPU), pinning opcional (`cpu_pinning`), `recvmmsg`/`sendmmsg` via `nix` (API segura) sobre slab fixo de 64 buffers por worker (`udp_batch`, padrão 32); fora do Linux, laço portátil. Misses resolvem no runtime multi-thread compartilhado (na saturação, misses no runtime do worker chegavam a p99 de 121 ms). `quinn-udp` descartado: liga GRO sempre (buffers gigantes para DNS).
- **`io_uring`** só com a feature de build `io-uring` (`tokio-uring`); fallback automático para epoll quando o kernel/seccomp recusa (o seccomp padrão de containers recusa — exige perfil liberando `io_uring_setup/enter/register`). No benchmark local ficou **mais lento que epoll** (p50 +25–35 µs): padrão `io_uring = false`. Não compila em musl → binários estáticos saem sem io_uring.
- **Alocador `mimalloc`** global no `magic-dnsd`: o glibc reteve 633–679 MB anônimos no cache recursivo (arenas por thread; `MALLOC_ARENA_MAX=1` → 252 MB) e o malloc da musl é lento sob carga. `map_size_mb` padrão 4096 (virtual; 1M registros ≈ 240 MB).
- **Reinício sem downtime**: todos os listeners com `SO_REUSEPORT` + dreno de 2 s no SIGTERM; units `magic-dnsd@blue/green` + `magic-dnsd-reload` (sobe a outra, espera responder no admin, para a antiga). Limites: pacotes já na fila do socket antigo, conexões TCP/DoT/DoH cortadas após 2 s, cache/telemetria em memória não migram. Teste local: 2 trocas, 3.654 consultas, 0 perdas.
- **Deploy**: musl estático x86_64/aarch64 via `cargo-zigbuild`; imagens distroless (`magic-dnsd` 22 MB nonroot com file capability `cap_net_bind_service`, gateway 12 MB) e Control Plane em `dunglas/frankenphp:1-php8.4-bookworm` + Octane, uma imagem com papel por comando (`web|horizon|reverb|scheduler|telemetry-live|migrate`), migrações num init do `web` (`migrate --isolated`). Gateway trata SIGTERM; `TRUSTED_PROXIES` (Helm padrão `*`) para URLs `https://` atrás de ingress.
- **Helm**: nós em DaemonSet (hostPath) por padrão ou StatefulSet (PVC); NATS em StatefulSet próprio (1 réplica, certificado emitido por `issue-cert` no init); CA dos nós por valor ou Job pós-instalação; Secret gerado e preservado em upgrades; gateway/scheduler/telemetry-live com 1 réplica `Recreate`; um Service LoadBalancer UDP+TCP com `externalTrafficPolicy: Local` (anotações MetalLB pelo operador); Postgres/Redis externos por padrão, subcharts Bitnami opcionais; versão do chart = versão do projeto.
- **Benchmarks** (`deploy/benchmarks`, RESULTS.md): tudo em podman com cota CFS de 4 CPUs/4 GiB num Ryzen 9 7900X (não é o hardware-alvo). Autoritativo 1M registros: magic-dnsd 225–338k QPS (w4/w8) e p99 0,21 ms a 50k, contra BIND 190k e PowerDNS 150k; filtro (1M + 500 regex) sem overhead mensurável (< 10 µs); write storm 1.009 atualizações/min a 50k QPS com 0 perdas (via escritor LMDB local, não NATS); soak de 35 min com 42M consultas, 0 perdas/panics, RSS estável após o aquecimento.
- **Validação pendente em hardware real**: 72 h de soak; 4 vCPUs dedicadas + 10GbE; write storm pelo caminho Control Plane → gateway → NATS; binários aarch64; units systemd reais; `helm install` em cluster, MetalLB BGP/anycast e failover; io_uring com perfil seccomp próprio.
- **Meta "< 50 MB em repouso"**: cumprida recém-iniciado (8–12 MB anônimos, 100k zonas); com cache recursivo cheio o uso cresce com o cache (`cache_entries`).
- **Adiados (hardening):** Reverb configurável em runtime no navegador (hoje `VITE_REVERB_*` no build); NetworkPolicy/malha mTLS para gateway → Laravel; io_uring em musl (patch do `tokio-uring`); ~1,2 KB por entrada de cache a investigar com heaptrack.
- Revisão do Fable (Onda 11), resolvido de forma autônoma:
  - Worker UDP que termina ou entra em panic **encerra o processo** (código 70) para o supervisor reiniciar — antes o nó ficaria surdo em UDP com TCP/admin no ar, ainda anunciando anycast. Erros persistentes de socket fazem backoff de 10 ms com aviso (sem laço a 100% de CPU); lote do io_uring limitado a 64.
  - Helm: `controlPlane.trustedProxies` agora vazio por padrão (`*` permitia forjar `X-Forwarded-For` e burlar o limite de login se algo além do ingress alcançasse o Service); `existingSecret` obrigatório em GitOps/`helm template` documentado; Job da CA também em `post-upgrade`.
  - `magic-dnsd-reload` com `trap` (interrupção para a instância nova) e recusa rodar com blue e green ativas.
  - `cargo-fuzz` contínuo (prometido no ROADMAP para a Onda 11) passa para a rodada de hardening.
- **Pendentes (hardening), apontados pelo Fable:** `seccompProfile: RuntimeDefault` e `automountServiceAccountToken: false` nos pods; monitor do NATS (8222) sem autenticação; Ingress publicando `/internal/v1` e `/metrics`; RBAC do Job da CA com `resourceNames`; tags de imagem fixadas por digest (`cargo-zigbuild:latest`, `alpine/kubectl` etc.); rotação de Secret não reinicia pods (checksum); `allowPrivilegeEscalation: false` com o sysctl de portas sem privilégio quando sem `hostNetwork`; `openIncidents` ausente em 404 Inertia sob Octane; misses do caminho io_uring no runtime local do worker.

### Hardening 0.12.1
- **Data plane:** zonas com NSEC3 acima de 150 iterações (na prática secundárias) **continuam assinadas e só omitem as provas NSEC3 negativas** (decisão do usuário; aviso no log); provas de opt-out pelo encloser mais próximo; NSEC em corte inseguro inclui o bit RRSIG. Cache negativo curto: bogus 30 s (só CD=0, fora de views privadas) e falha de alvo de ALIAS 5 s (serve expirada se houver). NODATA do ALIAS com SOA da zona dona; TTL = mínimo entre alvo e ALIAS. Bit `KIND_ALIAS_FREE` (0x80 no byte `kind`, sem trocar `FORMAT_VERSION`) evita leituras extras em zonas sem ALIAS — zonas da 0.12.0 ganham o bit na próxima revisão; num downgrade uma secundária marcada seria lida como nativa (continua servida).
- AXFR de entrada: 512 MiB por transferência e prazo por leitura; `[acl] deny` vale para AXFR/IXFR (o `allow` de consultas não bloqueia transferências). RRL com compare-exchange e truncamento só com cabeçalho quando a pergunta é ilegível. Nó recusa RSA < 2048 e par chave×certificado inconsistente; gateway prefere certificado válido e guarda o snapshot assinado por (zona, serial, chaves) — 256 entradas, 2 dias — para todos os nós receberem bytes idênticos.
- Proto: campos aditivos `ZoneSummary.view` e `ListRecordsRequest.view` no `admin.proto` (CLI/TUI/daemon). `fuzz/` com cargo-fuzz (4 alvos, ~331 s cada, 0 crashes; 2 crashes do smoke corrigidos com regressão).
- **Control Plane:** ações de nó no incidente autorizadas pelo nó (escopo de equipe); RNDC com anti-replay (`_rpl`, `_ser`, `_nonce`, `_tim` ±300 s, `_exp`) e teto de 1 MiB; `#[SensitiveParameter]` nos segredos; contagem de zonas por view respeita o escopo; activity log sem "updated" vazio de estados (Node/Incident; entradas antigas não limpas); certificado de validade distante; PTR removido/desvinculado com a zona; import/rollback preservam comentário e vínculo PTR; SvcParam sem `\` e `mandatory` presente; DS de driver externo na página da zona (contrato `ExternalZoneDs`); seletor de zonas de Equipes limitado a 200 por filtro; filtros recolhíveis de Query Logs no celular; Reverb do navegador configurado em runtime (meta `reverb-config`, sem secret).
- **Deploy:** seccomp `RuntimeDefault`, sem token de SA (exceto Job da CA, por volume projetado), root somente leitura no Control Plane, PDBs; **NetworkPolicies desligadas por padrão na série 0.12.x** (decisão do usuário: um `helm upgrade` não pode cortar fluxos existentes), seletor do ingress-nginx quando ligadas; Ingress bloqueia `/internal` e `/metrics` (`ingress.controller: nginx` padrão; traefik suportado); monitor do NATS só no loopback; RBAC do Job da CA com `resourceNames`; checksum/Reloader de segredos (o Secret de tokens dos nós fica fora, para não reiniciar todos os nós a cada cadastro); `nodes.unprivilegedPorts` (sysctl, sem file capability, imagem `-unprivileged`); todas as imagens fixadas por versão + digest; **nenhum limite de CPU por padrão**; `setcap -r` no `frankenphp` (com `drop ALL` o exec falhava — bug real).
- **Validação pendente em cluster real:** CNI aplicando as NetworkPolicies, bloqueios do ingress-nginx/Traefik, admissão PSA `restricted`, sysctl no kubelet, hooks do Helm. **Pendente em BIND real com relógio divergente:** o RNDC falha se o relógio do BIND estiver > 300 s fora.
- Revisão do Fable (hardening): falha de TLS na partida nunca derruba o DNS comum (só desliga DoT/DoH/DoQ); par em cache recusado → espera o Control Plane; RSA < 2048 recusado já no upload; bit `KIND_ALIAS_FREE` só em zonas nativas/secundárias (segurança de downgrade); meta do Reverb só com host público (`REVERB_PUBLIC`); métricas dos nós liberadas na NetworkPolicy sempre que `nodes.metrics.enabled`. Itens das seções anteriores marcados como pendentes e resolvidos nesta rodada estão listados acima (Hardening 0.12.1).

### Onda 12
- **Terraform e Ansible:** provider Go e coleção Ansible não compilados nem testados localmente (`go build`/`vet`/`test` e `ansible-test sanity` não rodaram), então a primeira execução real é o CI `integrations.yml`; `magicdns_api_token` sem importação; `api_token` falha se o nome já existe com outras habilidades ou zonas; `absent` revoga todos os tokens com o nome; `filter_policy` não normaliza CIDR; provider ainda sem zona master, TSIG e catálogo (follow-up de E).
- **DNS/nó:** `forward_update` abre uma conexão por UPDATE; `io_backend` não vem da configuração; teste `transport_tests::reuseport_workers_answer_a_burst` instável (1 de 7); recursão com forwarders vira `forward_only`; DDR usa o nome do nó como alvo; RRL com dívida de token na janela; conexões TCP extras são fechadas; upstream nunca tentada não é reportada (sem probe); id do nó no boot vem da identidade guardada; `ns_ttl` padrão 300; alvo ausente na zona gera só aviso; blocklists AXFR aceitam hosts privados; cache por bytes é aproximado (não mede o alocador); cache vindo do Control Plane só vale após reiniciar o nó.
- **TLS e resolução:** certificados sem escopo por nó (só cluster e global); XoT escolhido por SNI no listener DoT compartilhado e só com `[tls] source = control-plane`; expiração por transporte não reportada; XoT sem TLS configurável por transferência; RFC 5011 com atalhos (revogação autoassinada não checada, intervalo fixo de 1 h, estado salvo substitui os built-in); aggressive NSEC só na recursão.
- **DNSSEC:** sem `wait_for_ds` em zona com EPP, os 7 dias contam do envio EPP bem-sucedido (falha de envio não troca até envio manual; falhas de EPP vão só ao log de atividade); sem EPP, a retirada do DS antigo é instrução que o MagicDNS não verifica; CDS/CDNSKEY não cobrem chaves "só DS" e o TTL do DS segue assumido em até 1 dia; "Roll KSK" manual fica oculto durante um Double-DS; automação de KSK só com `auto_rotate`; detector de KSK expirando só para ZSK; `dnssec_resign_late` usa limiar = max(validade − antecedência, 3 dias) + 1 dia; `ParentDsLookup` usa o resolvedor do host e não foi testado contra resolvedor real; padrões de transferência só para zonas nativas e republicação síncrona ao mudá-los; `dynamic_update_enabled` padrão true; `catalog_enabled` false; catálogo recompilado a cada publicação; `ZoneChangeRequest` lê a tabela de usuários (atalho).
- **Filtragem:** a ordem RPZ global substitui a ordem por política e não há reordenação na API v1; DNS interno sem seletor de escopo; sem escopo no log de consultas.
- **Telemetria e logs:** "ignorar monitoramento" casa só o QNAME do teste do próprio nó (checadores externos como keepalived não são reconhecidos); anonimização também no dnstap, com `log_mode = none` prevalecendo; resumo semanal lê o agregado horário, envia de forma síncrona no comando e tem incidentes e tráfego globais para quem tem `telemetry.view`; `node_down` e `replication_failed` saem dos incidentes sem regra de alerta ativa, logo sem notificação; `backup_failed` fica fora de `NotificationSettings::EVENTS` e dos eventos de webhook, sem teste próprio; chamadas da API entram em `system_logs` com origem `web`; restauração de backup é síncrona na requisição (depende de limites do PHP) e exige o mesmo driver de banco e a mesma `APP_KEY`; `LogSettings.vue` sem checagem no navegador; caminho forçado do AXFR semanal e `max_concurrent` sem teste dedicado.
- **Contas e acesso:** SAML ACS stateless (assinatura, emissor, destinatário, janela e replay de 24 h); `/setup` responde 404 depois que existe conta; acesso de emergência é uma flag do usuário; passkeys exigem resident key e verificação de usuário, e o reset de 2FA apaga as passkeys; linhas de auditoria sem IP; exportação de consultas limitada a 100 mil linhas; pedido de aprovação vai a quem tem `zones.manage` global; token de registro do nó no assistente vale 15 min; "Verificar atualizações" guarda só a última versão; GeoIP sem base de país.
- **Integrações:** Zabbix nunca remove hosts de nós e zonas apagados; webhook migrado fica sem assinatura até o segredo ser definido; Grafana sem `prometheus_url` só provisiona pasta e painel.
- **Painel:** "Mais consultados" e o Top 10 ao vivo do Overview se sobrepõem; KPI row e chips de categoria de Integrações omitidos; ativar e desativar não viram manutenção; formulários das seções de nó começam dos padrões do magic-dnsd (salvar grava a seção inteira no escopo global); assistente de instalação, LogSettings e Overview não verificados no navegador (login de dev bloqueado).
- **CLI/TUI:** trocar o cluster de um nó não existe na API nem na Web (só o vínculo da zona, coberto pelo E2E); semântica das abas da TUI em `docs/04` não atualizada.
- **Deploy e banco:** cenário 2 iterativo com `RESULTS.md` ainda com números da raiz de um nível (refazer a rodada completa; p99 a 50 mil QPS de 1,95 ms, meta de < 1 ms não atingida ao iterar); "≤ 3% de perda de QPS" para respostas não rodado; E2E com `--wait` em serviços one-shot sem teste no CI, imagem do Control Plane com `APP_ENV=local` e compose testado só com podman-compose 1.6; serviço TimescaleDB do CI reaproveitado sem healthcheck; testes de contrato de containers (Unbound, GenericRfc, Timescale) não rodados localmente (`MAGICDNS_CONTRACT_TESTS=1`, `TIMESCALE_URL`); Helm exige `secrets.natsIssuerSeed` e `nats.authCallout.issuer` com `nats.enabled`; PIN do HSM como variável global; seed do emissor NATS de dev versionada (só dev); URL de release com placeholder; variável `MAGICDNS_GATEWAY_ADDRESS`; suíte com banco de teste compartilhado gera falhas intermitentes em paralelo; MySQL com ressalvas (`TRUNCATE`, privilégio `TRIGGER`, `--drop-views`, MySQL 8.0.13); linhas de auditoria anteriores à onda ficam fora da cadeia.
