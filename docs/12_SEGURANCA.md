# Segurança, DNSSEC e transportes (Onda 8) — contrato Control Plane ↔ gateway ↔ nós

Decisões aprovadas (docs/06, Onda 8): TLS/QUIC com `rustls` + `quinn` (DoT, DoH HTTP/2 e HTTP/3, DoQ);
**assinatura DNSSEC central no gateway**, chaves no PostgreSQL criptografadas, nós recebem RRsets assinados;
**ACME centralizado** no Control Plane (DNS-01 na própria zona), certificados distribuídos pelo gateway;
uma organização, várias equipes com papéis por cluster/zona.

## 1. Chave de segredos (KEK)

- `MAGICDNS_SECRETS_KEY` (Laravel `.env`) = `MAGICDNS_GATEWAY_SECRETS_KEY` (gateway): 32 bytes em base64.
- Formato do campo criptografado: `v1:` + base64(`nonce(12) || ciphertext || tag(16)`), **AES-256-GCM**,
  AAD = finalidade + id da linha (`dnssec:<key_id>`, `tsig:<key_id>`, `tls:<cert_id>`), para um valor não
  poder ser trocado de linha. O Laravel cifra; o gateway decifra; nada em claro no banco.

## 2. DNSSEC autoritativo

### 2.1 Dados (Laravel)
- `zones`: `dnssec_enabled`, `dnssec_algorithm` (`13` ECDSAP256SHA256 padrão | `15` ED25519),
  `dnssec_denial` (`nsec3` padrão | `nsec`). NSEC3 fixo pela RFC 9276: SHA-1, **0 iterações, sem salt, sem opt-out**.
- `dnssec_keys`: `zone_id`, `role` (`ksk` flags 257 | `zsk` flags 256), `algorithm`, `key_tag`, `public_key`
  (base64 cru: P-256 = 64 bytes x‖y; Ed25519 = 32 bytes), `private_key` (KEK; claro = PKCS#8 DER para P-256,
  **seed de 32 bytes** para Ed25519), `state` (`published` | `active` | `retired`), datas de cada estado.
- DS exibido na UI: SHA-256 (digest type 2) sobre `owner wire || DNSKEY RDATA` da KSK ativa.
- Habilitar: gera KSK + ZSK ativas e publica nova revisão. Desabilitar: remove as chaves (estado `retired`) e publica.
- **Rotação de ZSK automática** a cada 90 dias: nova ZSK `published` → após 2 dias `active` (antiga `retired`) →
  após mais 2 dias a antiga sai do DNSKEY. **KSK manual**: nova KSK `active` junto da antiga (dupla assinatura do
  DNSKEY) → a UI mostra o novo DS → o usuário confirma a troca no registrador → a antiga vira `retired`.
- **Re-assinatura**: job republica cada zona assinada a cada **3 dias** (nova revisão sem mudar registros) —
  assinaturas valem 14 dias, então um nó isolado mantém respostas válidas por ≥ 11 dias.

### 2.2 Gateway (assina ao montar o snapshot)
- View `gw_v1_dnssec_keys(zone_id, key_id, role, algorithm, key_tag, public_key, private_key, state)`:
  só zonas com DNSSEC ligado e chaves `published`/`active`.
- RRset DNSKEY no apex com todas as chaves `published`+`active` (TTL fixo de 3600 s).
- RRSIG: DNSKEY assinado pela(s) KSK `active`; todo RRset autoritativo pela(s) ZSK `active`. Não assina NS de
  delegação nem glue/nomes abaixo de um corte; assina DS no corte. Inception = agora − 1 h, expiration = agora + 14 d,
  labels/original TTL conforme RFC 4034.
- Negação: cadeia NSEC (nomes autoritativos + pontos de delegação, ordem canônica) ou NSEC3 (+ não-terminais
  vazios, NSEC3PARAM no apex), bitmaps com RRSIG/NSEC(3); TTL = min(TTL do SOA, MINIMUM) (RFC 9077). Tudo assinado.
- Registros DNSSEC vão no snapshot como `Record { type, rdata (wire), ttl }` (campo `rdata` binário; `content` vazio).
- **Zonas assinadas sincronizam só por snapshot**: `CheckState` responde `SNAPSHOT` (nunca `DELTAS`) e o publisher
  envia `ZoneDelta { zone_id, snapshot_required: true }` no NATS (o nó reconcilia).

### 2.3 Nó (servindo)
- Consulta com **DO=1** numa zona com DNSKEY: inclui as RRSIG dos RRsets da resposta e da autoridade; NXDOMAIN/NODATA
  levam a prova NSEC ou NSEC3 (encloser mais próximo, próximo-mais-próximo e curinga) com as RRSIG. DO=0: nada muda.
- O nó guarda, por zona, o índice ordenado da cadeia (nomes NSEC ou hashes NSEC3) para achar o registro que cobre o
  nome sem varrer a zona. Sem AD em respostas autoritativas.

## 3. Validação DNSSEC no resolvedor

- `[recursion] dnssec_validation = true` (padrão). Âncoras: KSK-2017 (20326) e KSK-2024 (38696), embutidas.
- Toda consulta recursiva com **CD=0** é validada (RFC 4035 §4.9), mande o cliente DO ou não: busca DNSKEY/DS pela cadeia
  e valida RRSIG. DO só decide se as RRSIG voltam; resposta **secure** com DO ou AD na pergunta → AD=1 (nunca em
  resposta stale). Trabalho limitado contra KeyTrap: até 4 RRSIG por RRset, 2 chaves por key tag, 8 RRsets de negação
  e 16 RRsets de resposta por mensagem (acima disso, bogus). CNAME sem assinatura sob DNAME só vale se for a substituição
  exata do DNAME (RFC 6672 §2.2).
- **Bogus → SERVFAIL** (com EDE 6 "DNSSEC Bogus" quando houver EDNS); insecure (delegação sem DS provada) → resposta normal
  sem AD; **CD=1** → não valida, devolve como veio. Zonas forward/stub: valida se a cadeia existir, senão insecure.
- Algoritmos: 8, 10, 13, 14, 15 (RSA/ECDSA/Ed25519); SHA-1 só para NSEC3. Cache guarda o estado de validação.
- 0.13: âncoras da raiz acompanhadas por RFC 5011 (hold-down de 30 dias, revogação imediata; estado no LMDB `meta`) e
  `aggressive_nsec` (RFC 8198) — ver docs/09 §Recursão iterativa.

## 4. TSIG e transferências (AXFR/IXFR + NOTIFY)

- `tsig_keys` (Laravel): `name` (FQDN), `algorithm` (`hmac-sha256` padrão | `hmac-sha512`), `secret` (KEK).
  View `gw_v1_tsig_keys(key_id, name, algorithm, secret)`.
- Zona **primária** (nativa): `transfer_allow` (CIDRs), `transfer_tsig_key_id` (opcional), `also_notify` (`IP[:porta]`).
  O nó responde AXFR (só TCP) a clientes na lista **e**, se houver chave, com TSIG válida; IXFR é respondido com a zona
  inteira (RFC 1995 §4 permite), em mensagens de até ~32 KiB; com TSIG, a 1ª mensagem assina as variáveis completas e
  as seguintes só os timers, encadeadas pelo MAC anterior (RFC 8945 §5.3.1). A cada novo serial aplicado, o nó envia NOTIFY (assinado se houver chave) a `also_notify`.
- Zona **secundária** (`type = slave`): `masters` (`IP[:porta]`) + `tsig_key_id`. **Cada nó** puxa a zona do primário:
  timer de refresh/retry/expire do SOA, NOTIFY do primário dispara refresh imediato (aceito só dos masters, com TSIG se
  configurada), AXFR via TCP (a sonda de SOA vai sem TSIG; a transferência, com). Dados ficam só no LMDB (não no PostgreSQL);
  o heartbeat leva o serial da configuração do Control Plane (o do master fica no LMDB). AXFR de entrada com prazo total
  de 10 min; nomes fora da zona são descartados. Expirou (expire sem contato com os masters) → a zona é retirada do nó até o próximo AXFR.
- Snapshot/delta levam `transfer { allow[], also_notify[] }` e `tsig { name, algorithm, secret }` (segredo em claro só
  no canal mTLS; o nó guarda no LMDB). Zona `master` do docs/03 = nativa com transferência (sem tipo próprio).

## 5. Transportes criptografados e certificados

- Nó (`magic-dnsd.toml`): `[tls] dot = ["[::]:853"]`, `doh = ["[::]:443"]` (HTTP/2 em TCP e HTTP/3 em UDP na mesma
  porta), `doq = ["[::]:853"]` (UDP), `doh_path = "/dns-query"`; certificado `cert_file`/`key_file` locais **ou**
  `source = "control-plane"`.
- `NodeService.GetTlsCertificate() → { cert_pem, key_pem, not_after_unix }` (mTLS; nó pelo CN): certificado do cluster
  do nó ou o global. O nó consulta na partida e a cada 6 h (a cada 1 min enquanto não tem nenhum), troca o certificado
  sem reiniciar quando ele mudou e guarda uma cópia em `<storage>/tls/dns-{cert,key}.pem` (chave 0600) para servir
  após reinício sem o Control Plane (ADR-002).
- ALPN: DoT `dot`; DoH `h2`/`http/1.1` (TCP, com `Alt-Svc: h3`) e `h3` (UDP); DoQ `doq` (RFC 9250: um query por
  stream, ID 0). QUIC só TLS 1.3. Limites: `[hardening] max_tcp_connections` (padrão 512) conexões TCP/TLS no
  total; 256 conexões QUIC × 16 streams por endpoint.
- Laravel `tls_certificates`: `name`, `domains[]`, `source` (`acme` | `custom`), `cluster_id` (nulo = todos),
  `cert_pem` (cadeia), `private_key` (KEK), `not_after`, `status`, `last_error`. View
  `gw_v1_tls_certificates(cert_id, cluster_id, cert_pem, private_key, not_after)`.
- **ACME** (RFC 8555) com Let's Encrypt (diretório configurável; staging em dev): conta ES256, pedido, desafio **DNS-01**
  criando `_acme-challenge.<domínio>` TXT na zona nativa que contém o domínio (publicada e propagada aos nós, que precisam
  ser os autoritativos públicos), finalização com CSR, download da cadeia. Renovação automática a 30 dias do fim.
  Sem zona nativa para o domínio → erro claro (usar certificado `custom`).
- **Client ID** (docs/10): DoH `/dns-query/<client-id>` e DoT/DoQ pelo primeiro rótulo do SNI
  (`<client-id>.dns.exemplo`). Políticas ganham `client_ids` (`[a-z0-9-]{1,63}`) no bundle; casam como CIDR/MAC
  (sem diferenciar maiúsculas). O primeiro rótulo do SNI é sempre candidato: só tem efeito se alguma política o listar.
  Query logs registram o protocolo (`udp`/`tcp`/`dot`/`doh`/`doq`); o DNSTap usa o `SocketProtocol` correspondente.

## 6. ACL de consultas e RRL (nó)

- `[acl] allow = [...]`, `deny = [...]` (CIDR): `deny` vence; fora de `allow` (se não vazia) → REFUSED (UDP/TCP/DoT/DoH/DoQ).
  Atual `[recursion] allow` continua decidindo só a recursão. 0.13: as duas listas vêm do runtime do nó (mudam sem
  reinício) e usam a árvore CIDR (Patricia) do crate de filtro.
- `[rrl] responses_per_second = 0` (desligado padrão), `slip = 2`, `ipv4_prefix = 24`, `ipv6_prefix = 56`,
  `exempt = [...]`: limita respostas idênticas por (prefixo do cliente, nome, tipo/rcode) só em UDP; acima do limite
  descarta e, a cada `slip`, responde truncado (TC=1) para o cliente legítimo repetir via TCP. Balde de fichas por chave
  em tabela lock-free de 65.536 posições (colisões só limitam um pouco antes, nunca deixam passar). Contadores
  `magicdns_rrl_dropped_total` / `magicdns_rrl_slipped_total` em `/metrics`.
- 0.13: as chaves vêm do runtime do nó (mudam sem reinício). `errors_per_second` (0 = mesma taxa) é o balde próprio de
  NXDOMAIN/SERVFAIL/REFUSED; `window_secs` é a dívida máxima (uma rajada precisa parar por até essa janela antes de voltar
  a ser respondida); `log_only` só conta (`rrl_limited`) sem descartar.

### 6.1 EDNS e endurecimento (0.13, runtime do nó)

- `[edns] udp_payload_size` (512–4096): tamanho anunciado e teto das respostas UDP (acima → TC).
- `nsid`: opção NSID (RFC 5001) quando pedida; `{name}` vira o nome do nó.
- `cookies`: DNS Cookies (RFC 7873/9018, cookie de servidor v1 com SipHash e segredo por processo, válido por 1 h).
  Cookie de servidor inválido em UDP → BADCOOKIE com cookie novo; tamanho inválido → FORMERR. Cookie nunca é exigido.
- `extended_errors`: EDE (RFC 8914) — 6 em bogus, 3 em stale, 15 em bloqueio de filtro e rebinding. RRL nunca leva EDE.
- `edns-tcp-keepalive` (RFC 7828) quando pedido: TCP 10 s, DoT `[tls] tcp_idle_secs`.
- `[hardening] hide_version = false` responde `version.bind`/`version.server` e `hostname.bind`/`id.server` (CH TXT);
  `true` (padrão) → REFUSED. `refuse_any`: resposta autoritativa positiva a ANY vira um HINFO `"RFC8482" ""` (RFC 8482).
  `require_tsig_for_transfer`: AXFR/IXFR sem TSIG → REFUSED mesmo de IP liberado. `max_tcp_connections`: teto global de
  conexões TCP/DoT/DoH (a conexão extra é fechada ao ser aceita). `minimal_responses = false`: respostas autoritativas
  positivas levam também o NS do ápice (autoridade, com RRSIG se DO) e os endereços desses NS dentro da zona (adicional);
  `true` (padrão) mantém só o necessário.

### 6.2 Transportes (0.13)

- `[tls] min_version` (`1.2` | `1.3`) em DoT/DoH (QUIC é sempre 1.3); `session_resumption` liga/desliga tickets e cache
  de sessão. A configuração TLS é refeita na próxima conexão após mudança do runtime.
- `edns_padding`: respostas cifradas (DoT/DoH/DoQ) a clientes que mandaram Padding são completadas a múltiplos de
  468 bytes (RFC 7830/8467).
- `doh_http3 = false` fecha as conexões HTTP/3 e retira o `Alt-Svc`; `doh_trusted_proxies`: só esses IPs podem informar o
  cliente real por `X-Forwarded-For` (vale a entrada mais à direita).
- `xot` (RFC 9103): AXFR/IXFR na porta DoT; desligado → REFUSED. `xot_mutual_tls`: exige certificado de cliente emitido
  pela CA interna (`<storage>/tls/ca.pem`). Como secundário, `masters` aceita `tls://IP[:853][@hostname]` (docs/09).
- `doq_zero_rtt`: aceita dados 0-RTT em conexões DoQ retomadas (RFC 9250 §4.5); antes do handshake confirmado só
  consultas comuns (opcode 0, sem AXFR/IXFR) são respondidas — UPDATE, NOTIFY e transferências esperam a confirmação,
  pois 0-RTT pode ser repetido por um atacante.
- `ddr` (RFC 9462): `_dns.resolver.arpa` SVCB para clientes com recursão, um registro por transporte cifrado ativo
  (DoT prioridade 1, DoH 2 com `dohpath`, DoQ 3), alvo = nome do nó.
- Contadores `dot`/`doh`/`doq`, `rrl_limited` e `dnssec_bogus` alimentam `Counters` (B7).

## 7. Endurecimento (0.12.1)

- Secundárias com NSEC3 acima de 150 iterações continuam assinadas (RRSIG nas respostas), mas as respostas negativas saem
  sem prova NSEC3 (custo de SHA-1), com aviso no log; provas de opt-out pelo encloser mais próximo; NSEC em delegação
  insegura inclui o bit RRSIG.
- Resolvedor: cache negativo de 30 s para bogus (CD=0) e de 5 s para falha de alvo de ALIAS.
- AXFR de entrada limitado a 512 MiB; `[acl] deny` vale para transferências. RNDC (driver BIND9) com anti-replay e teto
  de 1 MiB. O nó recusa RSA < 2048 e pares chave×certificado inconsistentes; o gateway entrega o mesmo snapshot assinado
  para todos os nós num mesmo serial.

## 8. Auditoria imutável (Onda 12, C12)

- `activity_log` é só de inclusão: gatilhos do banco recusam `UPDATE` sempre e `DELETE` fora da rotina de retenção
  (`php artisan magicdns:audit:prune`, diária às 03:30, `LogSettings.audit_retention_days`, padrão 365). A rotina liga
  uma marca só dentro da própria transação: PostgreSQL `SET LOCAL magicdns.audit_prune = 'on'` (o gatilho também barra
  `TRUNCATE`); MySQL `@magicdns_audit_prune = 'on'` (MySQL não dispara gatilho em `TRUNCATE`: negue `DROP` ao usuário
  da aplicação); SQLite uma linha na tabela `audit_prune`.
- Cadeia de hash (`LogSettings.audit_hash_chain`, padrão ligado): colunas `chain_seq`, `prev_hash`, `hash` =
  `sha256(prev_hash || 0x1F || id, log_name, description, subject_type, subject_id, event, causer_type, causer_id,
  attribute_changes, properties, created_at)` (campos separados por 0x1F, nulo = vazio). PostgreSQL calcula num
  gatilho `BEFORE INSERT` serializado por advisory lock; MySQL/SQLite calculam no `Activity::creating` (JSON
  canonicalizado: o MySQL reescreve o texto JSON). Linhas anteriores à Onda 12 ficam fora da cadeia.
- `php artisan magicdns:audit:verify` percorre a cadeia por `chain_seq` (a primeira linha restante ancora a
  verificação, já que a retenção apaga as mais antigas) e acusa `gap`, `prev_hash` ou `hash`; sai com 1 se houver falha.

## 9. Papéis e matriz de permissões (Onda 12, C27)

- Papéis: `admin`, `operator`, `zone_manager` (Gestor de zona: `zones.view`, `zones.manage`, `records.manage`,
  `telemetry.view`), `auditor` (leitura + `audit.view`) e `viewer`. `audit.view` é nova: a tela Auditoria e
  `GET /api/v1/audit` deixam de exigir `users.manage`.
- A matriz papel × permissão fica no banco (spatie) e é editada na tela Usuários & Acesso → Permissões
  (`PUT /roles/{role}/permissions`, `users.manage`; `admin` é imutável → 422). Cada mudança gera auditoria
  `role permissions changed` com `old`/`new`. O seeder nunca desfaz a matriz editada: papel novo recebe o padrão;
  papel existente só ganha o padrão das permissões criadas naquela execução; `admin` sempre tem todas.
- Equipes usam a mesma matriz (o papel da equipe vale só dentro do escopo). Papel **global** vale em todas as zonas,
  salvo quando o usuário tem "restringir a zonas" (`users.restrict_zones`): aí `zones.view`, `zones.manage` e
  `records.manage` valem só nas zonas de `user_zone_scopes` (somadas às dos escopos de equipe) e criar zona é negado
  (`TeamAccess::scopes`/`unrestricted`, §12.4).

## 10. Multi-banco (Onda 12, §8.2 do docs/16)

PostgreSQL continua padrão; MySQL 8.0.13+ e SQLite são aceitos pelo Control Plane com estas diferenças:

| Recurso | PostgreSQL | MySQL / SQLite |
|---|---|---|
| Aviso ao gateway (`magicdns_zone_changed`, `…filter_changed`, `…views_changed`, `…node_command`) | `pg_notify` no commit | o gateway faz polling (~1 s): revisões (serial da zona, bundle de filtragem, config de nó) e, para o que não tem revisão, a fila `gw_v1_node_command_outbox` lida por `id` (comandos de nó, `views_changed`, `zone_changed` de zona excluída ou que saiu de clusters; linhas com mais de 1 dia são podadas) |
| `gw_v1_zone_snapshot` | `DISTINCT ON` | subconsulta pelo maior `serial` (mesmas linhas) |
| `gw_v1_views.match_cidrs` | `text[]` | texto JSON (`["10.0.0.0/8"]`) |
| `gw_v1_blocklists` | `char(26)`/`char(64)` | tipos da tabela (`JSON_TABLE` / `json_each`) |
| `query_logs` | particionada por dia, `inet`, TimescaleDB opcional | tabela simples, `client_ip` texto, poda por data |
| Papel `magicdns_gateway_ro` e `GRANT` | criados pelas migrations | o operador concede `SELECT` nas views ao usuário do gateway |
| Índice único de incidente ativo | índice parcial | MySQL: coluna gerada `active_fingerprint`; SQLite: índice parcial |
| Auditoria imutável | gatilhos + hash no gatilho | gatilhos + hash no `Activity::creating` |

Testes: a suíte Pest roda em PostgreSQL; os jobs `web-sqlite` e `web-mysql` do CI rodam `--exclude-group=pgsql`
(contratos de catálogo do PostgreSQL ficam no grupo `pgsql`). `migrate:fresh` em MySQL/SQLite precisa de
`--drop-views`.

## 11. UPDATE dinâmico RFC 2136 (Onda 12, C3)

- **Concessões** (`zone_update_grants`): por zona nativa, `tsig_key_id` + `types` (padrão A, AAAA, CNAME, PTR, TXT, SRV)
  + `name_suffix` (vazio = zona toda; senão o nome e seus filhos). Até 32 por zona; editadas em
  `GET/PUT /zones/{zone}/update-grants` (Web e API, docs/08); mudar publica revisão. Uma chave usada em concessão não
  pode ser apagada. View `gw_v1_zone_update_grants(zone_id, key_name, algorithm, secret, types text[], name_suffix)`
  (fora do PostgreSQL `types` é texto JSON); o gateway leva as concessões no snapshot (`ZoneSnapshot.update`).
- **Fluxo**: o nó verifica a TSIG do UPDATE e encaminha ao gateway, que chama
  `POST /internal/v1/zones/{zone_id}/update` (HMAC do docs/07) com `{node_id, key_name, client_ip, prerequisites[], ops[]}`
  (`client_ip` em texto ou bytes base64 de 4/16 octetos; `kind` em minúsculas sem `KIND_`). Respostas: 200
  `{rcode, serial, message}` (`serial = 0` sem mudança), 404 zona desconhecida, 422 corpo inválido.
- **Aplicação** (`ApplyDynamicUpdateAction`, transação com a zona travada):
  - recusa (REFUSED) se `SecuritySettings.dynamic_update_enabled` estiver desligada, se a chave não tiver concessão na
    zona, ou acima de 60 UPDATEs/min por chave; zona não nativa → NOTAUTH; nome fora da zona → NOTZONE;
  - pré-requisitos (§3.2): `name_in_use` → NXDOMAIN, `name_not_in_use` → YXDOMAIN, `rrset_exists` → NXRRSET,
    `rrset_absent` → YXRRSET, `rrset_exists_value` (conjunto exato, comparado na forma canônica) → NXRRSET;
  - operações (§3.4): cada nome/tipo precisa estar coberto pela concessão (senão REFUSED, nada é aplicado);
    `add` valida pelo `RfcRecordValidator` (inválido → REFUSED com mensagem), CNAME ao lado de outros dados é ignorado,
    CNAME substitui CNAME, o TTL do RRset acompanha o novo RR e duplicata só renova o TTL; SOA e tipos DNSSEC são
    ignorados; `delete_rrset`/`delete_name` não tocam o NS do apex e `delete_rr` não remove o último NS do apex;
  - sem mudança efetiva → `NOERROR`, `serial = 0`, sem revisão; senão **uma** revisão por UPDATE.
- **Auditoria**: `dynamic update` na zona com causador `tsig:<chave>`, `node_id`, `client_ip` e o serial publicado.

## 12. Acesso ao painel e contas (Onda 12, C20–C23, C27, C28, C39, C40)

### 12.1 Assistente de instalação (C20)

- `/setup` existe só enquanto `GeneralSettings.installed = false` **e** não há nenhuma conta (depois → 404); toda página
  redireciona para ele nesse estado. Instâncias anteriores com contas são marcadas instaladas pela migration de settings.
- Banco: PostgreSQL (padrão), MySQL e SQLite, com teste de conexão e a lista dos recursos só-PostgreSQL desligados (§10).
  Requisitos `ok`/`warn`/`err` (PHP ≥ 8.4, extensões, `vendor/`, `public/build`, gravação em `storage/`, Redis,
  scheduler, `dig`, HTTPS, relógio, NATS, gateway); qualquer `err` bloqueia a instalação.
- O assistente grava `.env` (APP_URL, DB_*, MAIL_*) quando gravável; senão devolve as linhas para o operador (segredos
  mascarados). Cria papéis, o admin (senha pela política §12.3; 2FA TOTP configurado e confirmado no próprio assistente quando exigido) e entra.
- Telemetria anônima opt-in: `magicdns:telemetry:send` (semanal) envia o payload exibido no assistente (contagens em
  faixas, versão, banco, `instance_id` aleatório) **só** se `MAGICDNS_TELEMETRY_URL` estiver definido.
- Verificação de atualizações opt-in: `magicdns:updates:check` (diário) faz um `GET` em `MAGICDNS_UPDATE_URL` (JSON
  `{"version", "url"}`, timeout 5 s, sujeito a "permitir destinos internos") **só** se a URL estiver definida e a opção
  ligada; nenhum dado da instalação é enviado. Versão mais nova que `VERSION` vira aviso no rodapé do menu.

### 12.2 SSO SAML 2.0 (C21)

- `socialiteproviders/saml2` configurado em tempo de execução por `SsoSettings` (metadados do IdP baixados e guardados
  1 h). SP: entity id `/sso/metadata` (metadados públicos), ACS `POST /sso/acs` (sem CSRF), login `GET /sso/login`.
- ACS **sem estado** (o POST do IdP é cross-site e o cookie SameSite=Lax não vem): exige assinatura válida pelo
  certificado dos metadados, emissor, destinatário, janela de validade (±120 s) e recusa id de asserção repetido por 24 h.
- Papel pelo primeiro grupo do atributo `groups_attribute` presente em `group_roles`; sem grupo mapeado → recusado.
  Conta criada no primeiro login (`auth_method = sso`, senha aleatória inutilizável); o papel de contas SSO segue o IdP
  a cada login. `sso_required` = senha só para contas com "acesso de emergência".

### 12.3 Política de senha e acesso (C23)

- `SecuritySettings`: `password_min_length` (padrão 12), `password_history` (últimas N recusadas; `password_histories`),
  `password_expiry_days` (expirada → só Perfil até trocar), `password_uncompromised` (Have I Been Pwned, k-anonimato),
  `login_max_attempts`/`lockout_minutes` (bloqueio por e-mail+IP, registrado em `login_events`),
  `session_lifetime_minutes` (inatividade), `require_two_factor` (global; também por usuário), `allowed_networks`
  (IPs/CIDRs; vazio = qualquer; fora → 403 no painel e, para contas com "restringir a redes", 401 nos tokens) e
  `maintenance_mode` (escritas do painel e da API → 503, exceto login/logout/2FA, `settings/security` e SSO).
- Conta: `status` (`active`, `invited`, `suspended`), `access_expires_at`, `auth_method` (`password`, `sso`,
  `token_only` = só API), `allow_api_tokens`. Suspensa/expirada não entra, perde as sessões e os tokens deixam de valer.

### 12.4 Usuários, convites e escopo (C27)

- Convite: conta `invited` sem senha + e-mail com link assinado de 72 h (`/invitations/{user}?stamp=…`); reenviar
  invalida o anterior; aceitar define a senha e ativa a conta. Admin suspende/reativa, redefine senha e 2FA e encerra
  sessões; cada ação é auditada. `user_zone_scopes` = escopo de zonas por usuário (§9).

### 12.5 Sessões e histórico de acesso (C22)

- Sessões no driver `database`: o usuário vê e encerra as próprias (Perfil), o admin as de qualquer um; a chave
  exposta é um HMAC do id. Encerrar todas também troca o `remember_token`.
- `login_events`: login, falha, logout, 2FA, SSO e bloqueio, com IP, navegador e resultado; tela Histórico de acesso
  (`audit.view`) com filtros e exportação CSV.
- GeoIP: DB-IP Lite **país** (MMDB, CC BY 4.0) em `storage/app/geoip/`, atualizado por `magicdns:geoip:update`
  (mensal, `MAGICDNS_GEOIP_URL`). Sem a base, a coluna mostra só rede interna/externa (faixas privadas).

### 12.6 Meu perfil e segundo fator (C28)

- WebAuthn (`laravel/passkeys`, via Fortify; decisão do usuário de 2026-12-03) **só como segundo fator** (decisão
  8-3): chaves (tabela `passkeys`) cadastradas após confirmar a senha; o desafio pós-senha aceita TOTP, código de
  recuperação ou chave, e a asserção só vale para as chaves do usuário que passou a senha. O recurso
  `Features::passkeys()` fica desligado, então as rotas de login sem senha do pacote não existem. "Redefinir 2FA"
  (administrador) também remove as chaves. Preferência "pedir 2FA só em dispositivo novo": cookie HMAC de 30 dias,
  invalidado ao reconfigurar o 2FA.
- E-mails de segurança (desligáveis nas preferências): login de dispositivo/rede novos, troca de senha, 2FA
  ligado/removido, token criado/revogado. Tokens com expiração e escopo de zonas: docs/08 "Gestão de tokens".

### 12.7 Notificações e relato de problema (C39, C40)

- `Notifier::send(evento, …)`: central (tabela `notifications` + broadcast no canal privado do usuário), respeitando os
  eventos ligados em `NotificationSettings` e suprimindo repetições do mesmo evento+assunto por `mute_minutes`; cópia
  para `alert_email` e para os Webhooks assinados inscritos no evento (exceto "permissão negada"). Vencimentos (`magicdns:notify:expiring`, diário).
- "Relatar problema": guarda em `bug_reports` e devolve a URL de issue pré-preenchida de `MAGICDNS_ISSUE_TRACKER_URL`
  (GitHub/GitLab); nada é enviado pelo servidor e o botão some sem a URL. O corpo não leva nome, e-mail nem IP.

## 13. DNSSEC por zona, HSM/offline, EPP, TSIG e ACME (Onda 12, C35–C37)

### 13.1 Política DNSSEC (C35)
- Padrões em **Configurações › DNSSEC** (`DnssecSettings`, grupo `dnssec`): algoritmo (8 RSASHA256 — RSA ≥ 2048 —, 13, 15),
  modelo de chaves `ksk_zsk` | `csk`, negação `nsec` | `nsec3` | `nsec3_optout`, iterações NSEC3, validade das assinaturas
  e antecedência da re-assinatura, TTL do DNSKEY, digest do DS (2 = SHA-256 | 4 = SHA-384), intervalos/métodos de rotação,
  `publish_cds`, `wait_for_ds`, `sign_new_zones` (zona nova nasce assinada quando `dnssec` é omitido) e `key_storage`.
- Cada zona guarda a própria política (`zones.dnssec_*`), editável na aba DNSSEC ou por `PUT /zones/{zone}/dnssec/policy`;
  trocar algoritmo/modelo com a zona assinada exige desabilitar antes. Toda mudança publica revisão (o gateway re-assina).
- Gateway: `gw_v1_zone_dnssec_policy(zone_id, algorithm, key_model, denial, nsec3_iterations, signature_validity_days,
  resign_before_days, dnskey_ttl, publish_cds)`. ZSK antiga sai do DNSKEY só depois do maior TTL da zona (Control Plane).
- "Rotacionar agora" (`POST …/dnssec/rotate {role}`): ZSK pré-publicada; KSK em dupla assinatura com o novo DS
  (SHA-256 e SHA-384 na tela). "Enviar DS" usa o registro EPP cujo sufixo cobre a zona (§13.3).

### 13.2 KSK fora do banco: HSM (PKCS#11) e offline
- `dnssec_keys.storage` = `database` (padrão, chave privada sob KEK) | `pkcs11` (`private_key` guarda só o **CKA_LABEL**
  em claro) | `offline` (sem chave privada; a KSK assina fora e o operador importa as RRSIG do DNSKEY).
- `gw_v1_dnssec_keys` ganha a coluna `storage`; `gw_v1_dnssec_offline_signatures(zone_id, rrsig)` (RDATA em base64)
  traz as assinaturas importadas por `POST …/dnssec/offline-signatures`.
- Módulo, token e PIN do HSM ficam em variáveis de ambiente do **gateway**; o painel nunca armazena PIN, só mostra o
  rótulo e o estado da chave.

### 13.3 Registros EPP (C35)
- `epp_registries`: `name` (único), `host` (IP ou domínio), `port`, `username`, `password` (KEK; em branco
  na edição mantém a atual), `suffixes` (nomes absolutos, ex. `br.`). Cadastro em **Configurações › DNSSEC**.
- `SubmitDsAction` troca todos os DS da zona no registro pelos DS das KSKs ativas (digest de `ds_digest`) via EPP
  secDNS-1.1 (RFC 5910) sobre TLS; grava `zones.ds_submitted_at`.

### 13.4 TSIG (C37)
- "Rotacionar" (`POST security/tsig-keys/{id}/rotate`, Web): novo segredo aleatório exibido **uma vez** (flash),
  `rotated_at` gravado e todas as zonas que usam a chave (transferência, masters de slave, concessões RFC 2136)
  republicadas; listas RPZ por AXFR com a chave recompilam o bundle.
- Na criação de zona (Web) é possível criar a chave TSIG junto (`tsig_key: {name, algorithm}`); o segredo volta uma vez.

### 13.5 ACME e uso dos certificados (C36)
- `AcmeSettings` (grupo `acme`, editado na tela genérica `/settings/acme`): `directory_url`, `contact_email` (opcional),
  `renew_days` (renovação automática a N dias do fim; antes fixo em 30). Valores iniciais vêm de `config('nodes.acme.*')`.
- "Testar" (`POST security/certificates/acme-test`) faz GET no diretório e exige `newOrder`.
- `tls_certificates.usage` (JSON, `[]` padrão): `dot`, `doh`, `doq`, `xot` — escolhe o certificado de cada transporte
  (decisão de 2026-12-03). O `ResolveNodeConfigAction` resolve, por nó e por transporte, entre os certificados marcados
  para ele e visíveis ao nó: o do cluster vence o global; empate → maior `not_after`, depois maior id. O resultado vai
  em `NodeConfig.tls_certificates` (transporte → id; transporte sem certificado marcado fica de fora = padrão). Salvar
  ou excluir um certificado re-resolve; a revisão só sobe nos nós cujo resultado mudou.
- `GetTlsCertificateRequest.cert_id` (vazio = padrão do cluster/global): o gateway entrega esse certificado se estiver
  no escopo do nó (cluster do nó ou global). O nó busca cada id na mudança da configuração e a cada 6 h, troca sem
  reiniciar e guarda em `<storage>/tls/dns-<transporte>-{cert,key}.pem`; DoT usa `dot`, DoH (TCP e HTTP/3) `doh`, DoQ
  `doq`. XoT divide o listener do DoT: o certificado `xot` é servido quando o SNI do cliente é um dos nomes dele, e é
  o que o secundário apresenta ao primário (mTLS). Sem certificado marcado, o transporte serve o padrão (como antes).
  Só vale com `[tls] source = "control-plane"`.
