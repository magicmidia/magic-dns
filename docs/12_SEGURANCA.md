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
  stream, ID 0). QUIC só TLS 1.3. Limites: 512 conexões TLS por listener; 256 conexões QUIC × 16 streams por endpoint.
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
  Atual `[recursion] allow` continua decidindo só a recursão.
- `[rrl] responses_per_second = 0` (desligado padrão), `slip = 2`, `ipv4_prefix = 24`, `ipv6_prefix = 56`,
  `exempt = [...]`: limita respostas idênticas por (prefixo do cliente, nome, tipo/rcode) só em UDP; acima do limite
  descarta e, a cada `slip`, responde truncado (TC=1) para o cliente legítimo repetir via TCP. Janela de 1 s em tabela
  lock-free de 65.536 contadores (colisões só limitam um pouco antes, nunca deixam passar). Contadores
  `magicdns_rrl_dropped_total` / `magicdns_rrl_slipped_total` em `/metrics`.

## 7. Endurecimento (0.12.1)

- Secundárias com NSEC3 acima de 150 iterações continuam assinadas (RRSIG nas respostas), mas as respostas negativas saem
  sem prova NSEC3 (custo de SHA-1), com aviso no log; provas de opt-out pelo encloser mais próximo; NSEC em delegação
  insegura inclui o bit RRSIG.
- Resolvedor: cache negativo de 30 s para bogus (CD=0) e de 5 s para falha de alvo de ALIAS.
- AXFR de entrada limitado a 512 MiB; `[acl] deny` vale para transferências. RNDC (driver BIND9) com anti-replay e teto
  de 1 MiB. O nó recusa RSA < 2048 e pares chave×certificado inconsistentes; o gateway entrega o mesmo snapshot assinado
  para todos os nós num mesmo serial.
