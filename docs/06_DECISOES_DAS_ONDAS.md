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

## Pendentes de revisão

_(decisões tomadas de forma autônoma que merecem revisão do usuário)_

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
