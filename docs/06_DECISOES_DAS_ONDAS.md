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
