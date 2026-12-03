# Zonas `forward` e `stub` (Onda 5)

Complementa `docs/03` §2.1 (colunas `zones.type`, `zones.forwarders`, `zones.masters`) e `docs/07`.

## Semântica

| Tipo | Uso | O nó faz |
|---|---|---|
| `native` | zona autoritativa gerida pelo MagicDNS (atual) | responde do LMDB |
| `forward` | encaminhamento condicional de um domínio (ex.: `corp.internal` → AD) | repassa a consulta (RD=1) aos `forwarders`, com cache |
| `stub` | delegação conhecida para servidores autoritativos (ex.: zona de outro time) | consulta os `masters` com RD=0, com cache |

Zonas `forward`/`stub` não têm registros nem SOA próprios; o serial só versiona a configuração.

## Formato dos destinos (`forwarders` e `masters`)

Lista de 1 a 8 strings, cada uma num destes formatos:

- `192.0.2.53`, `192.0.2.53:5353`, `2001:db8::53`, `[2001:db8::53]:5353` — UDP com fallback TCP
- `tcp://192.0.2.53` — somente TCP
- `tls://1.1.1.1@cloudflare-dns.com` — DoT (porta 853 padrão; nome após `@` = SNI/verificação)
- `https://dns.example/dns-query` — DoH (RFC 8484, POST)
- `quic://94.140.14.14@dns.adguard-dns.com` — DoQ (RFC 9250; porta 853 padrão; IP obrigatório, nome após `@` = SNI)
- `h3://dns.example/dns-query` — DoH sobre HTTP/3 (porta 443 padrão; IPv6 entre colchetes)

`stub` aceita apenas os dois primeiros formatos. Em `masters` de zona secundária, `tls://IP[:853][@hostname]` faz a
transferência por XoT (RFC 9103, TLS 1.3, ALPN `dot`): o certificado do primário é verificado pelas raízes públicas e
pela CA interna (`<storage>/tls/ca.pem`) contra `hostname` (ou o IP), e o nó apresenta o próprio certificado como
cliente (mTLS) quando tem um. A sonda de SOA também vai pelo TLS.

### Conexões e saúde (0.13)

- DoT, DoQ e HTTP/3 mantêm **até 2 conexões por destino** (ociosas por até 30 s): a consulta usa a menos ocupada e a
  segunda só é aberta quando a primeira está com consultas em andamento; se abrir falhar, segue na ocupada. DoH/2 usa o
  pool do cliente HTTP (até 2 conexões ociosas por destino). Conexão reaproveitada que morreu é refeita uma vez, na
  mesma consulta.
- Destino que falha entra em espera exponencial (100 ms × 2ⁿ, teto 5 s); `Resolver::upstream_health()` expõe por
  destino falhas consecutivas, último erro e RTT.
- `UpstreamDef.spki_pin` (base64 do SHA-256 do SPKI): o handshake só vale se a chave casar; pin errado = destino falho.
- `[recursion] strict_tls = true`: destinos em texto claro são ignorados e não há fallback para iteração.
- Modos (`[recursion] mode`): `recursive` (itera; com `forwarders` globais mantém o comportamento anterior, só
  encaminha), `forward_first` (encaminha e, se todos falharem, itera) e `forward_only`.
- `[edns] client_subnet = true`: ao encaminhar, envia o /24 (IPv4) ou /56 (IPv6) do cliente (RFC 7871); respostas com
  escopo > 0 não entram no cache compartilhado e ficam num cache próprio por (nome, tipo, /24 ou /56 do cliente), até
  50 mil entradas, valendo pelo TTL da resposta (teto 1 h) — clientes da mesma sub-rede reaproveitam a resposta, outras
  sub-redes nunca a recebem.

## Snapshot (`zone_revisions.snapshot`)

Além de `soa` e `records`, o JSON publicado passa a ter:

```json
{"type": "forward", "forwarders": ["192.0.2.53", "tls://1.1.1.1@cloudflare-dns.com"], "soa": {...}, "records": []}
```

- `type`: `native` | `forward` | `stub` (zonas antigas sem a chave = `native`).
- `forwarders`: destinos de `forward`, ou os `masters` de `stub`; `[]` em `native`.
- `soa` continua presente (valores padrão da zona) para manter o contrato v1 estável.

As views `gw_v1_*` não mudam de colunas (o conteúdo novo vai dentro de `snapshot`).

## Recursão iterativa (0.13)

- Dicas de raiz IPv4 **e** IPv6 embutidas. `[recursion] address_family`: `ipv4`, `ipv6` ou `auto` (sonda `. NS` nas
  dicas a cada 5 min; família sem resposta deixa de ser usada, nenhuma = as duas). Endereços de NS vêm de A e/ou AAAA
  conforme a família.
- `qname_minimization` (RFC 9156), `case_randomization` (DNS 0x20: resposta com caixa diferente é descartada e a
  consulta repetida em TCP), `negative_trust_anchors` (RFC 7646: sufixos sem validação DNSSEC).
- `rebinding_protection`: A/AAAA privados (RFC 1918/4193, loopback, link-local) vindos da recursão viram NXDOMAIN com
  EDE 15 (zonas forward/stub ficam de fora).
- Cache: TTL positivo limitado a `[cache_min_ttl, cache_max_ttl]`; negativo = min(TTL do SOA, MINIMUM, `negative_ttl_max`)
  (RFC 2308); `prefetch` com limiar `prefetch_percent` (50–99) da vida da entrada; `serve_stale` com EDE 3.
- `max_inflight_per_client`: resoluções simultâneas por IP; o excedente recebe REFUSED.
- `aggressive_nsec` (RFC 8198, padrão `false`): NSECs validados de cada zona assinada (até 512 por zona) ficam em cache
  por min(TTL do NSEC, MINIMUM do SOA); um nome dentro de um intervalo já negado recebe NXDOMAIN/NODATA seguro
  sintetizado, com o SOA e os NSECs da prova, sem consulta. Só NSEC (NSEC3 não) e só para recursão.
- Âncoras da raiz com RFC 5011: cada `DNSKEY .` validado atualiza o estado — KSK nova só passa a valer após 30 dias
  vista (hold-down), KSK ausente continua valendo, KSK com bit REVOKE deixa de valer na hora. O nó refaz `DNSKEY .` a
  cada hora e grava o estado no LMDB (`meta`, chave `trust_anchors_5011`); ao reiniciar, o estado salvo substitui as
  âncoras embutidas.

