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

`stub` aceita apenas os dois primeiros formatos.

## Snapshot (`zone_revisions.snapshot`)

Além de `soa` e `records`, o JSON publicado passa a ter:

```json
{"type": "forward", "forwarders": ["192.0.2.53", "tls://1.1.1.1@cloudflare-dns.com"], "soa": {...}, "records": []}
```

- `type`: `native` | `forward` | `stub` (zonas antigas sem a chave = `native`).
- `forwarders`: destinos de `forward`, ou os `masters` de `stub`; `[]` em `native`.
- `soa` continua presente (valores padrão da zona) para manter o contrato v1 estável.

As views `gw_v1_*` não mudam de colunas (o conteúdo novo vai dentro de `snapshot`).
