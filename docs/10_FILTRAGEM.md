# Filtragem e políticas (Onda 6) — contrato Control Plane ↔ gateway ↔ nós

Decisão aprovada (docs/06): o **Control Plane baixa e normaliza** as blocklists (ETag, SHA-256);
o **gateway distribui** o bundle; **cada nó compila** suas estruturas e troca o motor via `ArcSwap`.

## 1. Semântica (vale para o nó e para o simulador da Web)

Entrada: QNAME (minúsculo, sem ponto final), IP do cliente, MAC do cliente (se conhecido), Client ID (DoH/DoT/DoQ, se houver), instante atual.

1. **Escolha da política:** percorre as políticas habilitadas em ordem crescente de `priority`
   (empate: `name`). A primeira que casar vence. Uma política casa quando:
   - não tem alvos (`cidrs`, `macs` e `client_ids` vazios) — vale para todos os clientes; **ou**
   - o IP do cliente está em algum CIDR (IPv4-mapeado `::ffff:a.b.c.d` conta como IPv4); **ou**
   - o MAC do cliente está em `macs` (só IPv4 na mesma L2, pela tabela ARP do nó, lida a cada 30 s: um dispositivo novo pode cair na próxima política por até 30 s); **ou**
   - o Client ID da conexão criptografada está em `client_ids` (Onda 8, docs/12 §5): DoH `/dns-query/<client-id>`,
     DoT/DoQ primeiro rótulo do SNI (`<client-id>.dns.exemplo`); formato `[a-z0-9-]{1,63}` (minúsculo); UDP/TCP não têm Client ID;
   - **e**, se `schedule` não for nulo, o instante atual está dentro de alguma janela.
     Fora das janelas a política é ignorada (a próxima pode casar).
   - Nenhuma política casou: valem só as regras globais, com `default_block_mode`.
2. **Avaliação** (para o conjunto efetivo = regras globais + regras da política + listas da política):
   1. regra **allow** casou → passa (sem reescrita);
   2. regra **deny** casou → bloqueia;
   3. **reescrita** casou — primeiro as da política (Safe Search e DNS interno), depois as globais
      (`global_rewrites`, valem para todo cliente, mesmo sem política) → responde com CNAME para o alvo
      ou, se o alvo for um endereço, A/AAAA direto (NODATA para a outra família);
   4. exceção de lista (`@@`) casou → passa (exceções de listas `log_only` são ignoradas);
   5. entrada de lista casou → a **primeira lista que bloqueia**, na ordem de `blocklist_ids`, responde com a sua
      ação (§1 item 6); listas `log_only` não decidem;
   6. senão → passa (se uma lista `log_only` casou, a consulta é marcada no log; §1 item 6).
3. **Casamento de padrões:**
   - `exact`: só o próprio nome (`ads.example.com`).
   - `wildcard`: `*.example.com` casa só subdomínios; `example.com` casa o domínio e os subdomínios.
   - `regex`: expressão (sintaxe da crate `regex`, sem lookaround) aplicada ao nome inteiro sem ponto final.
   - **Entradas de blocklist** casam o domínio e todos os subdomínios.
4. **Resposta de bloqueio** (TTL 10 s, RA conforme a recursão do cliente):
   - `zero_ip`: A → `0.0.0.0`, AAAA → `::`, demais tipos → NOERROR sem respostas;
   - `nxdomain`: NXDOMAIN; `refused`: REFUSED;
   - `custom_ip`: A → `custom_ipv4`, AAAA → `custom_ipv6`; endereço ausente ou vazio usa
     `default_custom_ipv4`/`default_custom_ipv6` do bundle (também no modo padrão); sem nenhum →
     NOERROR sem respostas.
5. **Reescrita**: resposta `qname CNAME alvo` + os registros do alvo resolvidos pela recursão do nó
   (sem recursão habilitada: só o CNAME).
6. **Ação por lista** (Onda 12, docs/16 C37) — `blocklists[].action` do bundle; ausente = `block_mode` da política:
   - `nxdomain`: NXDOMAIN; `nodata`: NOERROR sem respostas;
   - `redirect`: como `custom_ip` com os endereços da política (`custom_ipv4`/`custom_ipv6`, senão
     `default_custom_ipv4`/`default_custom_ipv6`), seja qual for o `block_mode` dela; sem nenhum endereço → NODATA;
   - `log_only`: responde normalmente e **não interrompe a avaliação** — uma lista posterior que bloqueie ainda
     bloqueia. O query log marca a consulta com `flags` bit 1 (docs/11 §1); `source` continua o real
     (`cache`/`upstream`/`blocked`…) e `matched_rule` = `list:<id>` da lista que decidiu (a `log_only`, se
     nenhuma outra bloqueou). Com `query_log_level = errors_and_blocks` essas consultas também são registradas.

A filtragem roda antes do cache e das zonas locais (docs/02 §5.2, etapa 3) e vale para qualquer cliente.

## 2. Lista normalizada

O Control Plane converte `hosts`, `domains`, `adblock` e `rpz` para texto UTF-8, uma entrada por linha,
em minúsculas, IDN em ASCII (punycode), sem ponto final, sem duplicatas, **ordenado**, terminado em `\n`:

```
ads.example.com
@@cdn.example.com
```

- `dominio` = bloqueia o domínio e subdomínios; `@@dominio` = exceção (allow) com o mesmo alcance.
- `hosts`: `0.0.0.0 d` / `127.0.0.1 d` (ignora `localhost`, `local`, `broadcasthost` e IPs como nome).
- `adblock`: `||d^` → `d`; `@@||d^` → `@@d`; demais regras (cosméticas, com caminho, `$` modificadores
  diferentes de `important`) são ignoradas.
- `rpz`: `d CNAME .` e `*.d CNAME .` → `d`; `CNAME rpz-passthru.` → `@@d`; demais ações → `d`.
- `domains`: um domínio por linha; `*.d` → `d`. Comentários `#` e `!` são ignorados.
- Entradas inválidas (rótulo > 63, nome > 253, caracteres fora de LDH/`_`) são descartadas.
- `sha256` = SHA-256 hexadecimal do texto normalizado.

## 3. PostgreSQL → gateway (views contrato, ADR-008)

- `gw_v1_filter_bundle(revision bigint, bundle jsonb)`: **uma linha**, o bundle mais recente.
- `gw_v1_blocklists(id char(26), sha256 char(64), content text)`: listas normalizadas referenciadas pelo bundle.
- `GRANT SELECT` para `magicdns_gateway_ro`.
- Notificação: `pg_notify('magicdns_filter_changed', '{"revision": N}')` a cada novo bundle.

### Bundle (`bundle jsonb`)

```json
{
  "revision": 42,
  "default_block_mode": "zero_ip",
  "default_custom_ipv4": "192.0.2.1", "default_custom_ipv6": "2001:db8::1",
  "blocklists": [{"id": "01J…", "sha256": "…", "entries": 123456, "action": null}],
  "global_rules": [{"action": "deny", "type": "wildcard", "pattern": "*.telemetry.corp"}],
  "policies": [{
    "id": "01J…", "name": "Escritório", "priority": 10,
    "cidrs": ["192.168.10.0/24", "2001:db8:10::/48"],
    "macs": ["aa:bb:cc:dd:ee:ff"],
    "client_ids": ["tablet-kids"],
    "block_mode": "custom_ip", "custom_ipv4": "10.0.0.1", "custom_ipv6": null,
    "blocklist_ids": ["01J…"],
    "rules": [{"action": "allow", "type": "exact", "pattern": "intranet.corp"}],
    "rewrites": [{"domain": "www.google.com", "target": "forcesafesearch.google.com", "node_ids": []}],
    "schedule": [[480, 1080], [1920, 2520]],
    "log_mode": "full"
  }]
}
```

- `revision` cresce a cada mudança (blocklist atualizada, política/regra criada/alterada/removida).
- `blocklists`: só listas habilitadas, já baixadas e referenciadas por alguma política habilitada, em ordem de
  prioridade (o `blocklist_ids` de cada política segue a mesma ordem). `action` (Onda 12, C37): `nxdomain` |
  `nodata` | `redirect` | `log_only` ou `null` (= modo da política), ver §1 item 6; valor desconhecido invalida o
  bundle (o nó mantém o motor anterior).
- `rules` da política já incluem os **serviços bloqueados** (expandidos em regras `deny`/`wildcard`).
- `rewrites`: Safe Search expandido pelo Control Plane (Google, Bing, YouTube, DuckDuckGo) mais as reescritas de DNS
  interno da política (docs/16 C40). `domain` = nome exato ou `*.nome` (só subdomínios); `target` = nome (CNAME) ou
  IPv4/IPv6 (A/AAAA); `node_ids` vazio = todos os nós, senão só os nós listados aplicam a reescrita.
- `global_rewrites` (Onda 12, C40): reescritas de DNS interno sem grupo de clientes, mesmo formato; perdem para as
  da política que casou. Na exportação RPZ entram só as sem `node_ids` (as por nó viram aviso).
- `schedule`: `null` (sempre ativa) ou janelas `[início, fim)` em **minutos da semana UTC**
  (0 = segunda-feira 00:00 UTC, 10080 = fim da semana). O Control Plane converte a agenda local
  (fuso da política) para UTC ao compilar o bundle.
- Políticas desabilitadas não entram no bundle.
- `log_mode` (Onda 7, docs/11 §2): `full` | `truncate` | `none` — IP do cliente nos query logs; ausente = `full`.
- `client_ids` (Onda 8): Client IDs alvo (campo `target_client_ids` da política); ausente = `[]`.
- `rpz_export` (Onda 12, docs/16 C8/A12): presente **só** enquanto existe algum nó externo consumidor de RPZ (BIND9 ou
  PowerDNS Recursor com `rpz_source_node` preenchido e capability de filtragem). Os nós `magic-dnsd` servem o bundle
  como zona RPZ por AXFR para esses endereços:

  ```json
  "rpz_export": {
    "zone": "rpz.magicdns.",
    "tsig": {"name": "rpz-magicdns.", "algorithm": "hmac-sha256", "secret": "<base64>"},
    "allow": ["192.0.2.10/32", "2001:db8::10/128"],
    "also_notify": ["192.0.2.10:53", "[2001:db8::10]:53"]
  }
  ```

  `zone` vem de `FilteringSettings.rpz_zone_name`; a chave TSIG `rpz-magicdns` é criada sob demanda (módulo Zones) e
  reutilizada; `allow`/`also_notify` = endereço de cada consumidor (`bind_address` → IPv4 → IPv6 → IP do endpoint).
  O serial da zona RPZ é a `revision` do bundle. O que o RPZ não expressa (políticas por cliente, `refused`, regex)
  volta como aviso na sincronização do nó externo (`SyncResult.warnings`).
  Ação por lista: `nxdomain` → `CNAME .`; `nodata` → `CNAME *.`; `redirect` → A/AAAA locais (endereços de
  `redirect` acima; sem nenhum → `CNAME *.`); sem ação → modo da política *catch-all*. Listas `log_only` **ficam
  fora** da zona, com aviso: um `rpz-passthru.` interromperia as listas seguintes (e, por ser gatilho exato,
  venceria `*.d` de outra lista), mudando respostas que o nó bloqueia.

## 4. Gateway ↔ nó (gRPC `SyncService`, mTLS) e NATS

- `CheckStateResponse.filter_revision`: revisão atual; o nó compara com a local na reconciliação.
- `GetFilterBundle(node_id) → {revision, bundle_json}`.
- `StreamBlocklist(node_id, blocklist_id) → stream {sha256, lines[]}` (blocos de até 50.000 linhas).
- NATS `magicdns.filter.updated` com `FilterUpdated{revision}` (push; a reconciliação cobre perdas).

O nó guarda o bundle e cada lista compilada no LMDB (db `filters`) e reconstrói o motor no boot sem
depender do Control Plane (ADR-002). Lista cujo `sha256` não mudou não é baixada de novo.

## 5. Simulador

`POST /filtering/test` (Web) e `POST /api/v1/filtering/test` (`{domain, client, mac?, client_id?}`, habilidade `filtering:read`)
aplicam a semântica da §1 sobre o bundle atual e respondem
`{action: "pass"|"block"|"rewrite", policy: {id, name}|null, source: {kind: "rule"|"blocklist"|"rewrite"|"none", detail, blocklist?, list_action?}, block_mode, log_only}`.
`source.list_action` = ação da lista que decidiu (`null` = modo da política); `block_mode` de lista segue o §1 item 6
(`redirect` → `custom_ip`, ou `nodata` sem endereço); `log_only` = alguma lista `log_only` casou.
O nó responde o mesmo pela API local (`magic-dns-cli filter test`); no nó, `detail` de lista traz a ação
(`<id> (ação nxdomain|nodata|redirect|log_only|policy)`), também no `diag` trace.
