# Zonas avançadas e UX (Onda 10) — contrato

Base: ROADMAP Onda 10, decisão aprovada (OpenAPI com `dedoc/scramble`, docs protegidas por login), ADR-001/002/008/009.

## 1. Split-horizon (views)

- `views` (existe): `name`, `match_cidrs` (CIDRs IPv4/IPv6), `priority` (menor = avaliada antes). A view `default`
  não tem CIDRs e é sempre a última. Zonas pertencem a uma view (`zones.view_id`, único por view+nome).
- **Seleção no nó**: IP do cliente → primeira view (por `priority`, depois nome) cujo CIDR casa; senão `default`.
  **Sobreposição**: se a view escolhida não tem zona que cubra o QNAME, o nó responde pela `default` (o admin só
  duplica nas views o que muda; nada some para clientes internos). ACL/RRL/filtros continuam antes; recursão não muda.
- Contrato gateway: view nova `gw_v1_views(view_id, name, match_cidrs text[], priority)`; `CheckStateResponse` ganha
  `repeated ViewDef views = N` (`ViewDef{view_id, name, repeated string cidrs, int32 priority}`) — campo aditivo.
  Qualquer INSERT/UPDATE/DELETE em `views` dispara (trigger de statement, entregue no commit)
  `pg_notify('magicdns_views_changed', '{}')` — canal próprio, payload `{}`; o gateway escuta e publica no NATS
  `magicdns.views.updated`; o nó então roda `CheckState`, que devolve as views de `gw_v1_views`
  (`match_cidrs` normalizados, bits de host zerados). A view de uma zona é fixa após a criação (não há mover zona
  entre views); a view `default` não tem CIDRs, não é renomeada nem excluída; demais views exigem ≥ 1 CIDR.
- Nó: mapeia `view_id` → índice `u16` persistido no LMDB (`local_blob "views"`, índice 0 = default, nunca reutiliza
  índice de view removida antes de apagar as zonas dela); tabela de views em `ArcSwap` (sem lock no caminho quente,
  varredura linear de CIDRs). Snapshot/delta já levam `view_id`.
- Drivers externos recebem só zonas da view `default` (aviso na UI ao vincular zona de outra view).
- Web/API: CRUD de views (`zones.manage` **global** — `ViewPolicy`; views valem para todos os clientes, então escopo de time não basta; leitura com `zones.view`), seletor de view na criação de zona, filtro por view na lista; API v1
  `GET/POST/PUT/DELETE /views`, `view` em zonas. Excluir view com zonas → 422.

## 2. Histórico, diff e rollback

- Diff entre duas revisões (ou revisão × atual) calculado no servidor sobre o `snapshot`: registros
  adicionados/removidos/alterados (alteração = mesmo nome+tipo com conteúdo/TTL diferente), SOA e configurações
  (forwarders, transferência, DNSSEC) à parte. UI estilo Git (linhas +/−, agrupadas por nome).
- `RollbackZoneAction(zone, serial)`: publica **nova** revisão com os registros e configurações do snapshot alvo
  (serial sempre cresce; DNSSEC e TSIG não são revertidos — chaves continuam as atuais). 1 clique com confirmação
  mostrando o diff. API `POST /zones/{zone}/rollback {serial}`; `GET /zones/{zone}/revisions/{serial}/diff?against=`.

## 3. Tipos de registro (`content` em texto de apresentação; `priority` só MX e SRV)

| Tipo | `content` | Observações |
|---|---|---|
| SRV | `weight port target.` | `priority` = prioridade; owner `_svc._proto.nome` |
| CAA | `flags tag "valor"` | tags `issue`, `issuewild`, `iodef` (outras aceitas, flags 0–255) |
| PTR | `alvo.` | |
| NAPTR | `order pref "flags" "service" "regexp" replacement.` | |
| DS | `keytag alg digesttype hex` | só em zonas pai (delegação) |
| DNSKEY | `flags protocol alg base64` | manual; as do DNSSEC gerido continuam automáticas |
| TLSA | `usage selector mtype hex` | owner `_porta._proto.nome` |
| SSHFP | `alg fptype hex` | |
| SVCB / HTTPS | `prioridade alvo. [chave=valor ...]` | chaves `mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint` (RFC 9460) e `keyNNNNN` genéricas de 7 a 65534 (`key0`–`key6` só pelo nome); valores sem branco, `"`, `;`, `(`, `)`, `\`; toda chave listada em `mandatory` presente no registro; `ech` em base64 |
| ALIAS | `alvo.` | flattening no nó: A/AAAA do alvo resolvidos pelo resolvedor do nó e servidos com o nome do dono (TTL = menor TTL); um ALIAS por nome, sem A/AAAA/CNAME junto; sem cadeia na zona (alvo ≠ o próprio dono e nunca o dono de outro ALIAS da zona); **não permitido em zona com DNSSEC** (o nó não tem chaves para assinar a síntese); sem recursão no nó → SERVFAIL |

- Laravel valida cada formato (`RfcRecordValidator`); o nó converte para wire em `magic-dns-core::encode` (fora do
  caminho quente) — os dois lados seguem esta tabela. ALIAS vai no snapshot com tipo `ALIAS` e vira tipo privado
  no LMDB (nunca respondido como tal; `ANY`/AXFR não o expõem).
- **Reverso automático**: opção "criar PTR" em A/AAAA (Web e API `ptr: true`) cria/atualiza o PTR na zona reversa
  (`in-addr.arpa`/`ip6.arpa`) da mesma view que contém o IP, se existir; aviso quando não existe. Excluir o A/AAAA
  remove o PTR criado por ele. A zona reversa é outra zona: o PTR só é criado/alterado/removido se o usuário tem
  `records.manage` nela (global ou escopo de time); senão nada muda nela e volta um aviso (ao excluir o A/AAAA, o PTR
  fica, desvinculado). Excluir a zona do A/AAAA faz o mesmo com cada PTR vinculado (uma revisão por zona reversa;
  sem permissão, o PTR fica desvinculado e volta um aviso). Import/rollback que alteram um registro (TTL, prioridade
  ou conteúdo no mesmo nome e tipo) mantêm o comentário e o vínculo PTR dele. Um PTR já existente e não vinculado no mesmo dono só é adotado se já aponta para o mesmo nome;
  com outro alvo, aviso e nada muda. **Desabilitar** o A/AAAA (com `ptr` omitido ou `true`) desabilita o PTR vinculado
  (o vínculo fica); reabilitá-lo reabilita o PTR; `ptr: false` o remove.
- Laravel guarda o `content` normalizado: nomes em FQDN minúsculo com ponto final, hex (DS/TLSA/SSHFP) em
  maiúsculas, CAA `flags tag "valor"` com tag minúscula, NAPTR com `flags` maiúsculas, SVCB/HTTPS `chave=valor` sem
  aspas, em ordem crescente de número da chave (RFC 9460 §2.2, como no wire; a lista de `mandatory` também), `port`
  sem zeros à esquerda, base64 (DNSKEY e `ech`) canônico com padding (padding ausente é completado; bits sobrando ≠ 0
  recusados). Amostra normalizada de cada tipo em `docs/fixtures/record_types.json` (`[{type, content, priority}]`),
  conferida pelo teste do Laravel e base dos testes do encoder do nó. Vínculo A/AAAA → PTR em
  `records.ptr_for_record_id`; `ptr` omitido numa edição mantém o PTR vinculado em sincronia, `ptr: false` o remove.

## 4. Importação e exportação

- Formatos: BIND zone file (RFC 1035: `$ORIGIN`, `$TTL`, `@`, nomes relativos, dono/TTL/classe omitidos, parênteses
  multilinha, comentários `;`, strings com escape; `$INCLUDE` e `$GENERATE` recusados; caractere fora da gramática
  — `\f`, `\v`, `\` no fim — e campo com mais de 4 096 caracteres são erro com o número da linha, nunca
  descartados; falha do motor de regex é erro, nunca arquivo truncado), JSON e YAML
  (`{name, soa, records:[{name,type,content,ttl,priority}]}`). Máximo de 50 000 registros por importação.
- Importação **sempre com preview**: diff contra a zona atual (ou zona nova), avisos por linha; aplicar = publicar
  uma revisão. Registros gerados pelo DNSSEC (DNSKEY/RRSIG/NSEC*) e o SOA do arquivo (exceto tempos) são ignorados
  (serial fora de 31 bits não invalida os tempos).
- Importar numa zona existente **substitui** os registros habilitados pelos do arquivo (desabilitados ficam como
  estão; registros iguais mantêm a linha e o vínculo PTR); se o arquivo não tem NS no apex, os atuais são mantidos
  com aviso. Registro inválido vira aviso e é pulado. Duas recusas impedem esvaziar a zona: arquivo BIND cujo
  `$ORIGIN`/dono do SOA está fora da zona (422; em JSON/YAML os donos relativos são da zona-alvo, então `name` não
  é conferido) e arquivo em que **nenhum** registro é válido (aviso no preview, 422 ao aplicar). Importar e fazer
  rollback exigem também `records.manage` na zona (API: `records:write` além de `zones:write`). Nova zona
  importada usa também o NS primário e o e-mail do SOA do arquivo. O mesmo mecanismo serve o rollback, que falha
  (422) se algum registro do snapshot não passar mais na validação (ex.: ALIAS numa zona que passou a ter DNSSEC).
- Exportação: BIND (com `$ORIGIN`/`$TTL`), JSON, YAML — só registros habilitados; donos relativos à origem (`@` =
  apex) para o arquivo poder ser importado com outro nome. API `POST /zones/{zone}/import` (`dry_run`), `GET
  /zones/{zone}/export?format=`. CLI `zone import <zona> <arquivo> --format bind|json|yaml [--yes]`,
  `zone export <zona> --format ...`, `zone rollback <zona> --serial N`.

## 5. API pública e UX

- API v1 (já existe): completar filtros/ordenação com `spatie/laravel-query-builder` nos índices (zonas, registros,
  nós, views). OpenAPI gerado com `dedoc/scramble` em `/docs/api` (só autenticado, `users.manage` não exigido).
- Command Palette `Ctrl+K`/`Cmd+K`: navegação, busca de zonas/nós por nome, ações (nova zona, novo registro,
  limpar cache, ir para incidente). Atalhos: `?` ajuda, `g z` zonas, `g n` nós, `g o` overview, `g i` incidentes,
  `g l` logs, `/` foco na busca da página. Respeitam campos de texto em foco.
- Auditoria: página com o activity log (filtros por usuário, tipo de objeto, ação, período; só `users.manage`).
- Responsividade mobile das telas críticas: Overview, Zonas (lista e detalhe), Registros, Topologia/nó,
  Incidentes, Query Logs (largura 375 px sem rolagem horizontal da página).

## 6. Endurecimento (0.12.1)

- ALIAS: TTL da resposta = mínimo entre o TTL do alvo e o do registro ALIAS; NODATA leva o SOA da zona dona (TTL negativo
  limitado pelo do ALIAS); falha do alvo fica 5 s em cache negativo. Zonas sem ALIAS não pagam leituras extras.
- Admin/CLI/TUI por view: `magic-dns-cli zone list` mostra a view; `record list --view N`; `diag --client` responde pela
  view do IP.

## 7. Modelos, publicação em duas etapas, classes e replicações (Onda 12, C26, C31, C34)

### 7.1 Padrões de zona (Configurações › Zonas, grupo `zone_defaults`)
- SOA padrão (refresh/retry/expire/minimum, e-mail do responsável), `ns_ttl` (300; o NS do apex usa o mesmo TTL do
  RRset — RFC 2181 §5.2), `serial_format`, NS padrão por classe (`default_ns`: `external`/`internal`/`reverse`),
  validações antes de publicar (`validate_targets`, `validate_cname_apex`, `warn_low_ttl`), `two_step_publish`
  (zona nova nasce `manual`) e `require_approval`.
- Validação na publicação: CNAME no apex = erro; alvo dentro da zona inexistente e TTL < 60 = avisos.

### 7.2 Modelos de registros (C26)
- `record_templates(id, name único, description, records JSON ≤ 100)`; donos relativos (`@` = apex) ou absolutos.
  `POST /zones` com `template` (ULID ou nome) cria os registros na primeira revisão; `zones.record_template_id` guarda a
  origem (mudar o modelo depois não altera zonas existentes). CRUD em Configurações › Zonas e em `/api/v1/record-templates`.

### 7.3 Publicação em duas etapas e aprovação (C34)
- `zones.publish_mode` = `auto` (cada mudança publica) | `manual`; `zones.critical` = publicar exige aprovação de outro
  usuário. Em `manual`/crítica a tabela `records` é o **rascunho**: pendências = diff entre ela e a última revisão
  (`GET /zones/{zone}/pending`). "Publicar" gera a revisão; "Descartar" volta os registros para a última revisão.
- Zona crítica com `require_approval` ligado: "Publicar" abre um `zone_change_requests(zone_id, status
  pending|approved|rejected|cancelled, requested_by, comment, diff, decided_by, decided_at)` (um pedido aberto por zona;
  um novo cancela o anterior); aprovar (outro usuário que pode editar a zona; o autor recebe 403) publica exatamente o
  diff pedido; se a zona foi publicada depois do pedido, a aprovação é recusada. Sem `require_approval`, crítica só
  força o modo manual.

### 7.4 Classes de zona (C34)
- `zones.visibility` = `external` | `internal`. Classe derivada: **reverse** (`*.arpa.`), **internal** (`visibility`
  internal ou view ≠ `default`), **external** (demais). A lista de zonas filtra por `class` e mostra contagens por classe.

### 7.5 Transferências e replicações (C31)
- Configurações › Transferências (`TransferSettings`): zona de catálogo (ligar, nome, "publicar agora"), ACL e
  `also_notify` padrão de zonas novas, chave TSIG padrão.
- Tabela `zone_transfers(id, zone_id, zone_name, kind axfr|ixfr|notify|sync|nats, node_id, peer, from_serial,
  to_serial, duration_ms, status ok|running|refused|failed|noop, message, created_at)`: o Control Plane grava os pushes
  para servidores externos (`sync`); o gateway insere AXFR/IXFR/NOTIFY/NATS (GRANT INSERT só no PostgreSQL).
- Tela **Replicações**: últimas 200 transferências das zonas visíveis (filtros tipo/estado/zona), servidores com atraso
  máximo e zona mais atrasada, e "Sincronizar tudo" (resync dos nós gerenciáveis).
