# terraform-provider-magicdns

Provider Terraform do MagicDNS, escrito em Go com `terraform-plugin-framework`. Fala só com a **API pública v1**
do Control Plane (`docs/08_API_V1.md`); nunca toca o banco nem os nós.

> O caminho do módulo Go `github.com/magicdns/terraform-provider-magicdns` e o endereço de registro
> `registry.terraform.io/magicdns/magicdns` são **provisórios** — trocar quando o repositório público e o namespace
> no Registry forem definidos.

## Configuração

```hcl
provider "magicdns" {
  endpoint = "https://dns.example.com" # ou MAGICDNS_ENDPOINT
  token    = var.magicdns_token        # ou MAGICDNS_TOKEN
}
```

O token é um token pessoal criado em **Perfil → Tokens de API**. Habilidades usadas: `zones:read`, `zones:write`,
`records:write`, `nodes:read` e, para políticas, `filtering:read`/`filtering:write`; para tokens, `tokens:manage`.
O token nunca excede as permissões RBAC do usuário (views exigem `zones.manage` global).

## Recursos e data sources

| Tipo | Nome | API | Importação |
|---|---|---|---|
| Recurso | `magicdns_zone` | `POST/GET/PUT/DELETE /zones`, `POST /zones/{zone}/dnssec` | `terraform import magicdns_zone.x corp.example` (nome ou ULID) |
| Recurso | `magicdns_record` | `/zones/{zone}/records` | `terraform import magicdns_record.x corp.example./<ULID do registro>` |
| Recurso | `magicdns_view` | `/views` | nome ou ULID |
| Recurso | `magicdns_filter_policy` | `/filtering/policies` | ULID |
| Recurso | `magicdns_api_token` | `GET/POST /tokens`, `DELETE /tokens/{token}` | — (o segredo só sai na criação) |
| Data source | `magicdns_zone` | `GET /zones/{zone}` | — |
| Data source | `magicdns_nodes` | `GET /nodes` (filtros `cluster`, `status`) | — |

Exemplo completo em [`examples/main.tf`](examples/main.tf).

### Comportamentos

- A API normaliza nomes (FQDN minúsculo com ponto final), CIDRs, MACs e o conteúdo dos registros. O provider guarda
  o que a API devolveu no último `apply` e mantém a grafia da configuração enquanto a API continuar devolvendo o
  mesmo valor — sem diff eterno, e mudanças feitas fora do Terraform continuam aparecendo no `plan`.
- `name`, `type` e `view` da zona exigem recriação (a view é fixa após a criação). SOA, `forwarders`, `masters` e
  `cluster_ids` mudam em `PUT /zones/{zone}` (**Onda 12, v0.13.0**; painéis anteriores respondem 404/405).
- Registro importado fica com o nome absoluto (`www.corp.example.`); basta ajustar a configuração.
- `meta.warnings` da API (PTR não criado, PTR mantido ao excluir) aparecem como avisos do Terraform.
- `schedule` da política é uma string JSON (use `jsonencode`); a comparação é semântica.
- `magicdns_api_token` cria tokens da conta dona do token do provider, nunca além dele (habilidades, zonas e
  expiração). Tokens não mudam: qualquer alteração cria um token novo e revoga o antigo (use
  `lifecycle { create_before_destroy = true }` para rodar sem janela). O segredo fica em `token` (sensível) no
  state — proteja o state. Sem importação: a API não devolve o segredo nem `expires_in_days`.

## Desenvolvimento

```bash
go vet ./...
go test ./...           # usa um servidor httptest em memória; precisa do binário terraform no PATH
go build -o terraform-provider-magicdns
```

Para usar o binário local sem o Registry, aponte `dev_overrides` no `~/.terraformrc`:

```hcl
provider_installation {
  dev_overrides { "magicdns/magicdns" = "/caminho/para/integrations/terraform-provider-magicdns" }
  direct {}
}
```

## Fora do escopo (por ora)

`ptr` dos registros A/AAAA, `tsig_key_id` de zonas slave, transferência (`PUT /zones/{zone}/transfer`), algoritmo e
negação do DNSSEC, blocklists, regras de filtragem e clusters.
