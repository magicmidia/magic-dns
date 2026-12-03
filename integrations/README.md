# Integrações

Ferramentas de automação que gerenciam o MagicDNS **somente pela API pública v1** (`docs/08_API_V1.md`), com um
token pessoal criado em **Perfil → Tokens de API**. Não fazem parte do hot path do DNS (ADR-001/002).

| Projeto | Linguagem | Cobre |
|---|---|---|
| [`terraform-provider-magicdns`](terraform-provider-magicdns/README.md) | Go, `terraform-plugin-framework` | recursos `magicdns_zone`, `magicdns_record`, `magicdns_view`, `magicdns_filter_policy`, `magicdns_api_token`; data sources `magicdns_zone`, `magicdns_nodes` |
| [`ansible-collection`](ansible-collection/README.md) | Python (`magicdns.dns`) | módulos `zone`, `record`, `zone_info`, `filter_policy`, `api_token` |

Ambos seguem a versão única do monorepo (`VERSION`) e rodam no CI em `.github/workflows/integrations.yml`
(`go vet`/`go test` e `pytest`).
