# Coleção Ansible `magicdns.dns`

Módulos Ansible para gerenciar o MagicDNS pela **API pública v1** do Control Plane (`docs/08_API_V1.md`).
Usam só `ansible.module_utils.urls` — sem dependências Python extras.

| Módulo | O que faz | API |
|---|---|---|
| `magicdns.dns.zone` | cria, altera (SOA, forwarders, masters, clusters, DNSSEC) e exclui zonas | `/zones`, `PUT /zones/{zone}`, `/zones/{zone}/dnssec` |
| `magicdns.dns.record` | garante um registro (presente/ausente) | `/zones/{zone}/records` |
| `magicdns.dns.zone_info` | lê uma zona ou todas, com registros opcionais | `GET /zones`, `GET /zones/{zone}` |
| `magicdns.dns.filter_policy` | cria, altera e exclui políticas de filtragem (identificadas pelo nome) | `/filtering/policies` |
| `magicdns.dns.api_token` | cria e revoga tokens de API da própria conta (identificados pelo nome) | `/tokens` |

Todos aceitam `check_mode` e `--diff`. Alterar uma zona existente usa `PUT /zones/{zone}` (MagicDNS 0.13.0+).

## Instalação

```bash
cd integrations/ansible-collection
ansible-galaxy collection build
ansible-galaxy collection install magicdns-dns-*.tar.gz
```

## Conexão

`endpoint` (URL do painel) e `token` (Perfil → Tokens de API) em cada tarefa, nas variáveis de ambiente
`MAGICDNS_ENDPOINT`/`MAGICDNS_TOKEN` ou uma vez por play com o grupo `magicdns.dns.magicdns`:

```yaml
- hosts: localhost
  gather_facts: false
  module_defaults:
    group/magicdns.dns.magicdns:
      endpoint: https://dns.example.com
      token: "{{ vault_magicdns_token }}"
  tasks:
    - name: Zona
      magicdns.dns.zone:
        name: corp.example
        soa_primary_ns: ns1.corp.example.
        soa_admin_email: hostmaster@corp.example
        dnssec: true

    - name: Registros
      magicdns.dns.record:
        zone: corp.example
        type: "{{ item.type }}"
        name: "{{ item.name }}"
        content: "{{ item.content }}"
        priority: "{{ item.priority | default(omit) }}"
      loop:
        - {type: A, name: www, content: 10.0.0.10}
        - {type: MX, name: "@", content: mail.corp.example., priority: 10}

    - name: Conferir
      magicdns.dns.zone_info:
        name: corp.example
        records: true
      register: corp
```

Habilidades do token: `zones:read`, `zones:write`, `records:write`; `filtering:read`/`filtering:write` para
políticas e `tokens:manage` para tokens.

## Políticas de filtragem

`filter_policy` identifica a política pelo nome (único). Opções omitidas mantêm o valor atual da política (a API
substitui a política inteira no `PUT`, então o módulo reenvia o que não mudou) e, na criação, ficam com o padrão
da API. `schedule: {}` remove o horário (política sempre ativa). A API normaliza CIDRs e MACs: informe-os como ela
devolve (endereço de rede, minúsculas) para a tarefa não acusar mudança a cada execução.

## Tokens de API

`api_token` cria tokens da conta dona do `token` da tarefa; o novo token nunca excede o atual (habilidades, zonas e
expiração). Tokens não mudam: se já existe um com o mesmo nome e outras habilidades ou zonas, a tarefa **falha** em
vez de trocar uma credencial em uso — revogue com `state: absent` (revoga todos com esse nome) e crie de novo.
`expires_in_days` só vale na criação. O segredo vem uma única vez, em `secret`, na tarefa que cria o token: use
`no_log: true` e guarde-o num cofre.

```yaml
- name: Token do CI
  magicdns.dns.api_token:
    name: ci
    abilities: [zones:read, records:write]
    expires_in_days: 90
  register: ci_token
  no_log: true
```

## Identidade dos registros

Um registro é identificado por **nome + tipo + conteúdo** (cada registro de um RRset é uma tarefa). `ttl`,
`priority`, `disabled` e `comment` são ajustados no registro encontrado. Para trocar o conteúdo, use `record_id`
(ULID, visto em `zone_info`) ou remova o antigo com `state: absent`. Avisos da API (`meta.warnings`, ex. PTR não
criado) viram avisos da tarefa.

## Testes

```bash
pip install ansible-core pytest
python -m pytest -q tests/unit
```

Os testes usam uma API falsa em memória e um servidor HTTP local (para o cliente real).
