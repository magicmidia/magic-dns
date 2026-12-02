# Coleção Ansible `magicdns.dns`

Módulos Ansible para gerenciar o MagicDNS pela **API pública v1** do Control Plane (`docs/08_API_V1.md`).
Usam só `ansible.module_utils.urls` — sem dependências Python extras.

| Módulo | O que faz | API |
|---|---|---|
| `magicdns.dns.zone` | cria, altera (SOA, forwarders, masters, clusters, DNSSEC) e exclui zonas | `/zones`, `PUT /zones/{zone}`, `/zones/{zone}/dnssec` |
| `magicdns.dns.record` | garante um registro (presente/ausente) | `/zones/{zone}/records` |
| `magicdns.dns.zone_info` | lê uma zona ou todas, com registros opcionais | `GET /zones`, `GET /zones/{zone}` |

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

Habilidades do token: `zones:read`, `zones:write`, `records:write`.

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
