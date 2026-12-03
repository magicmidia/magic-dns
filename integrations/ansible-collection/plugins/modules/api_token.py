#!/usr/bin/python
# -*- coding: utf-8 -*-
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
module: api_token
short_description: Manage API tokens of the MagicDNS account
description:
  - Creates and revokes API tokens of the account that owns O(token), through the MagicDNS public API v1
    (C(/api/v1/tokens)).
  - A token is identified by O(name). Tokens cannot change; if one with that name exists with other abilities or
    zones, the task fails instead of replacing a credential that may be in use (revoke it with O(state=absent) first).
  - The new token never exceeds the token of the task (abilities, zones and expiry).
options:
  name:
    description: Token name (up to 100 characters).
    type: str
    required: true
  state:
    description: Desired state; V(absent) revokes every token with this name.
    type: str
    choices: [present, absent]
    default: present
  abilities:
    description: Abilities such as C(zones:read) or C(records:write) (docs/08). Required with O(state=present).
    type: list
    elements: str
  zone_ids:
    description: Zone ULIDs the token is restricted to; omitted means every zone the account reaches.
    type: list
    elements: str
  expires_in_days:
    description: Days until the token expires (1-3650; only used on creation).
    type: int
  endpoint:
    description: Control Plane URL. Env C(MAGICDNS_ENDPOINT).
    type: str
    required: true
  token:
    description: API token with the C(tokens:manage) ability. Env C(MAGICDNS_TOKEN).
    type: str
    required: true
  validate_certs:
    description: Verify the TLS certificate.
    type: bool
    default: true
  timeout:
    description: HTTP timeout in seconds.
    type: int
    default: 30
notes:
  - Supports check mode and diff mode.
  - The secret is returned only by the task that creates the token; use C(no_log) and keep it in a vault.
author: MagicDNS Team (@magicdns)
'''

EXAMPLES = r'''
- name: Token só de leitura para o monitoramento
  magicdns.dns.api_token:
    name: monitoramento
    abilities: [zones:read, nodes:read]
    expires_in_days: 90
  register: monitoring
  no_log: true
'''

RETURN = r'''
api_token:
  description: Token metadata (id, name, abilities, zone_ids, last_used_at, expires_at, created_at).
  returned: when present
  type: dict
secret:
  description: Plain-text token, shown only once.
  returned: when the token is created
  type: str
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.magicdns.dns.plugins.module_utils.api import API_ARGS, MagicDNSClient, MagicDNSError, fail
from ansible.module_utils.six.moves.urllib.parse import quote


def ids(values):
    return sorted(values) if values else None


def main():
    module = AnsibleModule(
        argument_spec=dict(
            name=dict(type='str', required=True),
            state=dict(type='str', choices=['present', 'absent'], default='present'),
            abilities=dict(type='list', elements='str'),
            zone_ids=dict(type='list', elements='str'),
            expires_in_days=dict(type='int'),
            **API_ARGS
        ),
        required_if=[('state', 'present', ('abilities',))],
        supports_check_mode=True,
    )
    p = module.params
    api = MagicDNSClient(module)
    try:
        tokens = [t for t in api.request('GET', '/tokens')['data'] if t['name'] == p['name']]
        if p['state'] == 'absent':
            if not module.check_mode:
                for t in tokens:
                    api.request('DELETE', '/tokens/' + quote(t['id'], safe=''))
            module.exit_json(changed=bool(tokens),
                             diff=dict(before={'ids': [t['id'] for t in tokens]} if tokens else {}, after={}))

        if tokens:
            t = tokens[0]
            if ids(t['abilities']) != ids(p['abilities']) or ids(t.get('zone_ids')) != ids(p['zone_ids']):
                module.fail_json(msg='Token %s exists with other abilities or zones and tokens cannot change; '
                                     'revoke it (state=absent) and create it again.' % p['name'], api_token=t)
            module.exit_json(changed=False, api_token=t)

        body = dict(name=p['name'], abilities=p['abilities'])
        for key in ('zone_ids', 'expires_in_days'):
            if p[key] is not None:
                body[key] = p[key]
        diff = dict(before={}, after=body)
        if module.check_mode:
            module.exit_json(changed=True, diff=diff)
        res = api.request('POST', '/tokens', body)
        module.exit_json(changed=True, api_token=res['data'], secret=res['token'], diff=diff)
    except MagicDNSError as err:
        fail(module, err)


if __name__ == '__main__':
    main()
