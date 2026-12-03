#!/usr/bin/python
# -*- coding: utf-8 -*-
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
module: filter_policy
short_description: Manage MagicDNS filtering policies
description:
  - Creates, updates and deletes filtering policies through the MagicDNS public API v1 (C(/api/v1/filtering/policies)).
  - A policy is identified by O(name), which is unique. Options left unset keep the current value of an existing
    policy and take the API default on creation.
  - The API normalizes CIDRs and MACs; give them in the form it returns (network address, lowercase) to stay idempotent.
options:
  name:
    description: Policy name (unique, up to 120 characters).
    type: str
    required: true
  state:
    description: Desired state.
    type: str
    choices: [present, absent]
    default: present
  priority:
    description: Evaluation order, lower first (default on creation is after the last policy).
    type: int
  target_cidrs_v4:
    description: Client IPv4 networks the policy applies to.
    type: list
    elements: str
  target_cidrs_v6:
    description: Client IPv6 networks the policy applies to.
    type: list
    elements: str
  target_macs:
    description: Client MAC addresses.
    type: list
    elements: str
  target_client_ids:
    description: Client IDs (DoH/DoT/DoQ).
    type: list
    elements: str
  block_mode:
    description: Answer for blocked names (docs/10).
    type: str
    choices: [zero_ip, nxdomain, refused, custom_ip]
  custom_block_ipv4:
    description: IPv4 answer with O(block_mode=custom_ip).
    type: str
  custom_block_ipv6:
    description: IPv6 answer with O(block_mode=custom_ip).
    type: str
  safe_search_enabled:
    description: Enforce safe search.
    type: bool
  blocked_services:
    description: Blocked services (for example C(tiktok)).
    type: list
    elements: str
  blocklist_ids:
    description: ULIDs of the blocklists the policy uses.
    type: list
    elements: str
  schedule:
    description:
      - 'When the policy is active, as C({timezone, days: {mon: [["08:00", "18:00"]], ...}}).'
      - An empty dict removes the schedule (always active).
    type: dict
  enabled:
    description: Whether the policy is evaluated.
    type: bool
  log_mode:
    description: Query logging of matched clients.
    type: str
    choices: [full, truncate, none]
  endpoint:
    description: Control Plane URL. Env C(MAGICDNS_ENDPOINT).
    type: str
    required: true
  token:
    description: API token. Env C(MAGICDNS_TOKEN).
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
  - Token abilities C(filtering:read) and C(filtering:write).
author: MagicDNS Team (@magicdns)
'''

EXAMPLES = r'''
- name: Política do escritório em horário comercial
  magicdns.dns.filter_policy:
    name: Escritório
    target_cidrs_v4: [192.168.10.0/24]
    block_mode: nxdomain
    blocked_services: [tiktok]
    schedule:
      timezone: America/Sao_Paulo
      days:
        mon: [["08:00", "18:00"]]
        tue: [["08:00", "18:00"]]
'''

RETURN = r'''
policy:
  description: Policy as returned by the API.
  returned: when present
  type: dict
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.magicdns.dns.plugins.module_utils.api import API_ARGS, MagicDNSClient, MagicDNSError, fail
from urllib.parse import quote

FIELDS = ('priority', 'target_cidrs_v4', 'target_cidrs_v6', 'target_macs', 'target_client_ids', 'block_mode',
          'custom_block_ipv4', 'custom_block_ipv6', 'safe_search_enabled', 'blocked_services', 'blocklist_ids',
          'schedule', 'enabled', 'log_mode')


def norm(value):
    """The API lowercases MACs, client IDs and blocklist IDs, lists all seven schedule days (unused ones as [])
    and stores no schedule as null."""
    if isinstance(value, list):
        return [v.lower() if hasattr(v, 'lower') else v for v in value]
    if isinstance(value, dict) and isinstance(value.get('days'), dict):
        value = dict(value, days=dict((day, ranges) for day, ranges in value['days'].items() if ranges))
    if value == {}:
        return None
    return value


def wanted(params):
    return dict((k, norm(params[k]) if k == 'schedule' else params[k]) for k in FIELDS if params[k] is not None)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            name=dict(type='str', required=True),
            state=dict(type='str', choices=['present', 'absent'], default='present'),
            priority=dict(type='int'),
            target_cidrs_v4=dict(type='list', elements='str'),
            target_cidrs_v6=dict(type='list', elements='str'),
            target_macs=dict(type='list', elements='str'),
            target_client_ids=dict(type='list', elements='str'),
            block_mode=dict(type='str', choices=['zero_ip', 'nxdomain', 'refused', 'custom_ip']),
            custom_block_ipv4=dict(type='str'),
            custom_block_ipv6=dict(type='str'),
            safe_search_enabled=dict(type='bool'),
            blocked_services=dict(type='list', elements='str'),
            blocklist_ids=dict(type='list', elements='str'),
            schedule=dict(type='dict'),
            enabled=dict(type='bool'),
            log_mode=dict(type='str', choices=['full', 'truncate', 'none']),
            **API_ARGS
        ),
        supports_check_mode=True,
    )
    p = module.params
    name = p['name'].strip()
    api = MagicDNSClient(module)
    try:
        found = api.request('GET', '/filtering/policies', query={'filter[name]': name})['data']
        policy = next((x for x in found if x['name'] == name), None)
        if p['state'] == 'absent':
            if policy and not module.check_mode:
                api.request('DELETE', '/filtering/policies/' + quote(policy['id'], safe=''))
            module.exit_json(changed=bool(policy), diff=dict(before={'name': name} if policy else {}, after={}))

        want = wanted(p)
        if policy is None:
            diff = dict(before={}, after=dict(want, name=name))
            if module.check_mode:
                module.exit_json(changed=True, diff=diff)
            policy = api.request('POST', '/filtering/policies', dict(want, name=name))['data']
            module.exit_json(changed=True, policy=policy, diff=diff)

        update = dict((k, v) for k, v in want.items() if norm(policy.get(k)) != norm(v))
        if not update:
            module.exit_json(changed=False, policy=policy)
        diff = dict(before=dict((k, policy.get(k)) for k in update), after=update)
        if module.check_mode:
            module.exit_json(changed=True, policy=policy, diff=diff)
        # PUT replaces the policy: send the current values plus the changes.
        body = dict((k, policy.get(k)) for k in FIELDS)
        body.update(update, name=name)
        policy = api.request('PUT', '/filtering/policies/' + quote(policy['id'], safe=''), body)['data']
        module.exit_json(changed=True, policy=policy, diff=diff)
    except MagicDNSError as err:
        fail(module, err)


if __name__ == '__main__':
    main()
