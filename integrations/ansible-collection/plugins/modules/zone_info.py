#!/usr/bin/python
# -*- coding: utf-8 -*-
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
module: zone_info
short_description: Read MagicDNS zones
description:
  - Returns one zone (O(name)) or every zone visible to the token, optionally with records (C(GET /api/v1/zones)).
options:
  name:
    description: Zone ULID or name; omitted means all zones.
    type: str
  records:
    description: Also return the records of each zone.
    type: bool
    default: false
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
author: MagicDNS Team (@magicdns)
'''

EXAMPLES = r'''
- name: Zona com registros
  magicdns.dns.zone_info:
    name: corp.example
    records: true
  register: corp
'''

RETURN = r'''
zones:
  description: Zones as returned by the API, each with C(records) when requested; empty when O(name) is unknown.
  returned: always
  type: list
  elements: dict
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.magicdns.dns.plugins.module_utils.api import API_ARGS, MagicDNSClient, MagicDNSError, fail


def main():
    module = AnsibleModule(
        argument_spec=dict(name=dict(type='str'), records=dict(type='bool', default=False), **API_ARGS),
        supports_check_mode=True,
    )
    api = MagicDNSClient(module)
    try:
        if module.params['name']:
            zone = api.zone(module.params['name'])
            zones = [zone] if zone else []
        else:
            zones = api.zones()
        if module.params['records']:
            for zone in zones:
                zone['records'] = api.records(zone['id'])
        module.exit_json(changed=False, zones=zones)
    except MagicDNSError as err:
        fail(module, err)


if __name__ == '__main__':
    main()
