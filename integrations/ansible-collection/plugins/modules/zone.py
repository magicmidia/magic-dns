#!/usr/bin/python
# -*- coding: utf-8 -*-
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
module: zone
short_description: Manage MagicDNS zones
description:
  - Creates, updates and deletes zones through the MagicDNS public API v1 (C(/api/v1/zones)).
  - Changing SOA, forwarders, masters or clusters of an existing zone uses C(PUT /zones/{zone}) (MagicDNS 0.13.0+).
options:
  name:
    description: Zone name (FQDN; trailing dot optional).
    type: str
    required: true
  state:
    description: Desired state.
    type: str
    choices: [present, absent]
    default: present
  type:
    description: Zone type; cannot change after creation.
    type: str
    choices: [native, forward, stub, slave]
    default: native
  view:
    description: Split-horizon view (name or ULID); fixed after creation.
    type: str
  soa_primary_ns:
    description: SOA MNAME (native zones; required to create one).
    type: str
  soa_admin_email:
    description: SOA RNAME as e-mail (native zones; required to create one).
    type: str
  soa_refresh:
    description: SOA refresh in seconds.
    type: int
  soa_retry:
    description: SOA retry in seconds.
    type: int
  soa_expire:
    description: SOA expire in seconds.
    type: int
  soa_minimum:
    description: SOA minimum (negative TTL) in seconds.
    type: int
  forwarders:
    description: Destinations of a forward zone (docs/09).
    type: list
    elements: str
  masters:
    description: Primaries of a stub or slave zone (IP[:port]).
    type: list
    elements: str
  cluster_ids:
    description: Clusters that serve the zone (empty = all; MagicDNS 0.13.0+).
    type: list
    elements: str
  dnssec:
    description: Sign the zone (native zones; default algorithm).
    type: bool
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
author: MagicDNS Team (@magicdns)
'''

EXAMPLES = r'''
- name: Zona nativa assinada
  magicdns.dns.zone:
    name: corp.example
    soa_primary_ns: ns1.corp.example.
    soa_admin_email: hostmaster@corp.example
    dnssec: true

- name: Zona forward
  magicdns.dns.zone:
    name: partner.example
    type: forward
    forwarders: [192.0.2.53]
'''

RETURN = r'''
zone:
  description: Zone as returned by the API.
  returned: when present
  type: dict
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.magicdns.dns.plugins.module_utils.api import (
    API_ARGS, MagicDNSClient, MagicDNSError, fail, fqdn,
)
from ansible.module_utils.six.moves.urllib.parse import quote

SOA_TIMERS = ('soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum')


def current_values(zone):
    """Updatable fields of an API zone, keyed like the module options."""
    soa = zone.get('soa') or {}
    values = dict(
        soa_primary_ns=fqdn(soa['primary_ns']) if soa.get('primary_ns') else None,
        soa_admin_email=(soa.get('admin_email') or '').lower() or None,
        dnssec=zone.get('dnssec'),
        cluster_ids=sorted(zone['cluster_ids']) if 'cluster_ids' in zone else None,
        # The API returns masters of stub/slave zones in `forwarders` (docs/08).
        forwarders=zone.get('forwarders') if zone.get('type') == 'forward' else None,
        masters=zone.get('forwarders') if zone.get('type') in ('stub', 'slave') else None,
    )
    for key in SOA_TIMERS:
        values[key] = soa.get(key[4:])
    return values


def desired_values(params):
    values = {}
    for key in ('soa_primary_ns', 'soa_admin_email', 'forwarders', 'masters', 'cluster_ids', 'dnssec') + SOA_TIMERS:
        if params[key] is not None:
            values[key] = params[key]
    if 'soa_primary_ns' in values:
        values['soa_primary_ns'] = fqdn(values['soa_primary_ns'])
    if 'soa_admin_email' in values:
        values['soa_admin_email'] = values['soa_admin_email'].lower()
    if 'cluster_ids' in values:
        values['cluster_ids'] = sorted(values['cluster_ids'])
    return values


def changes(zone, params):
    """Fields whose desired value differs from the zone (fields the API does not return are skipped)."""
    have = current_values(zone)
    return dict((k, v) for k, v in desired_values(params).items() if have.get(k) is not None and have[k] != v)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            name=dict(type='str', required=True),
            state=dict(type='str', choices=['present', 'absent'], default='present'),
            type=dict(type='str', choices=['native', 'forward', 'stub', 'slave'], default='native'),
            view=dict(type='str'),
            soa_primary_ns=dict(type='str'),
            soa_admin_email=dict(type='str'),
            soa_refresh=dict(type='int'),
            soa_retry=dict(type='int'),
            soa_expire=dict(type='int'),
            soa_minimum=dict(type='int'),
            forwarders=dict(type='list', elements='str'),
            masters=dict(type='list', elements='str'),
            cluster_ids=dict(type='list', elements='str'),
            dnssec=dict(type='bool'),
            **API_ARGS
        ),
        supports_check_mode=True,
    )
    p = module.params
    api = MagicDNSClient(module)
    try:
        zone = api.zone(p['name'])
        if p['state'] == 'absent':
            if zone and not module.check_mode:
                api.request('DELETE', '/zones/' + zone['id'])
            module.exit_json(changed=bool(zone), diff=dict(before={'name': zone['name']} if zone else {}, after={}))

        created = zone is None
        if created:
            if module.check_mode:
                module.exit_json(changed=True, diff=dict(before={}, after=desired_values(p)))
            body = dict(name=p['name'], type=p['type'])
            for key in ('view', 'soa_primary_ns', 'soa_admin_email', 'forwarders', 'masters', 'cluster_ids'):
                if p[key]:
                    body[key] = p[key]
            zone = api.request('POST', '/zones', body)['data']
            update = dict((k, p[k]) for k in SOA_TIMERS if p[k] is not None and p[k] != current_values(zone)[k])
            diff = dict(before={}, after=desired_values(p))
            dnssec = bool(p['dnssec'])
        else:
            if zone['type'] != p['type']:
                module.fail_json(msg='Zone type cannot change (%s -> %s); delete and recreate it.' % (zone['type'], p['type']))
            if p['view'] and p['view'] not in (zone.get('view'), zone.get('view_id')):
                module.fail_json(msg='Zone view is fixed after creation (%s).' % zone.get('view'))
            update = changes(zone, p)
            dnssec = update.pop('dnssec', None) is not None
            diff = dict(before=dict((k, current_values(zone)[k]) for k in update),
                        after=dict(update))
            if dnssec:
                diff['before']['dnssec'], diff['after']['dnssec'] = zone['dnssec'], p['dnssec']
            if (update or dnssec) and module.check_mode:
                module.exit_json(changed=True, zone=zone, diff=diff)

        path = '/zones/' + quote(zone['id'], safe='')
        if update:
            api.request('PUT', path, update)
        if dnssec:
            api.request('POST', path + '/dnssec', {'enabled': p['dnssec']})
        changed = created or bool(update) or dnssec
        if changed:
            zone = api.zone(zone['id'])
        module.exit_json(changed=changed, zone=zone, diff=diff)
    except MagicDNSError as err:
        fail(module, err)


if __name__ == '__main__':
    main()
