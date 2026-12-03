#!/usr/bin/python
# -*- coding: utf-8 -*-
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
module: record
short_description: Manage records of a MagicDNS zone
description:
  - Ensures one resource record exists (or not) through the MagicDNS public API v1 (C(/api/v1/zones/{zone}/records)).
  - A record is identified by owner name, type and content; each record of an RRset is one task.
    With O(record_id), the record with that ULID is updated instead (for example to change its content).
options:
  zone:
    description: Zone ULID or name.
    type: str
    required: true
  state:
    description: Desired state.
    type: str
    choices: [present, absent]
    default: present
  type:
    description: Record type (A, AAAA, CNAME, MX, TXT, SRV, CAA and others of docs/14).
    type: str
    required: true
  name:
    description: Owner as "@", relative ("www") or absolute inside the zone.
    type: str
    required: true
  content:
    description: Presentation format (docs/14). Required unless O(state=absent) with O(record_id).
    type: str
  record_id:
    description: ULID of the record to update or delete.
    type: str
  ttl:
    description: Seconds (default on creation is the panel default TTL).
    type: int
  priority:
    description: MX and SRV only.
    type: int
  disabled:
    description: Kept but not published.
    type: bool
  comment:
    description: Free text (up to 255 characters).
    type: str
  ptr:
    description: For A/AAAA, true creates or updates the PTR in the reverse zone and false removes it. Sent only when the record changes.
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
- name: Registro A
  magicdns.dns.record:
    zone: corp.example
    type: A
    name: www
    content: 10.0.0.10
    ttl: 300

- name: MX
  magicdns.dns.record:
    zone: corp.example
    type: MX
    name: "@"
    content: mail.corp.example.
    priority: 10
'''

RETURN = r'''
record:
  description: Record as returned by the API.
  returned: when present
  type: dict
warnings_api:
  description: API meta.warnings (PTR not created or kept), also emitted as task warnings.
  returned: when the record was written or deleted
  type: list
'''

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.magicdns.dns.plugins.module_utils.api import (
    API_ARGS, MagicDNSClient, MagicDNSError, fail, owner_fqdn,
)
from urllib.parse import quote

FIELDS = ('ttl', 'priority', 'disabled', 'comment')


def same_content(a, b):
    """The API normalizes content (names end with a dot, lowercase); compare leniently."""
    return a == b or a.rstrip('.').lower() == b.rstrip('.').lower()


def find(records, owner, rrtype, content, record_id):
    for rec in records:
        if record_id:
            if rec['id'] == record_id:
                return rec
        elif rec['name'] == owner and rec['type'] == rrtype and same_content(rec['content'], content):
            return rec
    return None


def main():
    module = AnsibleModule(
        argument_spec=dict(
            zone=dict(type='str', required=True),
            state=dict(type='str', choices=['present', 'absent'], default='present'),
            type=dict(type='str', required=True),
            name=dict(type='str', required=True),
            content=dict(type='str'),
            record_id=dict(type='str'),
            ttl=dict(type='int'),
            priority=dict(type='int'),
            disabled=dict(type='bool'),
            comment=dict(type='str'),
            ptr=dict(type='bool'),
            **API_ARGS
        ),
        required_if=[('state', 'present', ('content',)), ('state', 'absent', ('content', 'record_id'), True)],
        supports_check_mode=True,
    )
    p = module.params
    api = MagicDNSClient(module)
    rrtype = p['type'].upper()
    try:
        zone = api.zone(p['zone'])
        if zone is None:
            if p['state'] == 'absent':
                module.exit_json(changed=False)  # no zone, so no record either
            module.fail_json(msg='Zone %s not found.' % p['zone'])
        owner = owner_fqdn(p['name'], zone['name'])
        base = '/zones/%s/records' % quote(zone['id'], safe='')
        rec = find(api.records(zone['id'], None if p['record_id'] else rrtype), owner, rrtype, p['content'], p['record_id'])

        if p['record_id'] and rec is None and p['state'] == 'present':
            module.fail_json(msg='Record %s not found in zone %s.' % (p['record_id'], zone['name']))

        if p['state'] == 'absent':
            res = None
            if rec and not module.check_mode:
                res = api.request('DELETE', '%s/%s' % (base, rec['id']))
            module.exit_json(changed=bool(rec), diff=dict(before=rec or {}, after={}),
                             warnings_api=((res or {}).get('meta') or {}).get('warnings', []))

        body = dict(type=rrtype, name=p['name'], content=p['content'])
        for key in FIELDS:
            if p[key] is not None:
                body[key] = p[key]
            elif rec is not None and key != 'ttl':
                body[key] = rec[key]  # PUT replaces the record: keep what the task does not set
        if rec is not None:
            body.setdefault('ttl', rec['ttl'])
            wanted = dict((k, body[k]) for k in FIELDS)
            if (rec['name'] == owner and rec['type'] == rrtype and same_content(rec['content'], p['content'])
                    and all(rec.get(k) == v for k, v in wanted.items())):
                module.exit_json(changed=False, record=rec)
        if p['ptr'] is not None:
            body['ptr'] = p['ptr']
        diff = dict(before=rec or {}, after=dict(body, name=owner))
        if module.check_mode:
            module.exit_json(changed=True, record=rec, diff=diff)
        if rec is None:
            res = api.request('POST', base, body)
        else:
            res = api.request('PUT', '%s/%s' % (base, rec['id']), body)
        warnings = (res.get('meta') or {}).get('warnings', [])
        for w in warnings:
            module.warn(w)
        module.exit_json(changed=True, record=res['data'], diff=diff, warnings_api=warnings)
    except MagicDNSError as err:
        fail(module, err)


if __name__ == '__main__':
    main()
