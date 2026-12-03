# -*- coding: utf-8 -*-
# Shared client of the magicdns.dns modules for the MagicDNS public API v1 (docs/08_API_V1.md).
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json

from ansible.module_utils.basic import env_fallback
from ansible.module_utils.six.moves.urllib.parse import quote, urlencode
from ansible.module_utils.urls import fetch_url

API_ARGS = dict(
    endpoint=dict(type='str', required=True, fallback=(env_fallback, ['MAGICDNS_ENDPOINT'])),
    token=dict(type='str', required=True, no_log=True, fallback=(env_fallback, ['MAGICDNS_TOKEN'])),
    validate_certs=dict(type='bool', default=True),
    timeout=dict(type='int', default=30),
)


def fqdn(name):
    """Lowercase name with trailing dot, as the API returns names."""
    return name.rstrip('.').lower() + '.'


def owner_fqdn(name, zone_name):
    """Absolute owner of a record name given as "@", relative ("www") or absolute ("www.corp.test.")."""
    zone = fqdn(zone_name)
    if name in ('@', '', zone, zone.rstrip('.')):
        return zone
    if name.endswith('.'):
        return name.lower()
    return fqdn(name + '.' + zone)


class MagicDNSError(Exception):
    def __init__(self, status, message, errors=None):
        super(MagicDNSError, self).__init__(message)
        self.status = status
        self.errors = errors or {}


class MagicDNSClient(object):
    def __init__(self, module):
        self.module = module
        endpoint = module.params['endpoint'].rstrip('/')
        if endpoint.endswith('/api/v1'):
            endpoint = endpoint[:-len('/api/v1')]
        self.base = endpoint + '/api/v1'

    def request(self, method, path, body=None, query=None):
        """Returns the decoded JSON body (None for 204/404 on GET); raises MagicDNSError on API errors."""
        url = self.base + path
        if query:
            url += '?' + urlencode(query)
        headers = {
            'Authorization': 'Bearer ' + self.module.params['token'],
            'Accept': 'application/json',
            'Content-Type': 'application/json',
        }
        data = json.dumps(body) if body is not None else None
        resp, info = fetch_url(self.module, url, data=data, headers=headers, method=method,
                               timeout=self.module.params['timeout'])
        status = info.get('status', -1)
        # On HTTP errors fetch_url has already read the body into info['body'].
        raw = resp.read() if resp is not None and status < 400 else info.get('body', b'')
        if status == 404 and method == 'GET':
            return None
        if status < 200 or status >= 300:
            message, errors = info.get('msg', ''), {}
            try:
                payload = json.loads(raw)
                message, errors = payload.get('message', message), payload.get('errors', {})
            except (TypeError, ValueError):
                pass
            raise MagicDNSError(status, 'MagicDNS API %s %s -> %s: %s' % (method, path, status, message), errors)
        if not raw:
            return None
        return json.loads(raw)

    # --- helpers ---

    def zone(self, key):
        """Zone by ULID or name, or None."""
        found = self.request('GET', '/zones/' + quote(key, safe=''))
        return found['data'] if found else None

    def zones(self):
        out, page = [], 1
        while True:
            res = self.request('GET', '/zones', query={'page': page, 'per_page': 200})
            out.extend(res['data'])
            if page >= res.get('meta', {}).get('last_page', page):
                return out
            page += 1

    def records(self, zone_id, rrtype=None):
        query = {'filter[type]': rrtype} if rrtype else None
        return self.request('GET', '/zones/%s/records' % quote(zone_id, safe=''), query=query)['data']


def fail(module, err):
    module.fail_json(msg=str(err), status=err.status, errors=err.errors)
