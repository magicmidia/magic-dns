import json

import pytest
from ansible.module_utils.testing import patch_module_args

from ansible_collections.magicdns.dns.plugins.module_utils import api
from ansible_collections.magicdns.dns.plugins.modules import api_token, filter_policy, record, zone

DAYS = ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun')
POLICY_DEFAULTS = dict(priority=None, target_cidrs_v4=[], target_cidrs_v6=[], target_macs=[], target_client_ids=[],
                       block_mode='zero_ip', custom_block_ipv4=None, custom_block_ipv6=None, safe_search_enabled=False,
                       blocked_services=[], blocklist_ids=[], schedule=None, enabled=True, log_mode='full')


class FakeAPI(object):
    """In-memory API v1 that normalizes names like the real one (lowercase FQDN with trailing dot)."""

    def __init__(self):
        self.zones, self.records, self.calls, self.seq = {}, {}, [], 0
        self.policies, self.tokens = {}, {}

    def find_zone(self, key):
        for z in self.zones.values():
            if key == z['id'] or api.fqdn(key) == z['name']:
                return z
        return None

    def __call__(self, method, path, body=None, query=None):
        self.calls.append((method, path))
        parts = path.strip('/').split('/')
        if parts[0] == 'filtering':
            return self.policy(method, parts[2:], body, query)
        if parts[0] == 'tokens':
            return self.token(method, parts[1:], body)
        if method == 'POST' and parts == ['zones']:
            self.seq += 1
            z = dict(id='Z%d' % self.seq, name=api.fqdn(body['name']), type=body['type'], view='default', view_id='V0',
                     dnssec=False, forwarders=[], cluster_ids=[],
                     soa=dict(primary_ns=api.fqdn(body['soa_primary_ns']), admin_email=body['soa_admin_email'],
                              refresh=3600, retry=600, expire=1209600, minimum=300))
            self.zones[z['id']] = z
            return {'data': z}
        z = self.find_zone(parts[1])
        if z is None:
            return None
        if len(parts) == 2:
            if method == 'GET':
                return {'data': z}
            if method == 'PUT':
                for key, value in body.items():
                    if key.startswith('soa_'):
                        z['soa'][key[4:]] = value
                return {'data': z}
            del self.zones[z['id']]
            return None
        if parts[2] == 'dnssec':
            z['dnssec'] = body['enabled']
            return {'data': z}
        recs = self.records.setdefault(z['id'], [])
        if method == 'GET':
            return {'data': [r for r in recs if not query or r['type'] == query['filter[type]']]}
        if method == 'POST':
            self.seq += 1
            rec = dict(id='R%d' % self.seq, ttl=3600, priority=None, disabled=False, comment=None)
            recs.append(rec)
        else:
            rec = [r for r in recs if r['id'] == parts[3]][0]
            if method == 'DELETE':
                recs.remove(rec)
                return None
        rec.update(dict((k, v) for k, v in body.items() if k != 'ptr'))
        rec['name'] = api.owner_fqdn(body['name'], z['name'])
        return {'data': rec}

    def policy(self, method, parts, body, query):
        """POST/PUT replace the whole policy from defaults, like PolicyData; MACs are lowercased."""
        if method == 'GET':
            return {'data': [p for p in self.policies.values() if query['filter[name]'].lower() in p['name'].lower()]}
        if method == 'DELETE':
            del self.policies[parts[0]]
            return None
        self.seq += 1
        pol = dict(POLICY_DEFAULTS, id=parts[0] if parts else 'P%d' % self.seq)
        pol.update(body)
        pol['target_macs'] = [m.lower() for m in pol['target_macs']]
        if pol['schedule']:
            pol['schedule']['days'] = dict((d, pol['schedule']['days'].get(d, [])) for d in DAYS)
        pol['priority'] = pol['priority'] or 10 * len(self.policies) + 10
        self.policies[pol['id']] = pol
        return {'data': pol}

    def token(self, method, parts, body):
        if method == 'GET':
            return {'data': list(self.tokens.values())}
        if method == 'DELETE':
            del self.tokens[parts[0]]
            return None
        self.seq += 1
        tok = dict(id='T%d' % self.seq, name=body['name'], abilities=body['abilities'], zone_ids=body.get('zone_ids'))
        self.tokens[tok['id']] = tok
        return {'data': tok, 'token': tok['id'] + '|plain'}


@pytest.fixture
def fake(monkeypatch):
    f = FakeAPI()
    monkeypatch.setattr(api.MagicDNSClient, 'request', lambda self, *a, **kw: f(*a, **kw))
    return f


def run(module, capsys, **args):
    args.update(endpoint='https://dns.test', token='t')
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            module.main()
    return json.loads(capsys.readouterr().out)


def test_owner_fqdn():
    assert api.owner_fqdn('@', 'Corp.Test') == 'corp.test.'
    assert api.owner_fqdn('www', 'corp.test.') == 'www.corp.test.'
    assert api.owner_fqdn('WWW.corp.test.', 'corp.test') == 'www.corp.test.'


def test_zone_lifecycle(fake, capsys):
    spec = dict(name='Corp.Test', soa_primary_ns='ns1.corp.test', soa_admin_email='hostmaster@corp.test')
    assert run(zone, capsys, **spec)['changed'] is True
    assert run(zone, capsys, **spec)['changed'] is False

    out = run(zone, capsys, soa_refresh=7200, dnssec=True, **spec)
    assert out['changed'] is True
    assert out['zone']['soa']['refresh'] == 7200 and out['zone']['dnssec'] is True
    assert ('PUT', '/zones/Z1') in fake.calls

    assert run(zone, capsys, name='corp.test', state='absent')['changed'] is True
    assert fake.zones == {}


def test_record_lifecycle(fake, capsys):
    run(zone, capsys, name='corp.test', soa_primary_ns='ns1.corp.test', soa_admin_email='hostmaster@corp.test')
    spec = dict(zone='corp.test', type='a', name='www', content='192.0.2.10', ttl=300)
    created = run(record, capsys, **spec)
    assert created['changed'] is True and created['record']['name'] == 'www.corp.test.'
    assert run(record, capsys, **spec)['changed'] is False

    spec['ttl'] = 600
    assert run(record, capsys, **spec)['changed'] is True
    assert fake.records['Z1'][0]['ttl'] == 600 and len(fake.records['Z1']) == 1

    assert run(record, capsys, state='absent', **spec)['changed'] is True
    assert fake.records['Z1'] == []
    spec['zone'] = 'gone.test'
    assert run(record, capsys, state='absent', **spec)['changed'] is False


def test_filter_policy_lifecycle(fake, capsys):
    spec = dict(name='Office', target_macs=['AA:BB:CC:DD:EE:FF'], block_mode='nxdomain',
                schedule=dict(timezone='UTC', days=dict(mon=[['08:00', '18:00']])))
    assert run(filter_policy, capsys, **spec)['changed'] is True
    assert run(filter_policy, capsys, **spec)['changed'] is False  # MAC and schedule compared as the API stores them

    out = run(filter_policy, capsys, name='Office', safe_search_enabled=True, schedule={})
    assert out['changed'] is True
    # PUT replaces the policy: options the task does not set keep their values.
    assert out['policy']['block_mode'] == 'nxdomain' and out['policy']['target_macs'] == ['aa:bb:cc:dd:ee:ff']
    assert out['policy']['safe_search_enabled'] is True

    assert run(filter_policy, capsys, name='Office', state='absent')['changed'] is True
    assert fake.policies == {}


def test_api_token(fake, capsys):
    spec = dict(name='ci', abilities=['zones:read', 'records:write'])
    created = run(api_token, capsys, **spec)
    assert created['changed'] is True and created['secret'] == created['api_token']['id'] + '|plain'

    again = run(api_token, capsys, name='ci', abilities=['records:write', 'zones:read'])
    assert again['changed'] is False and 'secret' not in again
    assert run(api_token, capsys, name='ci', abilities=['zones:write']).get('failed') is True

    assert run(api_token, capsys, name='ci', state='absent')['changed'] is True
    assert fake.tokens == {}


def test_client_http(monkeypatch):
    """The real request(): bearer header, JSON body, 404 on GET = None, 422 = MagicDNSError with field errors."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from ansible.module_utils.basic import AnsibleModule

    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen['auth'] = self.headers['Authorization']
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            seen['body'] = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            payload = json.dumps({'message': 'invalid', 'errors': {'name': ['taken']}}).encode()
            self.send_response(422)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(payload)

    srv = HTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with patch_module_args({'endpoint': 'http://127.0.0.1:%d/api/v1/' % srv.server_port, 'token': 'secret'}):
            module = AnsibleModule(argument_spec=dict(api.API_ARGS))
        client = api.MagicDNSClient(module)
        assert client.zone('corp.test') is None
        assert seen['auth'] == 'Bearer secret'
        with pytest.raises(api.MagicDNSError) as err:
            client.request('POST', '/zones', {'name': 'corp.test'})
        assert err.value.status == 422 and err.value.errors == {'name': ['taken']}
        assert seen['body'] == {'name': 'corp.test'}
    finally:
        srv.shutdown()
