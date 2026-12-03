<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Inertia\Support\SessionKey;
use Modules\Core\Enums\Role;
use Modules\Core\Support\Notifier;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Telemetry\Actions\NotifyIncidentAction;
use Modules\Telemetry\Jobs\SyncZabbixJob;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\Integration;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Models\Webhook;
use Modules\Telemetry\Settings\TelemetrySettings;
use Modules\Telemetry\Support\Logs\LogExporter;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Events\ZoneUpdatedEvent;
use Modules\Zones\Models\Zone;

beforeEach(function () {
    Http::preventStrayRequests();
    $this->actingAs(userWithRole(Role::Admin));
});

it('tests Zabbix, Grafana and Elasticsearch against fake servers and never returns their secrets', function () {
    Http::fake([
        'zabbix.test/*' => Http::sequence()->push(['jsonrpc' => '2.0', 'result' => '7.0.0'])->push(['jsonrpc' => '2.0', 'error' => ['data' => 'Not authorized.']]),
        'grafana.test/api/org' => Http::response(['id' => 1]),
        'grafana.test/*' => Http::response(['uid' => 'magicdns']), // provisioning on connect
        'es.test/' => Http::response(['version' => ['number' => '8.15.0']]),
    ]);

    $this->put('/integrations/zabbix', ['url' => 'https://zabbix.test', 'token' => 'zbx-secret', 'host_group' => 'DNS'])->assertSessionHasNoErrors();
    $this->put('/integrations/grafana', ['url' => 'https://grafana.test', 'token' => 'graf-secret', 'annotations' => true])->assertSessionHasNoErrors();
    $this->put('/integrations/elasticsearch', ['url' => 'https://es.test', 'api_key' => 'es-secret', 'index' => 'magicdns-logs', 'streams' => ['audit']])->assertSessionHasNoErrors();

    $this->post('/integrations/zabbix/test')->assertSessionHas('error', __('Zabbix refused the token: :error', ['error' => 'Not authorized.']));
    $this->post('/integrations/grafana/test')->assertSessionHas('success', __('Connection OK.'));
    $this->post('/integrations/elasticsearch/test')->assertSessionHas('success', __('Connection OK.'));
    Http::assertSent(fn (Request $r): bool => $r->url() === 'https://grafana.test/api/org' && $r->header('Authorization')[0] === 'Bearer graf-secret');
    Http::assertSent(fn (Request $r): bool => $r->url() === 'https://es.test/' && $r->header('Authorization')[0] === 'ApiKey es-secret');

    // An empty secret on edit keeps the stored one.
    $this->put('/integrations/grafana', ['url' => 'https://grafana.test', 'token' => '', 'annotations' => false])->assertSessionHasNoErrors();
    expect(Integration::ofType('grafana')->config['token'])->toBe('graf-secret');

    $page = $this->get('/integrations')->assertOk()->assertInertia(fn ($page) => $page->component('Telemetry::Integrations', false)
        ->where('integrations.0.type', 'zabbix')->where('integrations.0.secrets_set', ['token'])->where('integrations.0.last_error', fn ($e) => str_contains((string) $e, 'Not authorized')));
    expect($page->getContent())->not->toContain('zbx-secret')->not->toContain('graf-secret')->not->toContain('es-secret');
});

it('serves /metrics to the Prometheus integration token only from its networks, with constant labels', function () {
    $this->put('/integrations/prometheus', ['networks' => ['10.0.0.0/8'], 'labels' => ['site=gru']])->assertSessionHasNoErrors()
        ->assertInertiaFlash('integration.type', 'prometheus');
    $token = session(SessionKey::FLASH_DATA)['integration']['token'];

    $this->withToken($token)->withServerVariables(['REMOTE_ADDR' => '192.0.2.1'])->get('/metrics')->assertForbidden();
    $body = $this->withToken($token)->withServerVariables(['REMOTE_ADDR' => '10.1.2.3'])->get('/metrics')->assertOk()->getContent();
    expect($body)->toContain('magicdns_nodes{site="gru",state="online"} 0');
    $this->withToken('wrong')->withServerVariables(['REMOTE_ADDR' => '10.1.2.3'])->get('/metrics')->assertUnauthorized();
});

it('holds a zone deletion sent with the Terraform token until it is confirmed on the Web', function () {
    $zone = app(CreateZoneAction::class)->handle(new ZoneData(name: 'tf.test', soa_primary_ns: 'ns1.tf.test', soa_admin_email: 'hostmaster@tf.test'));
    $this->put('/integrations/terraform', ['block_zone_deletion' => true])->assertSessionHasNoErrors()
        ->assertInertiaFlash('integration.type', 'terraform');
    $token = session(SessionKey::FLASH_DATA)['integration']['token'];
    expect(session(SessionKey::FLASH_DATA)['integration']['snippet'])->toContain('provider "magicdns"')->toContain($token);

    app('auth')->forgetGuards();
    $this->withToken($token)->deleteJson("/api/v1/zones/{$zone->id}")->assertStatus(409)->assertJson(['pending_confirmation' => true]);
    expect(Zone::query()->whereKey($zone->id)->exists())->toBeTrue()
        ->and(Integration::ofType('terraform')->info['pending_deletions'][0])->toMatchArray(['zone_id' => strtolower($zone->id), 'zone' => 'tf.test.']);

    $this->post('/integrations/terraform/deletions/'.strtolower($zone->id), ['confirm' => true])->assertSessionHas('success', __('Zone deleted.'));
    expect(Zone::query()->whereKey($zone->id)->exists())->toBeFalse()->and(Integration::ofType('terraform')->info['pending_deletions'])->toBe([]);

    $this->delete('/integrations/terraform')->assertSessionHasNoErrors();
    app('auth')->forgetGuards();
    $this->withToken($token)->getJson('/api/v1/zones')->assertUnauthorized();
});

it('validates and sends Teams channels and applies the channel options', function () {
    Http::fake();
    $this->travelTo(now()->setTime(12, 0));
    $this->post('/alerting/channels', ['name' => 'Teams', 'type' => 'teams', 'config' => ['url' => 'https://evil.test/hook'], 'min_severity' => 'warn', 'enabled' => true])
        ->assertSessionHasErrors('config.url');
    $this->post('/alerting/channels', ['name' => 'Teams', 'type' => 'teams', 'config' => ['url' => 'https://acme.webhook.office.com/webhookb2/x'], 'min_severity' => 'warn', 'enabled' => true,
        'options' => ['quiet_hours' => ['start' => '00:00', 'end' => '23:59'], 'group_by_incident' => true, 'auto_resolve' => false]])->assertSessionHasNoErrors();
    expect(NotificationChannel::query()->sole()->options)->toMatchArray(['group_by_incident' => true, 'auto_resolve' => false]);

    $incident = Incident::query()->create(['severity' => 'warn', 'category' => 'heartbeat_lost', 'title' => 'Heartbeat lost: ns1', 'fingerprint' => 'hb:x', 'last_seen_at' => now()]);
    $notify = app(NotifyIncidentAction::class);
    $notify->handle($incident, 'opened');   // quiet hours: warn is held
    $notify->handle($incident, 'resolved'); // auto_resolve off
    Http::assertNothingSent();

    $incident->update(['severity' => 'crit']);
    $notify->handle($incident, 'opened');   // crit passes quiet hours
    Http::assertSent(fn (Request $r): bool => $r['type'] === 'message' && $r['attachments'][0]['content']['body'][0]['color'] === 'Attention');
});

it('ships audit rows to the Elasticsearch bulk API', function () {
    Http::fake(['es.test/_bulk' => Http::response(['errors' => false])]);
    LogExporter::send('elasticsearch', 'https://es.test', 'json', [LogExporter::testEvent()], ['index' => 'magicdns-logs', 'api_key' => 'k']);

    Http::assertSent(function (Request $r): bool {
        [$action, $doc] = explode("\n", $r->body());

        return $r->url() === 'https://es.test/_bulk' && json_decode($action, true) === ['index' => ['_index' => 'magicdns-logs']]
            && json_decode($doc, true)['action'] === 'magicdns.test' && $r->header('Content-Type')[0] === 'application/x-ndjson';
    });
});

it('creates the missing Zabbix hosts and items and pushes node and zone values', function () {
    $zone = app(CreateZoneAction::class)->handle(new ZoneData(name: 'zbx.test', soa_primary_ns: 'ns1.zbx.test', soa_admin_email: 'hostmaster@zbx.test'));
    $node = Node::query()->create(['name' => 'ns1', 'role' => 'secondary']);
    DB::table('nodes')->where('id', $node->id)->update(['status' => 'online', 'metrics' => json_encode(['qps' => 12.5, 'latency_p99_us' => 2500])]);
    NodeZoneSync::query()->create(['node_id' => $node->id, 'zone_id' => $zone->id, 'status' => 'synced', 'synced_serial' => 1, 'lag_ms' => 1500]);
    Http::fake(['zabbix.test/*' => fn (Request $r) => Http::response(['jsonrpc' => '2.0', 'id' => 1, 'result' => match ($r['method']) {
        'hostgroup.get' => [['groupid' => '7']],
        // The node host exists with one item; the zone host is new.
        'host.get' => [['hostid' => '10', 'host' => 'magicdns-node-ns1', 'items' => [['key_' => 'magicdns.available']]]],
        'host.create' => ['hostids' => ['11']],
        'item.create' => ['itemids' => ['1', '2', '3', '4', '5', '6']],
        default => ['response' => 'success'],
    }])]);
    Integration::query()->create(['type' => 'zabbix', 'config' => ['url' => 'https://zabbix.test', 'token' => 'zbx-secret', 'host_group' => 'DNS'], 'enabled' => true]);

    SyncZabbixJob::dispatch();

    $sent = fn (string $method) => Http::recorded(fn (Request $r): bool => $r['method'] === $method)->first()[0]->data()['params'];
    expect($sent('host.create'))->toBe([['host' => 'magicdns-zone-zbx.test', 'groups' => [['groupid' => '7']]]])
        ->and(collect($sent('item.create'))->map(fn (array $i): string => $i['hostid'].' '.$i['key_'])->all())->toBe([
            '10 magicdns.qps', '10 magicdns.latency_p99', '10 magicdns.sync_lag', '11 magicdns.synced', '11 magicdns.nodes', '11 magicdns.sync_lag',
        ])
        ->and(collect($sent('history.push'))->mapWithKeys(fn (array $v): array => [$v['host'].' '.$v['key'] => $v['value']])->all())->toMatchArray([
            'magicdns-node-ns1 magicdns.available' => 1, 'magicdns-node-ns1 magicdns.qps' => 12.5, 'magicdns-node-ns1 magicdns.latency_p99' => 0.0025,
            'magicdns-node-ns1 magicdns.sync_lag' => 1.5, 'magicdns-zone-zbx.test magicdns.synced' => 1, 'magicdns-zone-zbx.test magicdns.nodes' => 1,
        ]);
    Http::assertSent(fn (Request $r): bool => $r->header('Authorization')[0] === 'Bearer zbx-secret');
    expect(Integration::ofType('zabbix'))->last_error->toBeNull()->last_sync_at->not->toBeNull();
});

it('provisions the Grafana data source and dashboard and annotates zone publications', function () {
    Http::fake(['grafana.test/*' => fn (Request $r) => match ($r->method().' '.parse_url($r->url(), PHP_URL_PATH)) {
        'PUT /api/datasources/uid/magicdns' => Http::response(['message' => 'not found'], 404),
        'GET /api/folders' => Http::response([['uid' => 'other', 'title' => 'Other']]),
        'POST /api/folders' => Http::response(['uid' => 'f-dns', 'title' => 'DNS']),
        default => Http::response(['status' => 'success']),
    }]);
    // Without a Prometheus URL: folder and dashboard only, and the card says why there is no data source.
    $hint = __('Enter the Prometheus URL to create the data source.');
    $this->put('/integrations/grafana', ['url' => 'https://grafana.test', 'token' => 'graf-secret', 'folder' => 'DNS', 'annotations' => true])
        ->assertSessionHas('error', $hint);
    Http::assertNotSent(fn (Request $r): bool => str_contains($r->url(), '/api/datasources'));
    Http::assertSent(fn (Request $r): bool => $r->url() === 'https://grafana.test/api/dashboards/db' && $r['folderUid'] === 'f-dns'
        && $r['dashboard']['uid'] === 'magicdns' && count($r['dashboard']['panels']) === 5);
    expect(Integration::ofType('grafana'))->last_error->toBe($hint)->last_sync_at->not->toBeNull();

    $this->put('/integrations/grafana', ['url' => 'https://grafana.test', 'token' => '', 'folder' => 'DNS', 'annotations' => true, 'prometheus_url' => 'http://prom.test:9090'])
        ->assertSessionHas('success', __('Integration saved.'));
    Http::assertSent(fn (Request $r): bool => $r->method() === 'POST' && $r->url() === 'https://grafana.test/api/datasources' && $r['uid'] === 'magicdns'
        && $r['type'] === 'prometheus' && $r['url'] === 'http://prom.test:9090');
    expect(Integration::ofType('grafana')->last_error)->toBeNull();

    $zone = app(CreateZoneAction::class)->handle(new ZoneData(name: 'graf.test', soa_primary_ns: 'ns1.graf.test', soa_admin_email: 'hostmaster@graf.test'));
    event(new ZoneUpdatedEvent($zone->id, 'rev', 42));
    Http::assertSent(fn (Request $r): bool => $r->url() === 'https://grafana.test/api/annotations' && $r['dashboardUID'] === 'magicdns'
        && in_array('graf.test.', $r['tags'], true) && str_contains($r['text'], '42') && $r->header('Authorization')[0] === 'Bearer graf-secret');

    $this->post('/integrations/grafana/sync')->assertSessionHas('success', __('Integration synchronized.'));
});

it('refuses internal destinations on save and on send once the switch is off', function () {
    Http::fake();
    $webhook = Webhook::query()->create(['url' => 'http://10.0.0.5/hook', 'format' => 'json', 'retries' => 0, 'timeout' => 5, 'events' => ['expiring'], 'active' => true]);
    Integration::query()->create(['type' => 'grafana', 'config' => ['url' => 'http://127.0.0.1:3000', 'token' => 't'], 'enabled' => true]);

    $this->put('/integrations/destinations', ['allow_internal_destinations' => false])->assertSessionHasNoErrors();
    expect(app(TelemetrySettings::class)->allow_internal_destinations)->toBeFalse();

    $this->post('/integrations/webhooks', ['url' => 'http://192.168.1.10/hook', 'format' => 'json', 'retries' => 0, 'timeout' => 5, 'events' => ['expiring'], 'active' => true])
        ->assertSessionHasErrors('url');
    $this->put('/integrations/zabbix', ['url' => 'http://[::1]/zabbix', 'token' => 'z'])->assertSessionHasErrors('url');
    $public = __('The destination must be a public address (internal destinations are disabled).');
    $this->post('/integrations/grafana/test')->assertSessionHas('error', $public);
    $this->post("/integrations/webhooks/{$webhook->id}/test")->assertSessionHas('error', $public);
    Http::assertNothingSent();

    // Syslog export (host:port): refused on save, on test and on send.
    $syslog = ['export_destination' => 'syslog_tls', 'export_address' => 'tcp://127.0.0.1:514', 'export_format' => 'rfc5424'];
    $this->post('/settings/log-retention/export/test', $syslog)->assertSessionHasErrors(['export_address' => $public]);
    expect(fn () => LogExporter::send('syslog_tls', '[fd00::1]:6514', 'json', [LogExporter::testEvent()]))->toThrow(InvalidArgumentException::class, $public);
});

it('forwards notification center events to the signed webhooks subscribed to them', function () {
    Http::fake();
    $webhook = Webhook::query()->create(['url' => 'https://hooks.test/in', 'format' => 'json', 'secret' => 'a-very-long-shared-secret', 'retries' => 0, 'timeout' => 5,
        'events' => ['expiring'], 'active' => true]);

    Notifier::send('expiring', 'API token "ci" expires in 3 days', 'Renew it.', subject: 'token:ci');
    Notifier::send('backup_done', 'Backup done', 'ok', subject: 'b1'); // not subscribed

    Http::assertSentCount(1);
    Http::assertSent(fn (Request $r): bool => $r->url() === $webhook->url && $r['event'] === 'expiring' && $r['data']['body'] === 'Renew it.'
        && $r->header('X-MagicDNS-Signature')[0] === 'sha256='.hash_hmac('sha256', $r->body(), 'a-very-long-shared-secret'));
});
