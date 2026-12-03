<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Support\SessionKey;
use Modules\Core\Enums\Role;
use Modules\Telemetry\Actions\NotifyIncidentAction;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\Integration;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Support\Logs\LogExporter;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Models\Zone;

beforeEach(function () {
    Http::preventStrayRequests();
    $this->actingAs(userWithRole(Role::Admin));
});

it('tests Zabbix, Grafana and Elasticsearch against fake servers and never returns their secrets', function () {
    Http::fake([
        'zabbix.test/*' => Http::sequence()->push(['jsonrpc' => '2.0', 'result' => '7.0.0'])->push(['jsonrpc' => '2.0', 'error' => ['data' => 'Not authorized.']]),
        'grafana.test/api/org' => Http::response(['id' => 1]),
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
    config(['telemetry.notifications.allow_private_hosts' => true]);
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
