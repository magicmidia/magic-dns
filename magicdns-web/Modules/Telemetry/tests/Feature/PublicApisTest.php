<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Support\SessionKey;
use Modules\Core\Enums\Role;
use Modules\Telemetry\Jobs\DeliverWebhookJob;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\PublicApi;
use Modules\Telemetry\Models\PublicApiKey;
use Modules\Telemetry\Models\Webhook;
use Modules\Telemetry\Support\Webhooks\Webhooks;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Data\ZoneData;

beforeEach(function () {
    Http::preventStrayRequests();
    $this->actingAs(userWithRole(Role::Admin));
    $zone = app(CreateZoneAction::class)->handle(new ZoneData(name: 'pub.test', soa_primary_ns: 'ns1.pub.test', soa_admin_email: 'hostmaster@pub.test'));
    app(UpsertRecordAction::class)->handle($zone, RecordData::from(['type' => 'A', 'name' => 'www', 'content' => '192.0.2.10', 'ttl' => 300]));
    app(CreateZoneAction::class)->handle(new ZoneData(name: 'corp.test', soa_primary_ns: 'ns1.corp.test', soa_admin_email: 'hostmaster@corp.test', visibility: 'internal'));
    app(CreateZoneAction::class)->handle(new ZoneData(name: '2.0.192.in-addr.arpa', soa_primary_ns: 'ns1.pub.test', soa_admin_email: 'hostmaster@pub.test'));
});

function seededApi(string $path): PublicApi
{
    return PublicApi::query()->where('path', $path)->sole();
}

/**
 * @param  array<string, mixed>  $changes
 */
function publishApi(PublicApi $api, array $changes = []): void
{
    test()->put("/integrations/apis/{$api->id}", [...$api->only(['name', 'description', 'method', 'path', 'source', 'format', 'fields', 'include_internal',
        'include_reverse', 'auth', 'rpm', 'daily_quota', 'cache_ttl', 'cors', 'log_calls']), 'published' => true, ...$changes])->assertSessionHasNoErrors();
}

it('serves only published APIs and never internal or reverse zones without their switch', function () {
    $whois = seededApi('/public/v1/whois/{dominio}');
    expect(PublicApi::query()->count())->toBe(5)->and(PublicApi::query()->where('published', true)->exists())->toBeFalse();
    $this->getJson('/public/v1/whois/pub.test')->assertNotFound();

    publishApi($whois, ['cache_ttl' => 0]);
    $this->getJson('/public/v1/whois/PUB.test.')->assertOk()->assertHeader('Access-Control-Allow-Origin', '*')
        ->assertJson(['domain' => 'pub.test', 'status' => 'active', 'nameservers' => ['ns1.pub.test'], 'dnssec' => ['signed' => false]])->assertJsonMissingPath('contact');
    expect($this->get('/public/v1/whois/pub.test?format=text')->assertOk()->getContent())->toContain("domain: pub.test\n")->toContain("nameservers: ns1.pub.test\n");
    $this->getJson('/public/v1/whois/corp.test')->assertNotFound();
    $this->getJson('/public/v1/whois/2.0.192.in-addr.arpa')->assertNotFound();
    $this->getJson('/public/v1/whois/bad_name!')->assertStatus(422);

    publishApi($whois, ['cache_ttl' => 0, 'include_internal' => true, 'include_reverse' => true]);
    $this->getJson('/public/v1/whois/corp.test')->assertOk();
    $this->getJson('/public/v1/whois/2.0.192.in-addr.arpa')->assertOk();

    publishApi(seededApi('/public/v1/dns/{nome}/{tipo}'), ['cache_ttl' => 0]);
    $this->getJson('/public/v1/dns/www.pub.test/a')->assertOk()->assertJson(['zone' => 'pub.test', 'records' => [['type' => 'A', 'content' => '192.0.2.10', 'ttl' => 300]]]);
    $this->getJson('/public/v1/dns/x.corp.test/A')->assertNotFound();

    publishApi(seededApi('/public/v1/disponibilidade/{dominio}'), ['cache_ttl' => 0]);
    $this->getJson('/public/v1/disponibilidade/pub.test')->assertJson(['available' => false]);
    $this->getJson('/public/v1/disponibilidade/corp.test')->assertJson(['available' => true]);

    $this->put("/integrations/apis/{$whois->id}", [...$whois->only(['name', 'method', 'source', 'format', 'fields', 'include_internal', 'include_reverse', 'auth', 'rpm',
        'daily_quota', 'cache_ttl', 'cors', 'log_calls', 'published']), 'path' => '/public/v1/status/{a}/{b}'])->assertSessionHasErrors('path');
});

it('checks keys, their APIs and origins, and limits per IP with 24 h counters', function () {
    $status = seededApi('/public/v1/status');
    $domains = seededApi('/public/v1/dominios');
    publishApi($status);
    publishApi($domains);

    $this->post('/integrations/api-keys', ['name' => 'site', 'type' => 'internal', 'expires_in_days' => 90, 'apis' => [$status->id],
        'origins' => ['https://www.site.test', '10.0.0.0/8'], 'rpm' => 100])->assertSessionHasNoErrors()->assertInertiaFlash('apiKey.id');
    $plain = session(SessionKey::FLASH_DATA)['apiKey']['key'];
    expect($plain)->toStartWith('mdns_int_')->and(PublicApiKey::query()->sole()->hash)->toBe(hash('sha256', $plain));

    $this->getJson('/public/v1/status')->assertUnauthorized();
    $this->withHeaders(['X-API-Key' => $plain])->getJson('/public/v1/dominios')->assertForbidden();
    $this->withHeaders(['X-API-Key' => $plain, 'Origin' => 'https://evil.test'])->getJson('/public/v1/status')->assertForbidden();
    $this->withHeaders(['X-API-Key' => $plain, 'Origin' => 'https://www.site.test'])->getJson('/public/v1/status')->assertOk()->assertJsonStructure(['servers', 'generated_at']);
    $this->withHeaders(['X-API-Key' => $plain, 'Origin' => 'https://evil.test'])->withServerVariables(['REMOTE_ADDR' => '10.9.8.7'])->getJson('/public/v1/status')->assertOk();

    $this->post('/integrations/api-keys/'.PublicApiKey::query()->sole()->id.'/revoke')->assertSessionHasNoErrors();
    $this->withHeaders(['X-API-Key' => $plain, 'Origin' => 'https://www.site.test'])->getJson('/public/v1/status')->assertUnauthorized();

    $availability = seededApi('/public/v1/disponibilidade/{dominio}');
    publishApi($availability, ['rpm' => 2]);
    $this->getJson('/public/v1/disponibilidade/a.test')->assertOk();
    $this->getJson('/public/v1/disponibilidade/b.test')->assertOk();
    $this->getJson('/public/v1/disponibilidade/c.test')->assertStatus(429)->assertHeader('Retry-After');
    $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.7'])->getJson('/public/v1/disponibilidade/c.test')->assertOk();

    $this->get('/integrations/apis')->assertInertia(fn ($page) => $page->component('Telemetry::PublicApis', false)
        ->where('apis', fn ($apis) => collect($apis)->firstWhere('id', $availability->id)['calls_24h'] === 4 && collect($apis)->firstWhere('id', $availability->id)['denied_24h'] === 1)
        ->where('kpis.published', 3));
});

it('signs webhook deliveries, retries failures and sends the test event', function () {
    Http::fake(['hooks.test/ok' => Http::response('', 200), 'hooks.test/down' => Http::response('', 503)]);
    $secret = 'a-long-webhook-signing-secret';
    $this->post('/integrations/webhooks', ['url' => 'https://hooks.test/ok', 'format' => 'json', 'secret' => $secret, 'retries' => 3, 'timeout' => 5,
        'events' => ['node_down'], 'active' => true])->assertSessionHasNoErrors();
    $webhook = Webhook::query()->sole();

    $this->post("/integrations/webhooks/{$webhook->id}/test")->assertSessionHas('success');
    Webhooks::incidentOpened(Incident::query()->create(['severity' => 'crit', 'category' => 'heartbeat_lost', 'title' => 'Heartbeat lost: ns1', 'fingerprint' => 'hb:1', 'last_seen_at' => now()]));

    Http::assertSent(fn (Request $r): bool => $r->header('X-MagicDNS-Event')[0] === 'node_down'
        && $r->header('X-MagicDNS-Signature')[0] === 'sha256='.hash_hmac('sha256', $r->body(), $secret) && $r['data']['category'] === 'heartbeat_lost');
    Http::assertSent(fn (Request $r): bool => $r->header('X-MagicDNS-Event')[0] === 'test');
    expect($webhook->fresh()->last_status)->toBe(200);

    // A failing destination throws so the queue retries (tries = 1 + retries).
    $this->put("/integrations/webhooks/{$webhook->id}", ['url' => 'https://hooks.test/down', 'format' => 'chat', 'secret' => '', 'retries' => 3, 'timeout' => 5,
        'events' => ['node_down'], 'active' => true])->assertSessionHasNoErrors();
    expect($webhook->fresh()->secret)->toBe($secret);
    $job = new DeliverWebhookJob($webhook->id, Webhooks::testPayload());
    expect($job->tries)->toBe(4)->and(fn () => $job->handle())->toThrow(RuntimeException::class);
    expect($webhook->fresh()->last_status)->toBe(503);
    Http::assertSent(fn (Request $r): bool => $r->url() === 'https://hooks.test/down' && $r['text'] === '[MagicDNS] '.__('MagicDNS test event'));
});
