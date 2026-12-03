<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Core\Enums\Role;
use Modules\Nodes\Actions\RecordHeartbeatAction;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Online;
use Modules\Telemetry\Actions\RunDetectorsAction;
use Modules\Telemetry\Models\Incident;

beforeEach(fn () => $this->travelTo(CarbonImmutable::parse('2026-12-02 10:00:00', 'UTC')));

function alertNode(): Node
{
    $node = Node::query()->create(['name' => 'ns1.alerts.corp', 'role' => 'secondary', 'last_heartbeat_at' => now()]);
    $node->status->transitionTo(Online::class);

    return $node->refresh();
}

/**
 * @param  list<array<string, mixed>>  $alerts
 */
function beat(Node $node, array $alerts): void
{
    app(RecordHeartbeatAction::class)->handle($node->refresh(), '0.13.0', [], null, ['alerts' => $alerts, 'metrics' => ['qps' => 12.5]]);
}

function runDetectors(): void
{
    app(RunDetectorsAction::class)->handle();
}

function zoneRow(): string
{
    $viewId = strtolower((string) Str::ulid());
    DB::table('views')->insert(['id' => $viewId, 'name' => 'v-'.$viewId]);
    $zoneId = strtolower((string) Str::ulid());
    DB::table('zones')->insert(['id' => $zoneId, 'view_id' => $viewId, 'name' => 'signed.test.', 'dnssec_enabled' => true, 'created_at' => now(), 'updated_at' => now()]);

    return $zoneId;
}

it('opens one incident per node alert, touches it on repeats and resolves it after two heartbeats without it', function (string $kind, string $category) {
    $node = alertNode();
    $alert = ['kind' => $kind, 'severity' => 'warn', 'subject' => 'x', 'message' => 'm', 'since_unix' => now()->getTimestamp()];

    beat($node, [$alert]);
    beat($node, [$alert]);
    $incident = Incident::query()->sole();
    expect($incident->category->value)->toBe($category)->and($incident->node_id)->toBe($node->id)
        ->and($node->refresh()->metrics)->toBe(['qps' => 12.5]);

    // Detectors never resolve node-alert incidents of shared categories.
    runDetectors();
    expect($incident->refresh()->status->getValue())->toBe('open');

    beat($node, []);
    expect($incident->refresh()->status->getValue())->toBe('open');
    beat($node, []);
    expect($incident->refresh()->status->getValue())->toBe('resolved');
})->with([
    ['upstream_down', 'upstream_down'],
    ['cache_exhausted', 'cache_exhausted'],
    ['tls_cert_expiring', 'tls_cert_expiring'],
    ['key_expiring', 'dnssec_key_expiring'],
]);

it('detects TLS certificates, DNSSEC keys, late re-signing, TSIG rotation and rejected configs, once each, and resolves them', function () {
    $node = alertNode();
    $zoneId = zoneRow();
    $certId = strtolower((string) Str::ulid());
    DB::table('tls_certificates')->insert(['id' => $certId, 'name' => 'edge', 'domains' => '[]', 'source' => 'custom', 'not_after' => now()->addDays(2), 'status' => 'active', 'created_at' => now(), 'updated_at' => now()]);
    $keyId = strtolower((string) Str::ulid());
    DB::table('dnssec_keys')->insert(['id' => $keyId, 'zone_id' => $zoneId, 'role' => 'zsk', 'algorithm' => 13, 'key_tag' => 1234, 'public_key' => 'x', 'private_key' => 'x', 'state' => 'active', 'activated_at' => now()->subDays(85), 'created_at' => now(), 'updated_at' => now()]);
    $tsigId = strtolower((string) Str::ulid());
    DB::table('tsig_keys')->insert(['id' => $tsigId, 'name' => 'old-key.', 'secret' => 'x', 'created_at' => now()->subDays(400), 'updated_at' => now()]);
    DB::table('node_configs')->insert(['node_id' => $node->id, 'revision' => 3, 'config' => '{}', 'updated_at' => now()->subMinutes(10)]);
    $node->forceFill(['applied_config_revision' => 2])->save();

    runDetectors();
    runDetectors();
    $categories = Incident::query()->pluck('category')->map(fn ($c) => $c->value)->sort()->values()->all();
    expect($categories)->toBe(['config_rejected', 'dnssec_key_expiring', 'dnssec_resign_late', 'tls_cert_expiring', 'tsig_rotation_due'])
        ->and(Incident::query()->where('category', 'tls_cert_expiring')->value('severity')->value)->toBe('crit');

    DB::table('tls_certificates')->update(['not_after' => now()->addDays(90)]);
    DB::table('dnssec_keys')->update(['activated_at' => now()]);
    DB::table('zone_revisions')->insert(['id' => strtolower((string) Str::ulid()), 'zone_id' => $zoneId, 'serial' => 1, 'snapshot' => '{}', 'created_at' => now()]);
    DB::table('tsig_keys')->update(['created_at' => now()]);
    $node->forceFill(['applied_config_revision' => 3])->save();

    runDetectors();
    expect(Incident::query()->where('status', '!=', 'resolved')->count())->toBe(0);
});

it('times late re-signing by the zone DNSSEC policy', function () {
    $zoneId = zoneRow();
    DB::table('zone_revisions')->insert(['id' => strtolower((string) Str::ulid()), 'zone_id' => $zoneId, 'serial' => 1, 'snapshot' => '{}', 'created_at' => now()->subDays(10)]);
    $late = fn (): bool => Incident::query()->where('category', 'dnssec_resign_late')->where('status', '!=', 'resolved')->exists();

    // Default policy (14 − 12 days, at least the 3-day re-sign cadence) + 1 day: 10 days is late.
    runDetectors();
    expect($late())->toBeTrue();

    DB::table('zones')->where('id', $zoneId)->update(['dnssec_signature_validity_days' => 30, 'dnssec_resign_before_days' => 10]);
    runDetectors();
    expect($late())->toBeFalse();
});

it('filters the Incident Center by category and tells the subject of each incident', function () {
    $node = alertNode();
    beat($node, [
        ['kind' => 'upstream_down', 'severity' => 'warn', 'subject' => '9.9.9.9:853', 'message' => 'm', 'since_unix' => 0],
        ['kind' => 'cache_exhausted', 'severity' => 'warn', 'subject' => '', 'message' => 'm', 'since_unix' => 0],
    ]);

    $this->actingAs(userWithRole(Role::Admin))->get('/incidents?category=upstream_down')
        ->assertInertia(fn ($page) => $page->has('incidents', 1)->where('incidents.0.subject', '9.9.9.9:853')->where('filters.category', 'upstream_down'));
    $this->get('/incidents?category=cache_exhausted')->assertInertia(fn ($page) => $page->where('incidents.0.subject', 'ns1.alerts.corp'));
});
