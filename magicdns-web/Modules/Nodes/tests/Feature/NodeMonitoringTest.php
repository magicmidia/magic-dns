<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Enums\Role;
use Modules\Nodes\Actions\ResolveNodeConfigAction;
use Modules\Nodes\Jobs\MonitorNodesJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeConfig;
use Modules\Nodes\Models\NodeSetting;
use Modules\Nodes\Support\NodeConfigSchema;
use Modules\Nodes\Support\NodeProbe;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\UpsertRecordAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Models\Record;

it('withdraws the NS of a node after 3 failed checks and restores it on recovery', function () {
    $probe = new class extends NodeProbe
    {
        public ?string $failure = 'timeout';

        public function query(string $ip, string $name, int $timeoutMs): ?string
        {
            return $this->failure;
        }
    };
    app()->instance(NodeProbe::class, $probe);

    $zone = app(CreateZoneAction::class)->handle(new ZoneData(name: 'mon.test', soa_primary_ns: 'ns1.mon.test', soa_admin_email: 'hostmaster@mon.test'));
    // The zone already has the apex NS ns1.mon.test. (SOA primary).
    app(UpsertRecordAction::class)->handle($zone, RecordData::from(['type' => 'NS', 'name' => '@', 'content' => 'ns2.mon.test.', 'ttl' => 300]));
    $node = Node::query()->create(['name' => 'ns2.mon.test', 'role' => 'secondary', 'status' => 'online', 'ipv4' => '192.0.2.2']);
    $node->forceFill(['monitoring' => [...MonitorNodesJob::defaults(), 'test_query' => 'mon.test', 'withdraw_ns' => true]])->save();
    $ns2 = fn () => Record::query()->where('zone_id', $zone->id)->where('type', 'NS')->where('content', 'ns2.mon.test.')->count();

    foreach (range(1, 3) as $check) {
        expect($ns2())->toBe(1);
        MonitorNodesJob::dispatchSync();
        $this->travel(61)->seconds();
    }
    $state = $node->refresh()->monitoring_state;
    expect($ns2())->toBe(0)
        ->and($state['failures'])->toBe(3)
        ->and($state['withdrawn'])->toHaveCount(1)
        ->and(Record::query()->where('zone_id', $zone->id)->where('type', 'NS')->count())->toBeGreaterThanOrEqual(1);

    $probe->failure = null;
    MonitorNodesJob::dispatchSync();
    expect($ns2())->toBe(1)
        ->and($node->refresh()->monitoring_state)->toMatchArray(['failures' => 0, 'withdrawn' => [], 'withdrawn_at' => null]);
});

it('shows the server detail and updates its profile on the Web and the API', function () {
    $node = Node::query()->create(['name' => 'ns9.detail.test', 'role' => 'secondary', 'status' => 'online']);
    $node->forceFill(['metrics' => ['qps' => 3.21, 'uptime_secs' => 86400], 'filter_sync' => ['revision' => 1, 'synced_at' => now()->toIso8601String(), 'ok' => true, 'message' => null, 'warnings' => ['regex rule skipped']]])->save();
    $admin = userWithRole(Role::Admin);
    $this->actingAs($admin)->post('/zones', ['name' => 'warn.test', 'soa_primary_ns' => 'ns1.warn.test', 'soa_admin_email' => 'hostmaster@warn.test']);
    $zoneId = (string) DB::table('zones')->where('name', 'warn.test.')->value('id');
    DB::table('node_zone_sync')->updateOrInsert(['node_id' => $node->id, 'zone_id' => $zoneId], ['id' => strtolower((string) Str::ulid()), 'status' => 'synced', 'details' => json_encode(['warnings' => ['ALIAS not mapped']])]);

    $this->get("/nodes/{$node->id}")->assertInertia(fn ($page) => $page
        ->component('Nodes::Show', false)->where('node.identification.id', $node->id)->where('node.kpis.uptime_secs', 86400)->where('node.kpis.qps', 3.2)->where('node.monitoring.enabled', false)->where('can.manage', true)
        ->where('node.zones.0.warnings', ['ALIAS not mapped'])->where('node.filter.sync_warnings', ['regex rule skipped']));

    $this->put("/nodes/{$node->id}/profile", ['environment' => 'moon'])->assertSessionHasErrors('environment');
    $this->put("/nodes/{$node->id}/profile", [
        'label' => 'Edge SP', 'location' => 'São Paulo', 'environment' => 'production',
        'monitoring' => ['interval_seconds' => 30, 'timeout_ms' => 1000, 'lag_threshold_seconds' => 60, 'alert' => true, 'withdraw_ns' => false],
    ])->assertSessionHasNoErrors();
    expect($node->refresh()->only(['label', 'location', 'environment']))->toBe(['label' => 'Edge SP', 'location' => 'São Paulo', 'environment' => 'production'])
        ->and($node->monitoring)->toMatchArray(['interval_seconds' => 30, 'test_query' => null]);

    apiAs($admin, [ApiAbility::NodesWrite->value])->putJson("/api/v1/nodes/{$node->id}/profile", ['label' => 'Edge RJ'])
        ->assertOk()->assertJsonPath('data.label', 'Edge RJ')->assertJsonPath('data.monitoring.interval_seconds', 30);
    apiAs(userWithRole(Role::Auditor), [ApiAbility::NodesWrite->value])->putJson("/api/v1/nodes/{$node->id}/profile", ['label' => 'x'])->assertForbidden();
});

it('sends the monitoring probe name to the node when its query log ignores monitoring', function () {
    $node = Node::query()->create(['name' => 'ns9.mon.test', 'role' => 'edge']);
    $node->forceFill(['monitoring' => [...MonitorNodesJob::defaults(), 'test_query' => 'probe.mon.test']])->save();
    $logging = NodeConfigSchema::validate('logging', [
        'query_log_level' => 'all', 'sample_percent' => 100, 'ignore_monitoring' => true, 'log_dnssec_failures' => true,
        'system_log_level' => 'info', 'anonymize_ip' => true,
    ]);
    NodeSetting::query()->create(['scope_type' => 'global', 'scope_id' => '', 'section' => 'logging', 'config' => $logging]);

    app(ResolveNodeConfigAction::class)->handle();

    expect(NodeConfig::query()->whereKey($node->id)->value('config')['logging'])
        ->toMatchArray(['anonymize_ip' => true, 'monitoring_names' => ['probe.mon.test']]);
});
