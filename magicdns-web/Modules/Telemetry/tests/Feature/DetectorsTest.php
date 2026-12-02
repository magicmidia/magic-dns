<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Models\Blocklist;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\States\Online;
use Modules\Telemetry\Actions\RunDetectorsAction;
use Modules\Telemetry\Models\Incident;

beforeEach(fn () => $this->travelTo(CarbonImmutable::parse('2026-11-20 10:00:00', 'UTC')));

function detectorNode(string $name = 'ns1.edge.corp'): Node
{
    $node = Node::query()->create(['name' => $name, 'role' => 'secondary', 'last_heartbeat_at' => now()]);
    $node->status->transitionTo(Online::class);

    return $node;
}

/**
 * @param  array<string, mixed>  $row
 */
function detectorLog(int $times, array $row): void
{
    $rows = array_fill(0, $times, [
        'logged_at' => queryLogTime(now()->subSeconds(30)), 'node_id' => str_repeat('0', 26), 'client_ip' => '10.0.0.66',
        'qname' => 'x.example.', 'qtype' => 'A', 'rcode' => 'NOERROR', 'protocol' => 'udp', 'source' => 'upstream', 'latency_us' => 500,
        'matched_rule' => null, 'flags' => 0, ...$row,
    ]);
    // SQLite caps the bound variables of one statement.
    foreach (array_chunk($rows, 500) as $chunk) {
        DB::table('query_logs')->insert($chunk);
    }
}

function detect(): void
{
    app(RunDetectorsAction::class)->handle();
}

/**
 * @return list<string>
 */
function timeline(Incident $incident): array
{
    return $incident->events()->pluck('type')->map(fn ($t) => $t->value)->all();
}

it('opens heartbeat_lost once (dedup), escalation-free for crit, and auto-resolves when the heartbeat returns', function () {
    $node = detectorNode();
    $node->forceFill(['last_heartbeat_at' => now()->subSeconds(61)])->save();
    detectorLog(3, ['node_id' => $node->id, 'qname' => 'before.crash.']);

    detect();
    $this->travel(1)->minutes();
    detect();

    $incident = Incident::query()->sole();
    expect($incident->category->value)->toBe('heartbeat_lost')
        ->and($incident->severity->value)->toBe('crit')
        ->and($incident->node_id)->toBe($node->id)
        ->and($incident->occurrences)->toBe(2)
        ->and($incident->trace_logs)->toContain('before.crash.')
        ->and(timeline($incident))->toBe(['opened']);

    $node->forceFill(['last_heartbeat_at' => now()])->save();
    detect();

    expect($incident->fresh()->status->getValue())->toBe('resolved')
        ->and(timeline($incident))->toBe(['opened', 'auto_resolved']);
});

it('opens sync_failed per node and zone, escalates once without ACK and resolves when synced', function () {
    $node = detectorNode();
    $viewId = strtolower((string) Str::ulid());
    DB::table('views')->insert(['id' => $viewId, 'name' => 'default-test']);
    $zoneId = strtolower((string) Str::ulid());
    DB::table('zones')->insert(['id' => $zoneId, 'view_id' => $viewId, 'name' => 'corp.test.', 'created_at' => now(), 'updated_at' => now()]);
    $sync = NodeZoneSync::query()->create(['node_id' => $node->id, 'zone_id' => $zoneId, 'status' => 'syncing', 'lag_ms' => 301_000]);

    detect();
    $incident = Incident::query()->sole();
    expect($incident->category->value)->toBe('sync_failed')->and($incident->severity->value)->toBe('warn')->and($incident->zone_id)->toBe($zoneId);

    // Default escalate_after_minutes = 30 (keep the node heartbeating meanwhile).
    $this->travel(31)->minutes();
    $node->forceFill(['last_heartbeat_at' => now()])->save();
    detect();
    detect();
    expect($incident->fresh()->severity->value)->toBe('crit')->and(timeline($incident))->toBe(['opened', 'escalated']);

    $sync->update(['status' => 'synced', 'lag_ms' => 0]);
    detect();
    expect($incident->fresh()->status->getValue())->toBe('resolved');
});

it('detects NXDOMAIN, tunneling and burst anomalies per client and auto-resolves after 15 quiet minutes', function () {
    detectorLog(120, ['client_ip' => '10.0.0.66', 'rcode' => 'NXDOMAIN']);
    detectorLog(20, ['client_ip' => '10.0.0.66', 'rcode' => 'NOERROR']);
    detectorLog(25, ['client_ip' => '2001:db8::7', 'flags' => 1, 'qname' => 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4.t.example.']);
    detectorLog(3000, ['client_ip' => '10.0.0.99']);
    // Below the thresholds: 99 NXDOMAIN.
    detectorLog(99, ['client_ip' => '10.0.0.5', 'rcode' => 'NXDOMAIN']);

    detect();
    detect();

    expect(Incident::query()->orderBy('category')->get()->map(fn (Incident $i) => [$i->category->value, $i->fingerprint, $i->occurrences])->all())->toBe([
        ['anomaly_burst', 'anomaly_burst:10.0.0.99', 2],
        ['anomaly_nxdomain', 'anomaly_nxdomain:10.0.0.66', 2],
        ['anomaly_tunneling', 'anomaly_tunneling:2001:db8::7', 2],
    ]);

    $this->travel(10)->minutes();
    detect();
    expect(Incident::query()->where('status', 'resolved')->count())->toBe(0);

    $this->travel(6)->minutes();
    detect();
    expect(Incident::query()->where('status', 'resolved')->count())->toBe(3);
});

it('opens blocklist_failed for an enabled list with an error and resolves after a good download', function () {
    $list = Blocklist::query()->create(['name' => 'Ads', 'source_url' => 'https://lists.test/ads', 'format' => BlocklistFormat::Domains, 'last_error' => 'HTTP 500']);

    detect();
    expect(Incident::query()->sole()->title)->toContain('Ads');

    $list->update(['last_error' => null]);
    detect();
    expect(Incident::query()->sole()->status->getValue())->toBe('resolved');
});
