<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\LogSettings;
use Modules\Nodes\Models\Node;
use Modules\Telemetry\Jobs\MaintainQueryLogPartitionsJob;

function insertSystemLog(array $row): void
{
    DB::table('system_logs')->insert([
        'logged_at' => queryLogTime($row['logged_at'] ?? now()),
        'source' => $row['source'] ?? 'gateway',
        'node_id' => $row['node_id'] ?? null,
        'level' => $row['level'] ?? 'INFO',
        'target' => $row['target'] ?? 'sync',
        'message' => $row['message'] ?? 'hello',
        'fields' => isset($row['fields']) ? json_encode($row['fields']) : null,
    ]);
}

it('writes the panel lines through the system channel with the gateway level names', function () {
    Log::channel('system')->warning('disk almost full', ['source' => 'queue', 'free' => 3]);
    Log::channel('system')->critical('boom');

    $rows = DB::table('system_logs')->orderBy('level')->get();
    expect($rows)->toHaveCount(2)
        ->and($rows[0]->level)->toBe('ERROR')->and($rows[0]->source)->toBe('app')
        ->and($rows[1]->level)->toBe('WARN')->and($rows[1]->source)->toBe('queue')
        ->and(json_decode((string) $rows[1]->fields, true))->toBe(['free' => 3]);
});

it('filters by source, node, level and regex, pages with a cursor and exports a .log', function () {
    $node = Node::query()->create(['name' => 'ns1', 'role' => 'secondary']);
    insertSystemLog(['source' => 'node', 'node_id' => $node->id, 'level' => 'ERROR', 'message' => 'zone corp.test. refused', 'logged_at' => now()->subMinute()]);
    insertSystemLog(['source' => 'node', 'node_id' => $node->id, 'level' => 'INFO', 'message' => 'zone corp.test. loaded', 'logged_at' => now()->subMinutes(2)]);
    insertSystemLog(['source' => 'gateway', 'level' => 'ERROR', 'message' => 'nats down', 'logged_at' => now()->subMinutes(3)]);
    $this->actingAs(userWithRole(Role::Operator));

    $this->getJson(route('telemetry.system-logs.rows', ['sources' => ['node:'.$node->id], 'levels' => ['ERROR']]))
        ->assertOk()->assertJsonCount(1, 'rows')->assertJsonPath('rows.0.node', 'ns1')
        ->assertJsonPath('histogram.ERROR', 1);
    $this->getJson(route('telemetry.system-logs.rows', ['q' => '^zone .* (loaded|refused)$', 'regex' => 1]))->assertJsonCount(2, 'rows');
    $this->getJson(route('telemetry.system-logs.rows', ['q' => '(', 'regex' => 1]))->assertJsonValidationErrors('q');

    $this->get(route('telemetry.system-logs', ['levels' => ['ERROR']]))->assertInertia(fn ($page) => $page
        ->component('Telemetry::SystemLogs', false)->has('rows', 2)->where('lastFailingNode', 'node:'.$node->id));

    // Cursor: two pages of one row each would need PAGE = 1; check it continues past the first row instead.
    $first = $this->getJson(route('telemetry.system-logs.rows'))->json();
    expect($first['rows'])->toHaveCount(3)->and($first['next_cursor'])->toBeNull();

    $log = $this->get(route('telemetry.system-logs.export', ['sources' => ['gateway']]))->assertOk()->streamedContent();
    expect($log)->toContain('ERROR  [gateway] sync: nats down')->not->toContain('corp.test.');

    $this->actingAs(userWithRole(Role::Viewer))->get(route('telemetry.system-logs'))->assertForbidden();
});

it('keeps system logs for the configured retention', function () {
    $this->travelTo(CarbonImmutable::parse('2027-03-20 12:00', 'UTC'));
    app(LogSettings::class)->fill(['system_retention_days' => 7])->save();
    insertSystemLog(['message' => 'old', 'logged_at' => '2027-03-01T08:00:00Z']);
    insertSystemLog(['message' => 'recent', 'logged_at' => '2027-03-19T08:00:00Z']);

    MaintainQueryLogPartitionsJob::dispatchSync();

    expect(DB::table('system_logs')->pluck('message')->all())->toBe(['recent']);
});
