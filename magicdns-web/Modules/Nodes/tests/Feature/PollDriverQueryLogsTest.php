<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Modules\Filtering\Models\FilterBundle;
use Modules\Filtering\Support\ClientLogMode;
use Modules\Nodes\Jobs\PollDriverQueryLogsJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Online;

it('stores external query logs once, anonymized by the client policy', function () {
    $at = now()->utc()->subMinute()->startOfSecond();
    Http::fake(['http://agh.ext:3000/control/querylog*' => Http::response(['oldest' => '', 'data' => [
        ['time' => $at->toIso8601ZuluString('microsecond'), 'client' => '198.51.100.77', 'question' => ['name' => 'ads.example', 'type' => 'A'],
            'status' => 'NOERROR', 'reason' => 'FilteredBlackList', 'elapsedMs' => '1'],
    ]])]);
    FilterBundle::query()->create(['revision' => 1, 'bundle' => ['revision' => 1, 'policies' => [
        ['name' => 'Kids', 'cidrs' => ['192.0.2.0/24'], 'macs' => [], 'client_ids' => [], 'log_mode' => 'none'],
        ['name' => 'Default', 'cidrs' => [], 'macs' => [], 'client_ids' => [], 'log_mode' => 'truncate'],
    ]]]);
    $node = Node::query()->create(['name' => 'agh', 'role' => 'external', 'driver_type' => 'adguard', 'sync_mode' => 'monitor_only',
        'endpoint' => 'http://agh.ext:3000', 'credentials_encrypted' => ['username' => 'u', 'password' => 'p']]);
    $node->status->transitionTo(Online::class);

    PollDriverQueryLogsJob::dispatchSync($node->id);
    PollDriverQueryLogsJob::dispatchSync($node->id); // same entry again: before the cursor

    $rows = DB::table('query_logs')->where('node_id', $node->id)->get();
    expect($rows)->toHaveCount(1)
        ->and($rows[0]->qname)->toBe('ads.example.')
        ->and($rows[0]->source)->toBe('blocked')
        ->and(explode('/', (string) $rows[0]->client_ip)[0])->toBe('198.51.100.0')
        ->and($node->fresh()->query_log_cursor)->not->toBeNull();
});

it('applies the log mode of the first matching policy', function () {
    $policies = [
        ['cidrs' => ['192.0.2.0/24'], 'macs' => [], 'client_ids' => [], 'log_mode' => 'none'],
        ['cidrs' => ['2001:db8::/32'], 'macs' => [], 'client_ids' => [], 'log_mode' => 'truncate'],
    ];

    expect(ClientLogMode::apply($policies, '192.0.2.9'))->toBeNull()
        ->and(ClientLogMode::apply($policies, '2001:db8:1:2::9'))->toBe('2001:db8:1::')
        ->and(ClientLogMode::apply($policies, '203.0.113.5'))->toBe('203.0.113.5');
});
