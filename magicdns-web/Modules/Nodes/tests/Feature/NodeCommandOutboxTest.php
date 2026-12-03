<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;
use Modules\Zones\Models\View;

it('queues events without a revision for the gateway poll and prunes rows older than a day', function () {
    if (Dialect::isPgsql()) {
        $this->markTestSkipped('PostgreSQL uses LISTEN/NOTIFY; the outbox is the MySQL/SQLite path.');
    }

    DB::table('node_command_outbox')->insert(['id' => strtolower((string) Str::ulid()), 'command' => 'resync', 'payload' => '{}', 'created_at' => now()->subDays(2)]);
    $node = strtolower((string) Str::ulid());

    Dialect::notify('magicdns_node_command', ['node_id' => $node, 'command' => 'cache_flush', 'domain' => 'example.com.']);
    Dialect::notify('magicdns_zone_changed', ['zone_id' => 'z1', 'serial' => 2]);
    Dialect::notify('magicdns_zone_changed', ['zone_id' => 'z1', 'deleted' => true]);
    Dialect::notify('magicdns_filter_changed', ['revision' => 3]);
    View::query()->create(['name' => 'lan', 'match_cidrs' => ['10.0.0.0/8'], 'priority' => 10]);

    // toEqual: MySQL reorders JSON object keys.
    $rows = DB::table('gw_v1_node_command_outbox')->orderBy('id')->get();
    expect($rows->map(fn (object $r): array => [$r->node_id, $r->command, json_decode($r->payload, true)])->all())->toEqual([
        [$node, 'cache_flush', ['domain' => 'example.com.']],
        [null, 'zone_changed', ['zone_id' => 'z1', 'deleted' => true]],
        [null, 'views_changed', []],
    ]);
});
