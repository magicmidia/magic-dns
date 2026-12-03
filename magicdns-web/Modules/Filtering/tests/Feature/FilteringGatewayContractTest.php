<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\BlocklistContent;

/**
 * gw_v1_filter_bundle / gw_v1_blocklists are a contract with magic-dns-gateway (docs/10 §3): columns must not change.
 */
// PostgreSQL catalog queries and gateway role grants (docs/16 §8.2: other dialects skip this file).
uses()->group('pgsql');

it('exposes the v1 filtering contract columns', function (string $view, array $columns) {
    $actual = collect(DB::select(
        'SELECT column_name, data_type FROM information_schema.columns WHERE table_name = ? ORDER BY ordinal_position',
        [$view],
    ))->map(fn (object $c): string => "{$c->column_name}:{$c->data_type}")->all();

    expect($actual)->toBe($columns);
})->with([
    ['gw_v1_filter_bundle', ['revision:bigint', 'bundle:jsonb']],
    ['gw_v1_blocklists', ['id:character', 'sha256:character', 'content:text']],
]);

it('serves only the latest bundle and the lists it references, readable by the gateway role', function () {
    $content = "ads.example\n";
    $used = Blocklist::query()->create(['name' => 'Used', 'source_url' => 'https://lists.test/a', 'format' => 'domains', 'checksum_sha256' => hash('sha256', $content)]);
    $unused = Blocklist::query()->create(['name' => 'Unused', 'source_url' => 'https://lists.test/b', 'format' => 'domains', 'checksum_sha256' => hash('sha256', $content)]);
    foreach ([$used, $unused] as $list) {
        BlocklistContent::query()->create(['blocklist_id' => $list->id, 'sha256' => hash('sha256', $content), 'content' => $content]);
    }

    $this->actingAs(userWithRole(Role::Admin));
    $this->post('/filtering/policies', ['name' => 'All', 'blocklist_ids' => [$used->id]]);
    $this->post('/filtering/rules', ['action' => 'deny', 'match_type' => 'exact', 'pattern' => 'x.example']);

    $rows = DB::select('SELECT * FROM gw_v1_filter_bundle');
    $lists = DB::select('SELECT * FROM gw_v1_blocklists');

    expect($rows)->toHaveCount(1)
        ->and((int) $rows[0]->revision)->toBe(2)
        ->and(json_decode($rows[0]->bundle, true)['revision'])->toBe(2)
        ->and(array_map(fn (object $l): array => [$l->id, $l->sha256, $l->content], $lists))->toBe([[$used->id, hash('sha256', $content), $content]]);

    $privileges = collect(DB::select(
        "SELECT table_name, privilege_type FROM information_schema.role_table_grants WHERE grantee = 'magicdns_gateway_ro' AND table_name LIKE 'gw_v1_%'"
    ))->filter(fn (object $g): bool => in_array($g->table_name, ['gw_v1_filter_bundle', 'gw_v1_blocklists'], true))
        ->map(fn (object $g): string => "{$g->table_name}:{$g->privilege_type}")->sort()->values()->all();

    expect($privileges)->toBe(['gw_v1_blocklists:SELECT', 'gw_v1_filter_bundle:SELECT']);
});
