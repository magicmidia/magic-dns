<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Zones\Models\Zone;

/**
 * The gw_v1_* views are a contract with magic-dns-gateway (ADR-008): columns must not change.
 */
// PostgreSQL catalog queries and gateway role grants (docs/16 §8.2: other dialects skip this file).
uses()->group('pgsql');

it('exposes the v1 contract columns', function (string $view, array $columns) {
    $actual = collect(DB::select(
        'SELECT column_name FROM information_schema.columns WHERE table_name = ? ORDER BY ordinal_position',
        [$view],
    ))->pluck('column_name')->all();

    expect($actual)->toBe($columns);
})->with([
    ['gw_v1_zone_snapshot', ['zone_id', 'view_id', 'zone_name', 'serial', 'snapshot']],
    ['gw_v1_zone_revisions', ['zone_id', 'view_id', 'zone_name', 'serial', 'snapshot', 'created_at']],
    ['gw_v1_dnssec_keys', ['zone_id', 'key_id', 'role', 'algorithm', 'key_tag', 'public_key', 'private_key', 'state', 'storage']],
    ['gw_v1_zone_dnssec_policy', ['zone_id', 'algorithm', 'key_model', 'denial', 'nsec3_iterations', 'signature_validity_days', 'resign_before_days', 'dnskey_ttl', 'publish_cds']],
    ['gw_v1_dnssec_offline_signatures', ['zone_id', 'rrsig']],
    ['gw_v1_tsig_keys', ['key_id', 'name', 'algorithm', 'secret']],
    ['gw_v1_views', ['view_id', 'name', 'match_cidrs', 'priority', 'isolated']],
    ['gw_v1_zone_clusters', ['zone_id', 'cluster_id']],
    ['gw_v1_zone_update_grants', ['zone_id', 'key_name', 'algorithm', 'secret', 'types', 'name_suffix']],
]);

it('serves the latest revision per zone with the proto-compatible snapshot shape', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
    ]);
    $zone = Zone::query()->sole();
    $this->post("/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1']);

    $row = DB::selectOne('SELECT * FROM gw_v1_zone_snapshot WHERE zone_id = ?', [$zone->id]);
    $snapshot = json_decode($row->snapshot, true);

    expect((int) $row->serial)->toBe($zone->fresh()->serial)
        ->and($row->zone_name)->toBe('corp.test.')
        ->and(array_keys($snapshot))->toEqualCanonicalizing(['type', 'forwarders', 'soa', 'records', 'dnssec', 'transfer'])
        ->and($snapshot['dnssec'])->toEqual(['enabled' => false, 'algorithm' => 13, 'denial' => 'nsec3'])
        ->and($snapshot['transfer'])->toEqual(['allow' => [], 'also_notify' => [], 'tsig_key' => null, 'allow_inherited' => true])
        ->and([$snapshot['type'], $snapshot['forwarders']])->toBe(['native', []])
        ->and(array_keys($snapshot['soa']))->toEqualCanonicalizing(['primary_ns', 'admin_email', 'serial', 'refresh', 'retry', 'expire', 'minimum'])
        ->and(array_keys($snapshot['records'][0]))->toEqualCanonicalizing(['name', 'type', 'content', 'ttl', 'priority']);
});

it('grants the gateway role read-only access, plus INSERT on its log tables only (docs/03 §2.2, docs/16 §2.7)', function () {
    $grants = collect(DB::select(
        "SELECT table_name, privilege_type FROM information_schema.role_table_grants WHERE grantee = 'magicdns_gateway_ro'"
    ));
    $writable = ['query_logs', 'system_logs', 'zone_transfers'];

    expect($grants->whereNotIn('table_name', $writable)->pluck('privilege_type')->unique()->values()->all())->toBe(['SELECT'])
        ->and($grants->whereIn('table_name', $writable)->pluck('privilege_type')->unique()->values()->all())->toBe(['INSERT']);
});
