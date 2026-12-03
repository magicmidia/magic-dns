<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Modules\Core\Enums\Role;
use Modules\Filtering\Actions\CompileFilterBundleAction;
use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\BlocklistContent;
use Modules\Filtering\Models\FilterBundle;

/**
 * A downloaded list without touching the network.
 */
function storedBlocklist(string $name, string $content, bool $enabled = true): Blocklist
{
    $list = Blocklist::query()->create([
        'name' => $name, 'source_url' => 'https://lists.test/'.$name, 'format' => BlocklistFormat::Domains,
        'enabled' => $enabled, 'checksum_sha256' => hash('sha256', $content), 'rules_count' => substr_count($content, "\n"),
    ]);
    BlocklistContent::query()->create(['blocklist_id' => $list->id, 'sha256' => hash('sha256', $content), 'content' => $content]);

    return $list;
}

it('compiles the contract bundle with services, safe search and a UTC schedule', function () {
    $this->travelTo(CarbonImmutable::parse('2026-11-18 12:00', 'UTC'));
    $ads = storedBlocklist('ads', "ads.example\n");
    $unused = storedBlocklist('unused', "x.example\n");
    $disabled = storedBlocklist('off', "y.example\n", enabled: false);
    $this->actingAs(userWithRole(Role::Operator));

    $this->post('/filtering/rules', ['action' => 'deny', 'match_type' => 'wildcard', 'pattern' => '*.Telemetry.Corp.'])->assertSessionHasNoErrors();
    $this->post('/filtering/policies', [
        'name' => 'Office', 'priority' => 10,
        'target_cidrs_v4' => ['192.168.10.9/24'], 'target_cidrs_v6' => ['2001:DB8:10::/48'], 'target_macs' => ['AA-BB-CC-DD-EE-FF'],
        'target_client_ids' => ['Kids-Tablet'],
        'block_mode' => 'custom_ip', 'custom_block_ipv4' => '10.0.0.1',
        'blocklist_ids' => [$ads->id, $disabled->id], 'safe_search_enabled' => true, 'blocked_services' => ['tiktok'],
        'schedule' => ['timezone' => 'America/Sao_Paulo', 'days' => ['mon' => [['08:00', '18:00']]]],
        'log_mode' => 'truncate',
    ])->assertSessionHasNoErrors();
    $this->post('/filtering/policies', ['name' => 'Disabled', 'enabled' => false, 'blocklist_ids' => [$unused->id]])->assertSessionHasNoErrors();
    // Exactly what the form sends when a list is left empty.
    $this->post('/filtering/policies', [
        'name' => 'Alpha', 'priority' => 10, 'target_cidrs_v4' => [], 'target_cidrs_v6' => [], 'target_macs' => [],
        'blocked_services' => [], 'blocklist_ids' => [],
    ])->assertSessionHasNoErrors();

    $bundle = FilterBundle::current();
    $office = collect($bundle->bundle['policies'])->firstWhere('name', 'Office');

    // jsonb reorders object keys: compare objects with toEqual. The disabled policy changed nothing in the bundle: no revision of its own.
    expect($bundle->revision)->toBe(3)
        ->and(array_keys($bundle->bundle))->toEqualCanonicalizing(['revision', 'default_block_mode', 'default_custom_ipv4', 'default_custom_ipv6', 'blocklists', 'global_rules', 'policies', 'global_rewrites'])
        ->and($bundle->bundle['revision'])->toBe(3)
        ->and($bundle->bundle['default_block_mode'])->toBe('zero_ip')
        ->and($bundle->bundle['blocklists'])->toEqual([['id' => $ads->id, 'sha256' => hash('sha256', "ads.example\n"), 'entries' => 1, 'action' => null]])
        ->and($bundle->bundle['global_rules'])->toEqual([['action' => 'deny', 'type' => 'wildcard', 'pattern' => '*.telemetry.corp']])
        // Priority, then name; disabled policies left out.
        ->and(array_column($bundle->bundle['policies'], 'name'))->toBe(['Alpha', 'Office'])
        ->and(array_keys($office))->toEqualCanonicalizing(['id', 'name', 'priority', 'cidrs', 'macs', 'client_ids', 'block_mode', 'custom_ipv4', 'custom_ipv6', 'blocklist_ids', 'rules', 'rewrites', 'schedule', 'log_mode'])
        ->and($office['log_mode'])->toBe('truncate')
        ->and(collect($bundle->bundle['policies'])->firstWhere('name', 'Alpha')['log_mode'])->toBe('full')
        ->and($office['cidrs'])->toBe(['192.168.10.0/24', '2001:db8:10::/48'])
        ->and($office['macs'])->toBe(['aa:bb:cc:dd:ee:ff'])
        ->and($office['client_ids'])->toBe(['kids-tablet'])
        ->and([$office['block_mode'], $office['custom_ipv4'], $office['custom_ipv6']])->toBe(['custom_ip', '10.0.0.1', null])
        ->and($office['blocklist_ids'])->toBe([$ads->id])
        ->and($office['rules'])->toContainEqual(['action' => 'deny', 'type' => 'wildcard', 'pattern' => 'tiktok.com'])
        ->and($office['rewrites'])->toContainEqual(['domain' => 'www.google.com', 'target' => 'forcesafesearch.google.com'])
        ->and($office['rewrites'])->toContainEqual(['domain' => 'www.bing.com', 'target' => 'strict.bing.com'])
        ->and($office['rewrites'])->toContainEqual(['domain' => 'm.youtube.com', 'target' => 'restrict.youtube.com'])
        ->and($office['rewrites'])->toContainEqual(['domain' => 'duckduckgo.com', 'target' => 'safe.duckduckgo.com'])
        // Monday 08:00–18:00 in São Paulo (UTC-3) = 11:00–21:00 UTC.
        ->and($office['schedule'])->toBe([[660, 1260]]);
});

it('bumps the revision only when the bundle changes and keeps the last 10', function () {
    $compile = app(CompileFilterBundleAction::class);

    expect($compile->handle()?->revision)->toBe(1)
        ->and($compile->handle()?->revision)->toBe(1);

    $this->actingAs(userWithRole(Role::Admin));
    foreach (range(1, 11) as $i) {
        $this->post('/filtering/rules', ['action' => 'deny', 'match_type' => 'exact', 'pattern' => "r{$i}.example"]);
    }

    expect(FilterBundle::current()?->revision)->toBe(12)
        ->and(FilterBundle::query()->count())->toBe(10);
});

it('carries the lists in their order and publishes a new revision when it changes (M-CFG-SEG)', function () {
    $a = storedBlocklist('a', "x.example\n");
    $b = storedBlocklist('b', "x.example\n");
    $this->actingAs(userWithRole(Role::Operator));
    $this->post('/filtering/policies', ['name' => 'All', 'blocklist_ids' => [$a->id, $b->id]])->assertSessionHasNoErrors();
    $revision = FilterBundle::current()->revision;

    $this->put('/filtering/blocklists/order', ['ids' => [$b->id]])->assertSessionHasErrors('ids');
    $this->put('/filtering/blocklists/order', ['ids' => [$b->id, $a->id]])->assertSessionHasNoErrors();

    $bundle = FilterBundle::current();
    expect($bundle->revision)->toBe($revision + 1)
        ->and(array_column($bundle->bundle['blocklists'], 'id'))->toBe([$b->id, $a->id])
        ->and($bundle->bundle['policies'][0]['blocklist_ids'])->toBe([$b->id, $a->id])
        ->and(storedBlocklist('c', "y.example\n")->refresh()->priority)->toBe(30);
});
