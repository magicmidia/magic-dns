<?php

declare(strict_types=1);

use Modules\Core\Enums\Role;
use Modules\Filtering\Models\FilterBundle;
use Modules\Nodes\Models\Node;

it('edits the default block answer, publishing a new bundle revision, and reports node filter warnings', function () {
    $api = apiAs(userWithRole(Role::Admin), ['filtering:read', 'filtering:write']);

    $api->putJson('/api/v1/filtering/settings', ['default_block_mode' => 'custom_ip'])->assertUnprocessable()->assertJsonValidationErrors('default_block_ipv4');
    $revision = $api->putJson('/api/v1/filtering/settings', ['default_block_mode' => 'custom_ip', 'default_block_ipv4' => '192.0.2.10'])
        ->assertOk()->assertJsonPath('data.default_block_mode', 'custom_ip')->json('data.bundle_revision');

    expect(FilterBundle::current()?->revision)->toBe($revision)
        ->and(FilterBundle::current()?->bundle)->toMatchArray(['default_block_mode' => 'custom_ip', 'default_custom_ipv4' => '192.0.2.10']);
    $api->getJson('/api/v1/filtering/settings')->assertJsonPath('data.default_block_ipv4', '192.0.2.10');

    Node::query()->create(['name' => 'ns1.flt', 'role' => 'secondary', 'filter_revision' => $revision, 'filter_warnings' => ['regex too large: x']]);
    $api->getJson('/api/v1/filtering/status')->assertOk()
        ->assertJsonPath('data.bundle.revision', $revision)
        ->assertJsonPath('data.nodes.0.warnings', ['regex too large: x']);
});
