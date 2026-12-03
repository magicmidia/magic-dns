<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Filtering\Models\FilterPolicy;

it('requires the token ability and the user permission', function () {
    $this->postJson('/api/v1/filtering/test', ['domain' => 'a.example', 'client' => '10.0.0.1'])->assertUnauthorized();

    apiAs(userWithRole(Role::Admin), ['zones:read'])->postJson('/api/v1/filtering/test', ['domain' => 'a.example', 'client' => '10.0.0.1'])->assertForbidden();
    apiAs(userWithRole(Role::Viewer), ['filtering:read', 'filtering:write'])->postJson('/api/v1/filtering/policies', ['name' => 'X'])->assertForbidden();
    apiAs(userWithRole(Role::Admin), ['filtering:read'])->postJson('/api/v1/filtering/rules', ['action' => 'deny', 'match_type' => 'exact', 'pattern' => 'a.example'])->assertForbidden();

    apiAs(userWithRole(Role::Viewer), ['filtering:read'])->postJson('/api/v1/filtering/test', ['domain' => 'A.Example.', 'client' => '10.0.0.1'])
        ->assertOk()->assertExactJson(['action' => 'pass', 'policy' => null, 'source' => ['kind' => 'none', 'detail' => null], 'block_mode' => null, 'log_only' => false]);

    expect(FilterPolicy::query()->count())->toBe(0);
});

it('manages policies, rules and blocklists with boundary validation', function () {
    Http::preventStrayRequests();
    Http::fake(['lists.test/*' => Http::response("||ads.example^\n")]);
    $api = apiAs(userWithRole(Role::Operator), ['filtering:read', 'filtering:write']);

    $api->postJson('/api/v1/filtering/policies', [
        'name' => 'Bad', 'target_cidrs_v4' => ['2001:db8::/32'], 'target_macs' => ['zz:zz'], 'block_mode' => 'custom_ip',
        'blocked_services' => ['myspace'], 'schedule' => ['timezone' => 'Mars/Olympus', 'days' => []],
    ])->assertUnprocessable()->assertJsonValidationErrors(['target_cidrs_v4', 'target_macs', 'custom_block_ipv4', 'blocked_services', 'schedule.timezone']);

    $list = $api->postJson('/api/v1/filtering/blocklists', ['name' => 'Ads', 'source_url' => 'https://lists.test/ads', 'format' => 'adblock'])
        ->assertCreated()->assertJsonPath('data.rules_count', 1)->json('data');
    $api->postJson('/api/v1/filtering/blocklists', ['name' => 'Local', 'source_url' => 'file:///etc/passwd', 'format' => 'hosts'])
        ->assertUnprocessable()->assertJsonValidationErrors('source_url');
    $api->postJson("/api/v1/filtering/blocklists/{$list['id']}/refresh")->assertAccepted();
    $api->postJson('/api/v1/filtering/blocklists/refresh')->assertAccepted()->assertJsonPath('queued', 1);

    $a = $api->postJson('/api/v1/filtering/policies', [
        'name' => 'A', 'target_cidrs_v6' => ['2001:DB8::1/64'], 'target_macs' => ['AABB.CCDD.EEFF'],
        'block_mode' => 'custom_ip', 'custom_block_ipv6' => '2001:DB8::0001', 'blocklist_ids' => [$list['id']],
    ])->assertCreated()
        ->assertJsonPath('data.target_cidrs_v6', ['2001:db8::/64'])
        ->assertJsonPath('data.target_macs', ['aa:bb:cc:dd:ee:ff'])
        ->assertJsonPath('data.custom_block_ipv6', '2001:db8::1')
        ->json('data');
    $b = $api->postJson('/api/v1/filtering/policies', ['name' => 'B'])->assertCreated()->json('data');
    $api->postJson('/api/v1/filtering/policies', ['name' => 'B'])->assertUnprocessable()->assertJsonValidationErrors('name');

    $api->putJson('/api/v1/filtering/policies/order', ['ids' => [$b['id']]])->assertUnprocessable()->assertJsonValidationErrors('ids');
    $api->putJson('/api/v1/filtering/policies/order', ['ids' => [$b['id'], $a['id']]])->assertOk()
        ->assertJsonPath('data.0.name', 'B')->assertJsonPath('data.1.priority', 20);

    // PCRE-only syntax the nodes' Rust regex cannot compile, plus a plain syntax error.
    foreach (['(?=x)', '(a)\1', '(?<!x)y', '[unclosed', 'a\Z', '\h+', '(?#c)x', '(*UTF8)x', '(?|a|b)', 'a++'] as $regex) {
        $api->postJson('/api/v1/filtering/rules', ['action' => 'deny', 'match_type' => 'regex', 'pattern' => $regex])
            ->assertUnprocessable()->assertJsonValidationErrors('pattern');
    }
    $api->postJson('/api/v1/filtering/rules', ['action' => 'deny', 'match_type' => 'wildcard', 'pattern' => 'a.*.example'])
        ->assertUnprocessable()->assertJsonValidationErrors('pattern');
    $rule = $api->postJson('/api/v1/filtering/rules', ['action' => 'deny', 'match_type' => 'exact', 'pattern' => 'Ads.Example.', 'policy_id' => $a['id']])
        ->assertCreated()->assertJsonPath('data.pattern', 'ads.example')->json('data');
    $api->getJson("/api/v1/filtering/rules?filter[policy_id]={$a['id']}")->assertOk()->assertJsonCount(1, 'data');

    $api->postJson('/api/v1/filtering/test', ['domain' => 'x.ads.example', 'client' => '2001:db8::5'])->assertOk()
        // B (no targets, no lists) now evaluates first and wins over A's list and rule.
        ->assertJsonPath('action', 'pass')->assertJsonPath('policy.name', 'B');

    $api->deleteJson("/api/v1/filtering/rules/{$rule['id']}")->assertNoContent();
    $api->deleteJson("/api/v1/filtering/blocklists/{$list['id']}")->assertNoContent();
    expect(FilterPolicy::query()->findOrFail($a['id'])->blocklist_ids)->toBe([]);
    $api->deleteJson("/api/v1/filtering/policies/{$a['id']}")->assertNoContent();
});
