<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Modules\Core\Enums\Role;
use Modules\Filtering\Actions\SimulateFilterAction;
use Modules\Filtering\Enums\BlocklistFormat;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\BlocklistContent;

beforeEach(function () {
    $list = Blocklist::query()->create(['name' => 'Ads', 'source_url' => 'https://lists.test/ads', 'format' => BlocklistFormat::Domains, 'checksum_sha256' => str_repeat('0', 64)]);
    BlocklistContent::query()->create(['blocklist_id' => $list->id, 'sha256' => str_repeat('0', 64), 'content' => "@@ok.ads.example\nads.example\nwww.google.com\n"]);

    $this->actingAs(userWithRole(Role::Operator));
    $this->post('/filtering/policies', [
        'name' => 'Office', 'target_cidrs_v4' => ['192.168.10.0/24'], 'blocklist_ids' => [$list->id],
        'block_mode' => 'nxdomain', 'safe_search_enabled' => true,
    ])->assertSessionHasNoErrors();
    $this->post('/filtering/policies', [
        'name' => 'Kids', 'target_macs' => ['aa:bb:cc:dd:ee:ff'],
        'schedule' => ['timezone' => 'UTC', 'days' => ['wed' => [['08:00', '12:00']]]],
    ])->assertSessionHasNoErrors();

    $rule = fn (string $action, string $type, string $pattern) => $this->post('/filtering/rules', ['action' => $action, 'match_type' => $type, 'pattern' => $pattern])->assertSessionHasNoErrors();
    $rule('deny', 'wildcard', 'telemetry.corp');
    $rule('allow', 'exact', 'allowed.telemetry.corp');
    $rule('allow', 'exact', 'www.google.com');
    $rule('deny', 'regex', '^tracker[0-9]+\.');
});

function simulate(string $domain, string $client = '192.168.10.5', ?string $mac = null, string $at = '2026-11-18 09:00'): array
{
    return app(SimulateFilterAction::class)->handle($domain, $client, $mac, CarbonImmutable::parse($at, 'UTC'));
}

it('applies allow > deny > rewrite > list exception > list entry', function (string $domain, string $action, string $kind, ?string $detail) {
    $result = simulate($domain);

    expect([$result['action'], $result['source']['kind'], $result['source']['detail']])->toBe([$action, $kind, $detail])
        ->and($result['policy']['name'])->toBe('Office')
        ->and($result['block_mode'])->toBe($action === 'block' ? 'nxdomain' : null);
})->with([
    'allow beats deny' => ['allowed.telemetry.corp', 'pass', 'rule', 'allowed.telemetry.corp'],
    'deny (wildcard, subdomain)' => ['a.telemetry.corp', 'block', 'rule', 'telemetry.corp'],
    'deny (regex)' => ['tracker42.example', 'block', 'rule', '^tracker[0-9]+\.'],
    'allow beats rewrite and list' => ['www.google.com', 'pass', 'rule', 'www.google.com'],
    'rewrite (safe search)' => ['www.bing.com', 'rewrite', 'rewrite', 'strict.bing.com'],
    'list exception beats entry' => ['x.ok.ads.example', 'pass', 'blocklist', '@@ok.ads.example'],
    'list entry with subdomains' => ['cdn.ads.example', 'block', 'blocklist', 'ads.example'],
    'nothing matched' => ['example.org', 'pass', 'none', null],
]);

it('applies the per-list action like the node (docs/10 §1 item 6)', function () {
    $list = function (string $name, ?string $action, string $content): string {
        $l = Blocklist::query()->create(['name' => $name, 'source_url' => "https://lists.test/{$name}", 'format' => BlocklistFormat::Domains, 'checksum_sha256' => str_repeat('1', 64), 'action' => $action]);
        BlocklistContent::query()->create(['blocklist_id' => $l->id, 'sha256' => str_repeat('1', 64), 'content' => $content]);

        return $l->id;
    };
    $ids = [
        $list('Watch', 'log_only', "@@nd.example\nwatch.example\nboth.example\n"),
        $list('Empty', 'nodata', "nd.example\nboth.example\n"),
        $list('Sink', 'redirect', "rd.example\n"),
    ];
    $this->post('/filtering/policies', ['name' => 'Lab', 'target_cidrs_v4' => ['10.20.0.0/16'], 'blocklist_ids' => $ids, 'block_mode' => 'nxdomain'])->assertSessionHasNoErrors();

    $result = fn (string $domain): array => (fn (array $r): array => [$r['action'], $r['source']['list_action'] ?? null, $r['block_mode'], $r['log_only']])(simulate($domain, '10.20.0.1'));

    expect($result('watch.example'))->toBe(['pass', 'log_only', null, true])
        ->and($result('both.example'))->toBe(['block', 'nodata', 'nodata', true])
        // The log_only list's exception is ignored.
        ->and($result('nd.example'))->toBe(['block', 'nodata', 'nodata', false])
        // No policy or default address: redirect answers NODATA.
        ->and($result('rd.example'))->toBe(['block', 'redirect', 'nodata', false]);
});

it('picks policies by target and schedule, falling back to global rules', function () {
    // MAC + inside the Wednesday window (UTC): Kids has no lists, so the ad domain passes.
    expect(simulate('ads.example', '10.9.9.9', 'AA-BB-CC-DD-EE-FF'))->toMatchArray(['action' => 'pass'])
        ->and(simulate('ads.example', '10.9.9.9', 'aa:bb:cc:dd:ee:ff')['policy']['name'])->toBe('Kids')
        // Outside the window the policy is skipped; no other policy targets this client.
        ->and(simulate('ads.example', '10.9.9.9', 'aa:bb:cc:dd:ee:ff', '2026-11-18 13:00')['policy'])->toBeNull()
        // IPv4-mapped IPv6 counts as IPv4 for the CIDR.
        ->and(simulate('ads.example', '::ffff:192.168.10.7')['policy']['name'])->toBe('Office')
        // No policy: global rules still apply with the default block mode.
        ->and(simulate('a.telemetry.corp', '10.9.9.9'))->toMatchArray(['action' => 'block', 'policy' => null, 'block_mode' => 'zero_ip']);
});

it('targets policies by DoH/DoT Client ID and validates it', function () {
    $this->post('/filtering/policies', ['name' => 'Tablet', 'target_client_ids' => ['kids-tablet']])->assertSessionHasNoErrors();
    $this->post('/filtering/policies', ['name' => 'Bad', 'target_client_ids' => ['no_underscore']])->assertSessionHasErrors('target_client_ids');

    $simulateId = fn (?string $id) => app(SimulateFilterAction::class)->handle('ads.example', '10.9.9.9', at: CarbonImmutable::parse('2026-11-18 13:00', 'UTC'), clientId: $id);

    expect($simulateId('Kids-Tablet')['policy']['name'])->toBe('Tablet')
        ->and($simulateId('other')['policy'])->toBeNull()
        ->and($simulateId(null)['policy'])->toBeNull();

    $this->postJson('/filtering/test', ['domain' => 'a.example', 'client' => '10.0.0.1', 'client_id' => 'bad_id'])->assertJsonValidationErrors('client_id');
});

it('shows Tela 5 to viewers but keeps mutations for managers', function () {
    $this->actingAs(userWithRole(Role::Viewer));

    $this->get('/filtering/policies')->assertOk()->assertInertia(fn ($page) => $page
        ->component('Filtering::Index', false)->where('tab', 'policies')->has('policies', 2)->where('can.manage', false));
    $this->post('/filtering/rules', ['action' => 'deny', 'match_type' => 'exact', 'pattern' => 'x.example'])->assertForbidden();
    $this->post('/filtering/test', ['domain' => 'cdn.ads.example', 'client' => '192.168.10.5'])->assertRedirect();
});

it('answers the Web simulator through flash and validates input', function () {
    $this->post('/filtering/test', ['domain' => 'cdn.ads.example', 'client' => '192.168.10.5'])
        ->assertRedirect()
        ->assertInertiaFlash('simulation.action', 'block');

    $this->post('/filtering/test', ['domain' => 'bad..name', 'client' => 'nope'])->assertSessionHasErrors(['domain', 'client']);
});
