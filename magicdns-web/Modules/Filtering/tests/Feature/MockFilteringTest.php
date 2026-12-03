<?php

declare(strict_types=1);

use Modules\Core\Contracts\AxfrClient;
use Modules\Core\Enums\Role;
use Modules\Core\Support\Secrets;
use Modules\Filtering\Actions\CompileFilterBundleAction;
use Modules\Filtering\Jobs\FetchBlocklistJob;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\FilterBundle;
use Modules\Filtering\Models\FilterPolicy;
use Modules\Filtering\Support\BlocklistNormalizer;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeSetting;
use Modules\Zones\Models\TsigKey;

/**
 * docs/16 C37 (RPZ blocklists by AXFR, action per list) and C40 (internal-DNS rewrites).
 */
it('downloads an RPZ blocklist by AXFR with TSIG and compiles it with its action (C37)', function () {
    $key = TsigKey::query()->create(['name' => 'rpz-feed.corp.test.', 'algorithm' => 'hmac-sha256', 'secret' => Secrets::encrypt('k3y', 'tsig:pending')]);
    $key->update(['secret' => Secrets::encrypt('k3y', 'tsig:'.$key->id)]);
    $fake = new class implements AxfrClient
    {
        /** @var array<string, mixed> */
        public array $call = [];

        public function transfer(string $server, int $port, string $zone, ?array $tsig = null, int $timeout = 30): array
        {
            $this->call = compact('server', 'port', 'zone', 'tsig');

            return [
                'rpz.feed. 300 IN SOA ns.feed. h.feed. 1 3600 600 86400 300',
                'bad.example.rpz.feed. 300 IN CNAME .',
                '*.tracker.test.rpz.feed. 300 IN CNAME .',
                'ok.example.rpz.feed. 300 IN CNAME rpz-passthru.',
            ];
        }
    };
    app()->instance(AxfrClient::class, $fake);
    $this->actingAs(userWithRole(Role::Admin));

    $this->post('/filtering/blocklists', [
        'name' => 'Feed', 'source' => 'axfr', 'axfr_server' => '192.0.2.53:5353', 'axfr_zone' => 'rpz.feed',
        'axfr_tsig_key_id' => $key->id, 'action' => 'nodata',
    ])->assertSessionHasNoErrors();
    $list = Blocklist::query()->sole();
    (new FetchBlocklistJob($list->id))->handle(app(BlocklistNormalizer::class), app(CompileFilterBundleAction::class));

    expect($fake->call)->toMatchArray(['server' => '192.0.2.53', 'port' => 5353, 'zone' => 'rpz.feed.'])
        ->and($fake->call['tsig'])->toBe(['name' => 'rpz-feed.corp.test.', 'algorithm' => 'hmac-sha256', 'secret' => 'k3y'])
        ->and($list->fresh()->rules_count)->toBe(3)
        ->and($list->fresh()->last_error)->toBeNull()
        ->and($list->content->content)->toContain('bad.example', 'tracker.test', '@@ok.example');

    $this->post('/filtering/policies', ['name' => 'All', 'priority' => 1, 'blocklist_ids' => [$list->id]])->assertSessionHasNoErrors();
    expect(FilterBundle::current()->bundle['blocklists'][0])->toMatchArray(['id' => $list->id, 'action' => 'nodata']);

    $this->post('/filtering/blocklists', ['name' => 'Bad', 'source' => 'axfr', 'axfr_server' => 'x y', 'axfr_zone' => 'rpz.feed'])->assertSessionHasErrors('axfr_server');
});

it('compiles rewrites per client group and target nodes (C40)', function () {
    $node = Node::query()->create(['name' => 'ns1.int', 'role' => 'secondary']);
    $this->actingAs(userWithRole(Role::Admin));
    $this->post('/filtering/policies', ['name' => 'Lab', 'priority' => 1, 'target_cidrs_v4' => ['10.9.0.0/16']])->assertSessionHasNoErrors();
    $policy = FilterPolicy::query()->sole();

    $this->post('/filtering/rewrites', ['domain' => 'Intranet.Corp.', 'answer' => '10.0.0.5', 'node_ids' => [$node->id]])->assertSessionHasNoErrors();
    $this->post('/filtering/rewrites', ['domain' => '*.lab.corp', 'answer' => 'gw.lab.corp.', 'policy_id' => $policy->id, 'node_ids' => []])->assertSessionHasNoErrors();
    $this->post('/filtering/rewrites', ['domain' => 'x.corp', 'answer' => 'not an answer', 'node_ids' => []])->assertSessionHasErrors('answer');

    $bundle = FilterBundle::current()->bundle;
    expect($bundle['global_rewrites'])->toEqual([['domain' => 'intranet.corp', 'target' => '10.0.0.5', 'node_ids' => [$node->id]]])
        ->and(collect($bundle['policies'])->firstWhere('name', 'Lab')['rewrites'])->toEqual([['domain' => '*.lab.corp', 'target' => 'gw.lab.corp', 'node_ids' => []]]);

    $this->get('/filtering/internal-dns')->assertOk()->assertInertia(fn ($p) => $p->component('Filtering::InternalDns', false)
        ->has('rewrites', 2)->has('kpis')->has('topClients')->where('nodes.0.name', 'ns1.int'));
});

it('shows the measured upstream latency and marks failing upstreams (C36)', function () {
    NodeSetting::query()->create(['scope_type' => 'global', 'scope_id' => '', 'section' => 'recursion', 'config' => [
        'upstreams' => [['target' => 'tls://1.1.1.1@one.one', 'spki_pin' => ''], ['target' => '9.9.9.9', 'spki_pin' => ''], ['target' => '8.8.8.8', 'spki_pin' => '']],
    ]]);
    $stat = fn (string $target, int $rtt, bool $healthy): array => ['target' => $target, 'protocol' => 'dot', 'rtt_us' => $rtt, 'healthy' => $healthy];
    Node::query()->create(['name' => 'ns1.int', 'role' => 'secondary', 'metrics' => ['qps' => 1.0, 'upstreams' => [$stat('tls://1.1.1.1@one.one', 10_000, true), $stat('9.9.9.9', 5_000, false)]]]);
    Node::query()->create(['name' => 'ns2.int', 'role' => 'secondary', 'metrics' => ['upstreams' => [$stat('tls://1.1.1.1@one.one', 20_000, true)]]]);
    $this->actingAs(userWithRole(Role::Admin));

    $this->get('/filtering/internal-dns')->assertOk()->assertInertia(fn ($p) => $p
        ->where('upstreams.0.latency_ms', 15)->where('upstreams.0.down_on', [])
        ->where('upstreams.1.latency_ms', null)->where('upstreams.1.down_on', ['ns1.int'])
        ->where('upstreams.2.latency_ms', null));
});
