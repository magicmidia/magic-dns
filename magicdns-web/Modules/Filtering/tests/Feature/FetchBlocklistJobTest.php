<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Filtering\Jobs\FetchBlocklistJob;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\FilterBundle;
use Modules\Filtering\Support\PublicUrl;

beforeEach(fn () => Http::preventStrayRequests());

it('downloads, normalizes and republishes only when the content changes', function () {
    $body = "0.0.0.0 ads.example.com\n0.0.0.0 Tracker.example.com\n";
    Http::fakeSequence('lists.test/*')
        ->push($body, 200, ['ETag' => '"v1"'])                         // first download
        ->push('', 304)                                                 // conditional GET: not modified
        ->push($body, 200, ['ETag' => '"v2"'])                         // same bytes, new ETag
        ->push("0.0.0.0 other.example.com\n", 200, ['ETag' => '"v3"']); // real change

    $this->actingAs(userWithRole(Role::Admin));
    // Enabled list: the save queues the first download (sync queue in tests).
    $this->post('/filtering/blocklists', ['name' => 'Hosts', 'source_url' => 'https://lists.test/hosts', 'format' => 'hosts'])->assertSessionHasNoErrors();
    $list = Blocklist::query()->sole();
    $this->post('/filtering/policies', ['name' => 'All', 'blocklist_ids' => [$list->id]])->assertSessionHasNoErrors();

    expect($list->fresh()->only('rules_count', 'etag', 'checksum_sha256', 'last_error'))->toBe([
        'rules_count' => 2, 'etag' => '"v1"',
        'checksum_sha256' => hash('sha256', "ads.example.com\ntracker.example.com\n"), 'last_error' => null,
    ]);
    $revision = FilterBundle::current()->revision;

    FetchBlocklistJob::dispatchSync($list->id);
    FetchBlocklistJob::dispatchSync($list->id);
    expect(FilterBundle::current()->revision)->toBe($revision)->and($list->fresh()->etag)->toBe('"v2"');

    FetchBlocklistJob::dispatchSync($list->id);
    expect(FilterBundle::current()->revision)->toBe($revision + 1)
        ->and(FilterBundle::current()->bundle['blocklists'][0]['sha256'])->toBe(hash('sha256', "other.example.com\n"));

    Http::assertSent(fn (Request $request): bool => $request->header('If-None-Match') === ['"v1"']);
});

it('records HTTP errors and keeps the previous content', function () {
    Http::fake(['lists.test/*' => Http::response('nope', 404)]);
    $list = Blocklist::query()->create(['name' => 'Broken', 'source_url' => 'https://lists.test/x', 'format' => 'domains']);

    FetchBlocklistJob::dispatchSync($list->id);

    expect($list->fresh())->last_error->toContain('404')->checksum_sha256->toBeNull()->last_fetched_at->not->toBeNull();
});

it('selects enabled lists never fetched or whose interval elapsed as due', function () {
    $make = fn (string $name, $fetched, bool $enabled = true) => Blocklist::query()->create([
        'name' => $name, 'source_url' => "https://lists.test/{$name}", 'format' => 'domains',
        'refresh_interval_minutes' => 60, 'last_fetched_at' => $fetched, 'enabled' => $enabled,
    ]);
    $make('never', null);
    $make('stale', now()->subMinutes(61));
    $make('fresh', now()->subMinutes(10));
    $make('off', null, false);

    expect(Blocklist::query()->due()->orderBy('name')->pluck('name')->all())->toBe(['never', 'stale']);
});

it('refuses blocklist URLs that point to internal addresses (SSRF guard)', function () {
    config(['filtering.fetch.allow_private_hosts' => false]);
    Http::fake();

    $this->actingAs(userWithRole(Role::Admin));
    foreach (['http://127.0.0.1/list', 'http://169.254.169.254/latest', 'http://[::1]/x', 'http://10.1.2.3/x'] as $i => $url) {
        $this->post('/filtering/blocklists', ['name' => "Internal {$i}", 'source_url' => $url, 'format' => 'domains'])->assertSessionHasNoErrors();
    }

    Http::assertNothingSent();
    expect(Blocklist::query()->pluck('last_error')->every(fn (?string $e) => str_contains((string) $e, 'public addresses')))->toBeTrue();
});

it('classifies public and internal addresses', function () {
    $public = PublicUrl::isPublic(...);
    expect($public('8.8.8.8'))->toBeTrue()
        ->and($public('2001:4860:4860::8888'))->toBeTrue()
        ->and($public('192.168.1.1'))->toBeFalse()
        ->and($public('100.64.0.1'))->toBeFalse()
        ->and($public('::ffff:127.0.0.1'))->toBeFalse()
        ->and($public('fd00::1'))->toBeFalse()
        ->and($public('fe80::1'))->toBeFalse()
        ->and($public('0.0.0.0'))->toBeFalse()
        ->and($public('2002:7f00:1::'))->toBeFalse()
        ->and($public('::7f00:1'))->toBeFalse()
        ->and($public('2001:0:4136:e378::1'))->toBeFalse();
});
