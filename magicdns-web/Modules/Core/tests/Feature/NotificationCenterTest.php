<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\NotificationSettings;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\Notifier;
use Modules\Nodes\Models\TlsCertificate;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;

it('skips switched-off events and repeats inside the mute window', function () {
    $admin = userWithRole(Role::Admin);
    tap(app(NotificationSettings::class), function (NotificationSettings $s): void {
        $s->events = [...$s->events, 'node_down' => false, 'zone_changed' => true];
        $s->mute_minutes = 30;
    })->save();

    expect(Notifier::send('node_down', 'Node down', 'ns1 is down', subject: 'n1'))->toBeFalse()
        ->and(Notifier::send('zone_changed', 'Zone changed', 'a.test', subject: 'z1'))->toBeTrue()
        ->and(Notifier::send('zone_changed', 'Zone changed', 'a.test', subject: 'z1'))->toBeFalse()  // muted repeat
        ->and(Notifier::send('zone_changed', 'Zone changed', 'b.test', subject: 'z2'))->toBeTrue();

    $this->actingAs($admin)->getJson('/notifications')->assertOk()->assertJsonCount(2, 'data');
});

it('warns about certificates and keys at each lead time through the modules\' expiring items', function () {
    app()->setLocale('en');
    $admin = userWithRole(Role::Admin);
    $operator = userWithRole(Role::Operator);
    TlsCertificate::query()->create(['name' => 'edge', 'domains' => ['dot.corp.test'], 'source' => 'acme', 'status' => 'valid', 'not_after' => now()->addDays(3)->subHour()]);
    TlsCertificate::query()->create(['name' => 'later', 'domains' => ['doh.corp.test'], 'source' => 'acme', 'status' => 'valid', 'not_after' => now()->addDays(30)]);
    $days = app(SecuritySettings::class)->tsig_rotation_days;
    $tsig = TsigKey::query()->create(['name' => 'xfr.', 'algorithm' => 'hmac-sha256', 'secret' => 'x']);
    $tsig->forceFill(['created_at' => now()->subDays($days)->addDays(14)->subHour()])->save();

    $this->artisan('magicdns:notify:expiring')->assertSuccessful();
    $this->artisan('magicdns:notify:expiring')->assertSuccessful(); // same day: suppressed repeats

    expect($admin->notifications()->pluck('data')->pluck('title')->sort()->values()->all())
        ->toBe(['TLS certificate edge expires in 3 days', 'TSIG key xfr. expires in 14 days'])
        ->and($operator->notifications()->count())->toBe(0);
});

it('lets each user turn off approval requests and follows favorite zones on replication failures', function () {
    $wants = userWithRole(Role::Admin);
    $optedOut = userWithRole(Role::Admin);
    $optedOut->forceFill(['preferences' => ['notify_approval_requests' => false]])->save();

    Notifier::send('approval_request', 'Approval requested: a.test', 'x', subject: 'r1', audience: null, users: [$wants, $optedOut]);
    expect($wants->notifications()->count())->toBe(1)->and($optedOut->notifications()->count())->toBe(0);

    $zone = Zone::query()->create(['name' => 'fav.test.', 'view_id' => View::default()->id, 'soa_primary_ns' => 'ns1.fav.test.', 'soa_admin_email' => 'hostmaster@fav.test']);
    $follower = userWithRole(Role::Viewer);
    $muted = userWithRole(Role::Viewer);
    $muted->forceFill(['preferences' => ['notify_favorite_failures' => false]])->save();
    foreach ([$follower, $muted] as $user) {
        DB::table('user_favorite_zones')->insert(['user_id' => $user->id, 'zone_id' => $zone->id]);
    }
    expect(collect(Notifier::favoriteWatchers($zone->id))->pluck('id')->all())->toBe([$follower->id]);
});

it('stores a bug report and returns the pre-filled issue URL without calling out', function () {
    Http::preventStrayRequests();
    config(['services.magicdns_issue_tracker.url' => 'https://github.com/acme/magicdns/issues/new']);

    $response = $this->actingAs(userWithRole(Role::Viewer))->postJson('/bug-reports', [
        'title' => 'Export fails', 'kind' => 'bug', 'severity' => 'high', 'description' => 'CSV export returns 500.',
        'context' => ['route' => '/zones', 'browser' => 'Firefox'],
    ])->assertCreated();

    expect($response->json('issue_url'))->toStartWith('https://github.com/acme/magicdns/issues/new?')->toContain('title=Export')
        ->and($response->json('text'))->toContain('- route: /zones')->not->toContain('@');
    Http::assertNothingSent();
});

it('marks notifications read with 204 for JSON callers', function () {
    $admin = userWithRole(Role::Admin);
    Notifier::send('test', 'One', 'x', subject: 's1', audience: null, users: [$admin]);
    Notifier::send('test', 'Two', 'x', subject: 's2', audience: null, users: [$admin]);
    $id = $admin->notifications()->value('id');

    $this->actingAs($admin)->postJson("/notifications/{$id}/read")->assertNoContent();
    expect($admin->unreadNotifications()->count())->toBe(1);
    $this->postJson('/notifications/read-all')->assertNoContent();
    $this->post('/notifications/read-all')->assertRedirect();
    expect($admin->unreadNotifications()->count())->toBe(0);
});
