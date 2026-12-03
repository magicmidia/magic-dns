<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\NotificationSettings;
use Modules\Core\Support\Notifier;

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
