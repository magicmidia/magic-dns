<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Modules\Core\Enums\Role;
use Modules\Core\Enums\UserStatus;
use Modules\Core\Notifications\InvitationNotification;
use Modules\Zones\Models\Zone;

/**
 * @param  list<string>  $names
 * @return array<string, Zone>
 */
function accountZones(array $names): array
{
    $admin = apiAs(userWithRole(Role::Admin), ['zones:write']);
    $zones = [];
    foreach ($names as $name) {
        $id = $admin->postJson('/api/v1/zones', ['name' => $name, 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'])
            ->assertCreated()->json('data.id');
        $zones[$name] = Zone::query()->findOrFail($id);
    }
    app('auth')->forgetGuards();

    return $zones;
}

it('invites a user with a 72 h link that sets the password, then expires', function () {
    Notification::fake();
    $this->actingAs(userWithRole(Role::Admin))->post('/users', ['name' => 'Bia', 'email' => 'bia@corp.test', 'role' => 'viewer', 'invite' => true])
        ->assertSessionHasNoErrors();
    $user = User::query()->where('email', 'bia@corp.test')->sole();
    expect($user->status)->toBe(UserStatus::Invited);

    $url = null;
    Notification::assertSentTo($user, InvitationNotification::class, function (InvitationNotification $n) use ($user, &$url): bool {
        $url = $n->toMail($user)->actionUrl;

        return true;
    });
    auth()->logout();

    $this->travel(73)->hours();
    $this->get($url)->assertForbidden(); // signature expired

    $this->travelBack();
    $this->post($url, ['password' => 'Fresh-password-77', 'password_confirmation' => 'Fresh-password-77'])->assertRedirect('/login');
    expect($user->fresh()->status)->toBe(UserStatus::Active);
    $this->get($url)->assertStatus(410); // already used
});

it('limits a zone-restricted user to the assigned zones', function () {
    $z = accountZones(['a.test', 'b.test']);
    $this->actingAs(userWithRole(Role::Admin))->post('/users', [
        'name' => 'Op', 'email' => 'op@corp.test', 'role' => 'operator', 'password' => 'a-strong-password',
        'restrict_zones' => true, 'zone_ids' => [$z['a.test']->id],
    ])->assertSessionHasNoErrors();
    $operator = User::query()->where('email', 'op@corp.test')->sole();

    expect(DB::table('user_zone_scopes')->where('user_id', $operator->id)->pluck('zone_id')->all())->toBe([$z['a.test']->id])
        ->and($operator->can('update', $z['a.test']))->toBeTrue()
        ->and($operator->can('update', $z['b.test']))->toBeFalse()
        ->and($operator->can('create', Zone::class))->toBeFalse();
});

it('persists preferences and enforces token expiry and zone scope on the API', function () {
    $z = accountZones(['a.test', 'b.test']);
    $user = userWithRole(Role::Operator);

    $this->actingAs($user)->put('/preferences', ['density' => 'compact', 'rows_per_page' => 100])->assertSessionHasNoErrors();
    expect($user->fresh()->preferences)->toMatchArray(['density' => 'compact', 'rows_per_page' => 100]);

    $expired = $user->createToken('old', ['zones:read'], now()->subMinute())->plainTextToken;
    app('auth')->forgetGuards();
    $this->withToken($expired)->getJson('/api/v1/zones')->assertUnauthorized();

    $scoped = $user->createToken('scoped', ['zones:read']);
    $scoped->accessToken->forceFill(['zone_ids' => [$z['a.test']->id]])->save();
    app('auth')->forgetGuards();
    $this->withToken($scoped->plainTextToken)->getJson('/api/v1/zones')->assertOk()
        ->assertJsonPath('data.*.id', [$z['a.test']->id]);
    app('auth')->forgetGuards();
    $this->withToken($scoped->plainTextToken)->getJson('/api/v1/zones/'.$z['b.test']->id)->assertForbidden();
});
