<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Modules\Core\Enums\Role;
use Modules\Core\Enums\UserStatus;
use Modules\Core\Notifications\SecurityAlert;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\Sessions;

function securitySettings(array $values): void
{
    tap(app(SecuritySettings::class), fn (SecuritySettings $s) => $s->fill($values))->save();
}

it('records failed logins and alerts a sign-in from a new device', function () {
    Notification::fake();
    $user = User::factory()->create(['password' => 'a-strong-password']);

    $this->post('/login', ['email' => $user->email, 'password' => 'wrong-password'])->assertSessionHasErrors('email');
    expect(DB::table('login_events')->where('event', 'failed')->where('result', 'failure')->count())->toBe(1);

    $this->withHeader('User-Agent', 'Browser A')->post('/login', ['email' => $user->email, 'password' => 'a-strong-password']);
    $this->post('/logout');
    Notification::assertNothingSent(); // first sign-in ever: nothing to compare with

    $this->withHeader('User-Agent', 'Browser B')->post('/login', ['email' => $user->email, 'password' => 'a-strong-password']);
    Notification::assertSentTo($user, SecurityAlert::class);
});

it('ends a session, and a suspended user loses every session and cannot sign in', function () {
    $admin = userWithRole(Role::Admin);
    $user = User::factory()->create(['password' => 'a-strong-password']);
    foreach (['s-one', 's-two'] as $id) {
        DB::table('sessions')->insert(['id' => $id, 'user_id' => $user->id, 'ip_address' => '10.0.0.1', 'user_agent' => 'x', 'payload' => '', 'last_activity' => time()]);
    }

    $this->actingAs($admin)->delete('/users/'.$user->id.'/sessions/'.Sessions::key('s-one'))->assertRedirect();
    expect(DB::table('sessions')->pluck('id')->all())->toBe(['s-two']);

    $this->actingAs($admin)->post('/users/'.$user->id.'/suspend')->assertRedirect();
    expect($user->fresh()->status)->toBe(UserStatus::Suspended)->and(DB::table('sessions')->count())->toBe(0);

    auth()->logout();
    $this->post('/login', ['email' => $user->email, 'password' => 'a-strong-password'])->assertSessionHasErrors('email');
    $this->assertGuest();
});

it('refuses weak and recently used passwords', function () {
    securitySettings(['password_history' => 3]);
    $user = User::factory()->create(['password' => 'Old-password-123']);
    $this->actingAs($user);

    $this->put('/user/password', ['current_password' => 'Old-password-123', 'password' => 'short', 'password_confirmation' => 'short'])
        ->assertSessionHasErrorsIn('updatePassword', 'password');
    $this->put('/user/password', ['current_password' => 'Old-password-123', 'password' => 'New-password-456', 'password_confirmation' => 'New-password-456'])
        ->assertSessionHasNoErrors();
    $this->put('/user/password', ['current_password' => 'New-password-456', 'password' => 'Old-password-123', 'password_confirmation' => 'Old-password-123'])
        ->assertSessionHasErrorsIn('updatePassword', 'password');
});

it('blocks networks outside the allow-list and writes during maintenance', function () {
    securitySettings(['allowed_networks' => ['10.0.0.0/8']]);
    $this->get('/login')->assertForbidden();
    $this->withServerVariables(['REMOTE_ADDR' => '10.1.2.3'])->get('/login')->assertOk();

    securitySettings(['allowed_networks' => [], 'maintenance_mode' => true]);
    $this->actingAs(userWithRole(Role::Admin))->post('/teams', ['name' => 'x'])->assertStatus(503);
});
