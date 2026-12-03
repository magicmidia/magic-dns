<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Laravel\Passkeys\Support\WebAuthn;
use Modules\Core\Enums\Role;
use Symfony\Component\Uid\Uuid;
use Webauthn\CredentialRecord;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * Security keys via laravel/passkeys, second factor only (docs/16 C28, decision 8-3).
 */
function userWithKey(string $credentialId): User
{
    $user = User::factory()->create(['password' => 'a-strong-password']);
    $record = CredentialRecord::create(base64_decode($credentialId), 'public-key', [], 'none', EmptyTrustPath::create(),
        Uuid::fromString('00000000-0000-0000-0000-000000000000'), 'not-a-real-key', $user->getPasskeyUserHandle(), 0);
    $user->passkeys()->create(['name' => 'YubiKey', 'credential_id' => $credentialId, 'credential' => json_decode(WebAuthn::toJson($record), true)]);

    return $user;
}

it('asks for the key after the password and never offers passwordless sign-in', function () {
    $user = userWithKey('AAAA');
    userWithKey('BBBB');

    // No passwordless routes: Fortify keeps the passkeys feature off.
    $this->get('/passkeys/login/options')->assertNotFound();
    $this->postJson('/two-factor-challenge/webauthn/options')->assertForbidden();

    $this->post('/login', ['email' => $user->email, 'password' => 'a-strong-password'])->assertRedirect('/two-factor-challenge');
    $this->assertGuest();

    // Only this user's key is allowed.
    $this->postJson('/two-factor-challenge/webauthn/options')->assertOk()
        ->assertJsonCount(1, 'options.allowCredentials')->assertJsonPath('options.allowCredentials.0.id', 'AAAA');
});

it('refuses an assertion that does not verify and records the failure', function () {
    $user = userWithKey('AAAA');
    $this->post('/login', ['email' => $user->email, 'password' => 'a-strong-password']);
    $this->postJson('/two-factor-challenge/webauthn/options')->assertOk();

    // Well-formed but signed over another challenge.
    $b64 = fn (string $raw): string => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    $this->postJson('/two-factor-challenge/webauthn', ['credential' => [
        'id' => 'AAAA', 'rawId' => 'AAAA', 'type' => 'public-key',
        'response' => [
            'clientDataJSON' => $b64(json_encode(['type' => 'webauthn.get', 'challenge' => $b64('other'), 'origin' => config('app.url')])),
            'authenticatorData' => $b64(str_repeat("\0", 37)),
            'signature' => $b64('sig'),
        ],
    ]])->assertUnprocessable();

    $this->assertGuest();
    expect(DB::table('login_events')->where('event', 'two_factor')->where('result', 'failure')->count())->toBe(1);
});

it('removes only the signed-in user\'s own keys, and an admin 2FA reset drops them', function () {
    $user = userWithKey('AAAA');
    $other = userWithKey('BBBB');

    $this->actingAs($user)->withSession(['auth.password_confirmed_at' => time()])
        ->delete('/webauthn/'.$other->passkeys()->value('id'))->assertNotFound();

    $this->actingAs(userWithRole(Role::Admin))->post('/users/'.$other->id.'/reset-two-factor')->assertRedirect();
    expect($other->passkeys()->exists())->toBeFalse()->and($user->passkeys()->exists())->toBeTrue();
});
