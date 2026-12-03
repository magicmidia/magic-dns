<?php

declare(strict_types=1);

use Modules\Core\Enums\Role;
use Modules\Core\Models\PersonalAccessToken;

it('creates tokens limited to the abilities the user holds, and revokes only own tokens', function () {
    $viewer = userWithRole(Role::Viewer);
    $this->actingAs($viewer);

    $this->post('/profile/tokens', ['name' => 'ci', 'abilities' => ['zones:write']])->assertSessionHasErrors('abilities.0');
    $this->post('/profile/tokens', ['name' => 'ci', 'abilities' => ['zones:read', 'nodes:read'], 'expires_in_days' => 30])
        ->assertSessionHasNoErrors()->assertRedirect();

    $token = PersonalAccessToken::query()->sole();
    expect($token->abilities)->toBe(['zones:read', 'nodes:read'])
        ->and((int) round(now()->diffInDays($token->expires_at)))->toBe(30);

    $this->actingAs(userWithRole(Role::Admin))->delete("/profile/tokens/{$token->id}")->assertNotFound();
    $this->actingAs($viewer)->delete("/profile/tokens/{$token->id}")->assertRedirect();
    expect(PersonalAccessToken::query()->count())->toBe(0);
});

it('lets only user managers revoke another user\'s token', function () {
    $viewer = userWithRole(Role::Viewer);
    $token = $viewer->createToken('ci', ['zones:read'])->accessToken;

    $this->actingAs(userWithRole(Role::Operator))->delete("/users/{$viewer->id}/tokens/{$token->id}")->assertForbidden();
    $this->actingAs(userWithRole(Role::Admin))->delete('/users/'.userWithRole(Role::Viewer)->id."/tokens/{$token->id}")->assertNotFound();
    $this->actingAs(userWithRole(Role::Admin))->delete("/users/{$viewer->id}/tokens/{$token->id}")->assertRedirect();
    expect(PersonalAccessToken::query()->count())->toBe(0);
});
