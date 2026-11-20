<?php

declare(strict_types=1);

use App\Models\User;
use Modules\Core\Enums\Role;

it('lets admins create users with a role', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/users', [
        'name' => 'Ana', 'email' => 'ana@corp.test', 'role' => 'operator', 'password' => 'a-strong-password',
    ])->assertSessionHasNoErrors();

    expect(User::query()->where('email', 'ana@corp.test')->sole()->hasRole('operator'))->toBeTrue();
});

it('forbids non-admins from managing users and settings', function () {
    $operator = userWithRole(Role::Operator);

    $this->actingAs($operator)->get('/users')->assertForbidden();
    $this->actingAs($operator)->put('/settings', ['organization_name' => 'X', 'default_ttl' => 60])->assertForbidden();
});

it('prevents admins from demoting or deleting themselves', function () {
    $admin = userWithRole(Role::Admin);

    $this->actingAs($admin)->put("/users/{$admin->id}", [
        'name' => $admin->name, 'email' => $admin->email, 'role' => 'viewer',
    ])->assertSessionHasErrors('role');
    $this->actingAs($admin)->delete("/users/{$admin->id}")->assertSessionHasErrors('user');

    expect($admin->fresh()?->hasRole('admin'))->toBeTrue();
});
