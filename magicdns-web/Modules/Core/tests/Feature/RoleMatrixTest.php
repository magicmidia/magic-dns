<?php

declare(strict_types=1);

use Inertia\Testing\AssertableInertia;
use Modules\Core\Database\Seeders\CoreDatabaseSeeder;
use Modules\Core\Enums\Permission;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Activity;

it('edits the role matrix, which takes effect at once and survives the seeder', function () {
    $admin = userWithRole(Role::Admin);
    $auditor = userWithRole(Role::Auditor);

    expect($auditor->can(Permission::AuditView->value))->toBeTrue()
        ->and($auditor->can(Permission::ZonesManage->value))->toBeFalse();

    $this->actingAs($admin)->put('/roles/auditor/permissions', ['permissions' => ['zones.view', 'zones.manage']])->assertRedirect();

    $auditor->refresh();
    expect($auditor->can(Permission::ZonesManage->value))->toBeTrue()
        ->and($auditor->can(Permission::AuditView->value))->toBeFalse()
        ->and(Role::granting(Permission::ZonesManage))->toContain('auditor')
        ->and(Activity::query()->where('description', 'role permissions changed')->value('properties')['new'])->toBe(['zones.manage', 'zones.view']);

    $this->seed(CoreDatabaseSeeder::class);
    expect(Role::Auditor->permissions())->toBe([Permission::ZonesView, Permission::ZonesManage]);

    $this->actingAs($admin)->get('/users')->assertOk()->assertInertia(fn (AssertableInertia $page) => $page
        ->where('roleMatrix.0.name', 'admin')->where('roleMatrix.0.editable', false)
        ->where('roleMatrix.3.name', 'auditor')->where('roleMatrix.3.users_count', 1)
        ->has('permissionsCatalog', count(Permission::cases())));
});

it('keeps admin immutable and the matrix behind users.manage', function () {
    $this->actingAs(userWithRole(Role::Admin))->put('/roles/admin/permissions', ['permissions' => []])->assertSessionHasErrors('role');
    $this->actingAs(userWithRole(Role::Operator))->put('/roles/viewer/permissions', ['permissions' => []])->assertForbidden();

    expect(Role::Admin->permissions())->toHaveCount(count(Permission::cases()));
});
