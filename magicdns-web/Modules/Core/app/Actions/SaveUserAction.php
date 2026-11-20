<?php

declare(strict_types=1);

namespace Modules\Core\Actions;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Data\UserData;
use Modules\Core\Enums\Role;

final class SaveUserAction
{
    public function handle(UserData $data, ?User $user = null, ?User $actor = null): User
    {
        if ($user !== null && $actor?->is($user) && $data->role !== Role::Admin && $user->hasRole(Role::Admin->value)) {
            throw ValidationException::withMessages(['role' => __('You cannot remove your own administrator role.')]);
        }

        return DB::transaction(function () use ($data, $user): User {
            $user ??= new User;
            $before = $user->exists ? $user->getRoleNames()->first() : null;
            $user->fill(['name' => $data->name, 'email' => $data->email]);
            if ($data->password !== null && $data->password !== '') {
                $user->password = $data->password;
            }
            $user->save();
            $user->syncRoles($data->role === null ? [] : [$data->role->value]);

            // Role changes are not model attributes, so LogsActivity misses them.
            if ($before !== $data->role?->value) {
                activity()->performedOn($user)->withProperties(['old' => $before, 'new' => $data->role?->value])->log('role changed');
            }

            return $user;
        });
    }
}
