<?php

declare(strict_types=1);

namespace Modules\Core\Actions;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Core\Data\UserData;
use Modules\Core\Enums\Role;
use Modules\Core\Enums\UserStatus;
use Modules\Core\Notifications\InvitationNotification;

final class SaveUserAction
{
    public function handle(UserData $data, ?User $user = null, ?User $actor = null): User
    {
        if ($user !== null && $actor?->is($user) && $data->role !== Role::Admin && $user->hasRole(Role::Admin->value)) {
            throw ValidationException::withMessages(['role' => __('You cannot remove your own administrator role.')]);
        }

        $invite = $user === null && $data->invite;

        $saved = DB::transaction(function () use ($data, $user, $invite): User {
            $user ??= new User;
            $before = $user->exists ? $user->getRoleNames()->first() : null;
            $user->fill(['name' => $data->name, 'email' => $data->email, 'phone' => $data->phone, 'job_title' => $data->job_title]);
            $user->forceFill([
                'auth_method' => $data->auth_method,
                'access_expires_at' => $data->access_expires_at,
                'require_two_factor' => $data->require_two_factor,
                'allow_api_tokens' => $data->allow_api_tokens,
                'restrict_to_networks' => $data->restrict_to_networks,
                'restrict_zones' => $data->restrict_zones,
                'emergency_access' => $data->emergency_access,
            ]);
            if ($data->password !== null && $data->password !== '') {
                $user->password = $data->password;
            } elseif (! $user->exists) {
                // Invited and SSO/token-only accounts get an unusable random password.
                $user->password = Str::password(48);
            }
            if ($invite) {
                $user->forceFill(['status' => UserStatus::Invited, 'invited_at' => now()]);
            }
            $user->save();
            $user->syncRoles($data->role === null ? [] : [$data->role->value]);

            DB::table('user_zone_scopes')->where('user_id', $user->getKey())->delete();
            if ($data->restrict_zones && $data->zone_ids !== []) {
                DB::table('user_zone_scopes')->insert(array_map(fn (string $zone): array => ['user_id' => $user->getKey(), 'zone_id' => $zone], $data->zone_ids));
            }

            // Role changes are not model attributes, so LogsActivity misses them.
            if ($before !== $data->role?->value) {
                activity()->performedOn($user)->withProperties(['old' => $before, 'new' => $data->role?->value])->log('role changed');
            }

            return $user;
        });

        if ($invite) {
            $saved->notify(new InvitationNotification);
        }

        return $saved;
    }
}
