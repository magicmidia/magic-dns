<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\Rules\Password;
use Modules\Core\Rules\NotInPasswordHistory;
use Modules\Core\Settings\SecuritySettings;

/**
 * Password policy of SecuritySettings (docs/16 C23): minimum length, breached-password check, history and expiry.
 */
final class PasswordPolicy
{
    /** Hashes kept per user whatever the setting (the setting may grow later). */
    private const int KEEP = 24;

    /**
     * Base rule, registered as Password::defaults() (Fortify, user forms, invitations, setup).
     */
    public static function rule(): Password
    {
        $settings = app(SecuritySettings::class);
        $rule = Password::min($settings->password_min_length);

        return $settings->password_uncompromised ? $rule->uncompromised() : $rule;
    }

    /**
     * Rules for a new password of an existing $user (history included).
     *
     * @return list<mixed>
     */
    public static function rules(?User $user): array
    {
        return $user === null ? [Password::default()] : [Password::default(), new NotInPasswordHistory($user)];
    }

    public static function remember(User $user): void
    {
        DB::table('password_histories')->insert([
            'id' => strtolower((string) Str::ulid()), 'user_id' => $user->getKey(), 'password' => $user->password, 'created_at' => now(),
        ]);
        $keep = DB::table('password_histories')->where('user_id', $user->getKey())->latest('created_at')->latest('id')->limit(self::KEEP)->pluck('id');
        DB::table('password_histories')->where('user_id', $user->getKey())->whereNotIn('id', $keep)->delete();
    }

    public static function expired(User $user): bool
    {
        $days = app(SecuritySettings::class)->password_expiry_days;

        return $days > 0 && $user->auth_method->value === 'password' && $user->password_changed_at !== null
            && $user->password_changed_at->lt(now()->subDays($days));
    }
}
