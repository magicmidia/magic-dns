<?php

declare(strict_types=1);

namespace Modules\Core\Rules;

use App\Models\User;
use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Modules\Core\Settings\SecuritySettings;

/**
 * The new password is none of the user's last N passwords (SecuritySettings.password_history, docs/16 C23).
 */
final readonly class NotInPasswordHistory implements ValidationRule
{
    public function __construct(private User $user) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $count = app(SecuritySettings::class)->password_history;
        if ($count === 0 || ! is_string($value)) {
            return;
        }

        $hashes = DB::table('password_histories')->where('user_id', $this->user->getKey())
            ->latest('created_at')->latest('id')->limit($count)->pluck('password');

        foreach ($hashes as $hash) {
            if (Hash::check($value, (string) $hash)) {
                $fail(__('The password cannot be one of your last :count passwords.', ['count' => (string) $count]));

                return;
            }
        }
    }
}
