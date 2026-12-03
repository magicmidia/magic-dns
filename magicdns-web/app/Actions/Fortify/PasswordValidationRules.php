<?php

declare(strict_types=1);

namespace App\Actions\Fortify;

use App\Models\User;
use Modules\Core\Support\PasswordPolicy;

trait PasswordValidationRules
{
    /**
     * Get the validation rules used to validate passwords: SecuritySettings policy, plus the history of $user.
     *
     * @return list<mixed>
     */
    protected function passwordRules(?User $user = null): array
    {
        return ['required', 'string', ...PasswordPolicy::rules($user), 'confirmed'];
    }
}
