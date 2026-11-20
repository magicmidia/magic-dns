<?php

declare(strict_types=1);

namespace Modules\Core\Data;

use Illuminate\Validation\Rule;
use Modules\Core\Enums\Role;
use Spatie\LaravelData\Data;
use Spatie\LaravelData\Support\Validation\ValidationContext;

class UserData extends Data
{
    public function __construct(
        public string $name,
        public string $email,
        /** null = no global role: access comes only from teams. */
        public ?Role $role,
        public ?string $password = null,
    ) {}

    /**
     * @return array<string, array<int, mixed>>
     */
    public static function rules(ValidationContext $context): array
    {
        $user = request()->route('user');

        return [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255', Rule::unique('users', 'email')->ignore($user)],
            // Required on create, optional on update (keeps the current password).
            'password' => [$user ? 'nullable' : 'required', 'string', 'min:12'],
        ];
    }
}
