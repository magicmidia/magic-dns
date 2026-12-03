<?php

declare(strict_types=1);

namespace Modules\Core\Data;

use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Validation\Rule;
use Modules\Core\Enums\AuthMethod;
use Modules\Core\Enums\Role;
use Modules\Core\Support\PasswordPolicy;
use Spatie\LaravelData\Data;
use Spatie\LaravelData\Support\Validation\ValidationContext;

/**
 * User form (docs/16 C27, M-USER: Dados, Perfil, Zonas, Acesso).
 */
class UserData extends Data
{
    /**
     * @param  list<string>  $zone_ids  direct zone scope, used when $restrict_zones
     */
    public function __construct(
        public string $name,
        public string $email,
        /** null = no global role: access comes only from teams. */
        public ?Role $role,
        public ?string $password = null,
        public ?string $phone = null,
        public ?string $job_title = null,
        public AuthMethod $auth_method = AuthMethod::Password,
        /** Create as `invited` and e-mail a 72 h link instead of setting a password. */
        public bool $invite = false,
        public ?CarbonImmutable $access_expires_at = null,
        public bool $require_two_factor = false,
        public bool $allow_api_tokens = true,
        public bool $restrict_to_networks = false,
        public bool $restrict_zones = false,
        public bool $emergency_access = false,
        public array $zone_ids = [],
    ) {}

    /**
     * @return array<string, array<int, mixed>>
     */
    public static function rules(ValidationContext $context): array
    {
        $user = request()->route('user');
        $user = $user instanceof User ? $user : null;
        $needsPassword = $user === null && ! filter_var($context->payload['invite'] ?? false, FILTER_VALIDATE_BOOLEAN)
            && ($context->payload['auth_method'] ?? AuthMethod::Password->value) === AuthMethod::Password->value;

        return [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255', Rule::unique('users', 'email')->ignore($user)],
            // Required for a new password account (unless invited); optional on update (keeps the current one).
            'password' => [$needsPassword ? 'required' : 'nullable', 'string', ...PasswordPolicy::rules($user)],
            'phone' => ['nullable', 'string', 'max:40'],
            'job_title' => ['nullable', 'string', 'max:100'],
            'auth_method' => ['sometimes', Rule::enum(AuthMethod::class)],
            'access_expires_at' => ['nullable', 'date', 'after:now'],
            'zone_ids' => ['sometimes', 'array', 'max:5000'],
            // shortcut: validates against Zones' table directly (no Zones read contract for existence).
            'zone_ids.*' => ['string', 'distinct', Rule::exists('zones', 'id')],
        ];
    }
}
