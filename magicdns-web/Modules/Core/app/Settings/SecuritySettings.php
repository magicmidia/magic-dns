<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Modules\Core\Rules\IpOrCidr;
use Spatie\LaravelSettings\Settings;

class SecuritySettings extends Settings
{
    /** General RFC 2136 switch (docs/16 C3): off = every forwarded UPDATE is REFUSED. */
    public bool $dynamic_update_enabled;

    /** TSIG keys not rotated for longer than this raise `tsig_rotation_due` (docs/16 C11). */
    public int $tsig_rotation_days;

    /** Idle panel session lifetime (docs/16 C23). */
    public int $session_lifetime_minutes;

    public int $login_max_attempts;

    public int $lockout_minutes;

    /**
     * Panel access allowlist (IPs/CIDRs); empty = any network.
     *
     * @var list<string>
     */
    public array $allowed_networks;

    public bool $require_two_factor;

    /** Blocks Web/API writes with 503; reads and DNS keep working. */
    public bool $maintenance_mode;

    public int $password_min_length;

    /** Last N passwords that cannot be reused (0 = off). */
    public int $password_history;

    /** Days until a password must be changed (0 = never). */
    public int $password_expiry_days;

    /** Refuse passwords found in breaches (Password::uncompromised(), calls the HIBP k-anonymity API). */
    public bool $password_uncompromised;

    public static function group(): string
    {
        return 'security';
    }

    /**
     * @return array<string, list<mixed>>
     */
    public static function rules(): array
    {
        return [
            'dynamic_update_enabled' => ['required', 'boolean'],
            'tsig_rotation_days' => ['required', 'integer', 'between:1,3650'],
            'session_lifetime_minutes' => ['required', 'integer', 'between:5,43200'],
            'login_max_attempts' => ['required', 'integer', 'between:1,100'],
            'lockout_minutes' => ['required', 'integer', 'between:1,1440'],
            'allowed_networks' => ['present', 'array', 'max:100'],
            'allowed_networks.*' => ['string', 'distinct', new IpOrCidr],
            'require_two_factor' => ['required', 'boolean'],
            'maintenance_mode' => ['required', 'boolean'],
            'password_min_length' => ['required', 'integer', 'between:8,128'],
            'password_history' => ['required', 'integer', 'between:0,24'],
            'password_expiry_days' => ['required', 'integer', 'between:0,3650'],
            'password_uncompromised' => ['required', 'boolean'],
        ];
    }
}
